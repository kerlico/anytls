#include "shadowtls.hpp"

#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace kerlico::anytls_internal {

namespace {

constexpr uint8_t kTlsChangeCipherSpec = 20;
constexpr uint8_t kTlsAlert = 21;
constexpr uint8_t kTlsHandshake = 22;
constexpr uint8_t kTlsApplicationData = 23;
constexpr size_t kShadowV3TagLen = 4;
constexpr size_t kShadowV3SidOffset = 1 + 3 + 2 + 32 + 1;  // 39 inside ClientHello message
constexpr size_t kShadowV3SidEnd = kShadowV3SidOffset + 32; // 71
constexpr int kFallbackIdleTimeoutMs = 120000;
constexpr int kMaxV3HandshakeAppRecords = 8;

constexpr uint8_t kHrrRandom[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
    0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
    0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

bool is_hrr_random(const std::array<uint8_t, 32>& rnd) {
    return std::memcmp(rnd.data(), kHrrRandom, sizeof kHrrRandom) == 0;
}

enum class RecordReadResult { Ok, CleanEof, Error };

RecordReadResult read_tls_record_deadline(int fd, std::vector<uint8_t>& frame,
                                          std::chrono::steady_clock::time_point deadline) {
    frame.resize(5);
    ssize_t first = fd_read_some_deadline(fd, frame.data(), 5, deadline);
    if (first == 0) {
        frame.clear();
        return RecordReadResult::CleanEof;
    }
    if (first < 0) {
        frame.clear();
        return RecordReadResult::Error;
    }
    size_t got = static_cast<size_t>(first);
    if (got < 5 && !fd_read_exact_deadline(fd, frame.data() + got, 5 - got, deadline)) {
        frame.clear();
        return RecordReadResult::Error;
    }
    size_t body_len = (size_t(frame[3]) << 8) | size_t(frame[4]);
    frame.resize(5 + body_len);
    if (body_len > 0 && !fd_read_exact_deadline(fd, frame.data() + 5, body_len, deadline)) {
        frame.clear();
        return RecordReadResult::Error;
    }
    return RecordReadResult::Ok;
}

bool looks_like_tls_record_header(const uint8_t hdr[5]) {
    return (hdr[0] >= 20 && hdr[0] <= 23) && hdr[1] == 0x03 && hdr[2] <= 0x04;
}

std::optional<std::array<uint8_t, 32>> extract_server_random(const std::vector<uint8_t>& frame) {
    if (frame.size() < 47 || frame[0] != kTlsHandshake || frame[5] != 0x02) {
        return std::nullopt;
    }
    const size_t sh_msg_len =
        (size_t(frame[6]) << 16) | (size_t(frame[7]) << 8) | size_t(frame[8]);
    if (sh_msg_len < 38 || 9 + sh_msg_len > frame.size()) {
        return std::nullopt;
    }
    std::array<uint8_t, 32> rnd{};
    std::memcpy(rnd.data(), frame.data() + 11, 32);
    return rnd;
}

bool is_tls13_server_hello(const std::vector<uint8_t>& frame) {
    if (frame.size() < 47 || frame[0] != kTlsHandshake || frame[5] != 0x02) return false;
    const size_t sh_msg_len =
        (size_t(frame[6]) << 16) | (size_t(frame[7]) << 8) | size_t(frame[8]);
    if (sh_msg_len < 38 || 9 + sh_msg_len > frame.size()) return false;
    const size_t sh_end = 9 + sh_msg_len;
    const size_t sid_len = frame[43];
    if (sid_len > 32) return false;
    const size_t ext_len_pos = 44 + sid_len + 2 + 1;  // cipher_suite(2) + compression(1)
    if (ext_len_pos + 2 > sh_end) return false;
    const size_t ext_total = (size_t(frame[ext_len_pos]) << 8) | size_t(frame[ext_len_pos + 1]);
    size_t pos = ext_len_pos + 2;
    if (pos + ext_total != sh_end) return false;
    while (pos + 4 <= sh_end) {
        uint16_t etype = static_cast<uint16_t>((uint16_t(frame[pos]) << 8) | frame[pos + 1]);
        uint16_t elen = static_cast<uint16_t>((uint16_t(frame[pos + 2]) << 8) | frame[pos + 3]);
        pos += 4;
        if (pos + elen > sh_end) return false;
        if (etype == 43) {  // supported_versions
            return elen == 2 && frame[pos] == 0x03 && frame[pos + 1] == 0x04;
        }
        pos += elen;
    }
    return false;
}

std::array<uint8_t, 32> derive_v3_xor_key(const std::string& password,
                                          const std::array<uint8_t, 32>& server_random) {
    SHA256_CTX sha;
    SHA256_Init(&sha);
    SHA256_Update(&sha, password.data(), password.size());
    SHA256_Update(&sha, server_random.data(), server_random.size());
    std::array<uint8_t, 32> out{};
    SHA256_Final(out.data(), &sha);
    return out;
}

bool verify_v3_record_parts(HmacSha1& mac, const uint8_t hdr[5], const uint8_t* body,
                            size_t body_len, bool chained) {
    if (body_len < kShadowV3TagLen || hdr[0] != kTlsApplicationData || hdr[1] != 0x03 ||
        hdr[2] != 0x03) {
        return false;
    }
    HmacSha1 candidate(mac);
    candidate.update(body + kShadowV3TagLen, body_len - kShadowV3TagLen);
    auto expected = candidate.tag4();
    if (CRYPTO_memcmp(expected.data(), body, kShadowV3TagLen) != 0) {
        return false;
    }
    if (chained) {
        candidate.update(expected.data(), expected.size());
    }
    mac = candidate;
    return true;
}

bool verify_v3_record(HmacSha1& mac, const std::vector<uint8_t>& frame, bool chained) {
    if (frame.size() < 5 + kShadowV3TagLen) return false;
    return verify_v3_record_parts(mac, frame.data(), frame.data() + 5, frame.size() - 5, chained);
}

bool sni_matches_allowlist(const std::optional<std::string>& sni,
                           const std::vector<std::string>& allowlist) {
    if (allowlist.empty()) return true;
    if (!sni.has_value() || sni->empty()) return false;
    std::string norm_sni = dns_wire::normalize_host(*sni);
    for (const auto& allowed : allowlist) {
        if (norm_sni == dns_wire::normalize_host(allowed)) return true;
    }
    return false;
}

// A failed relay launch leaves both sockets with the handshake caller.
template <typename Fn>
std::thread try_start_relay(Fn&& task) noexcept {
    try {
        return std::thread(std::forward<Fn>(task));
    } catch (...) {
        return {};
    }
}

// Transparent TCP relay supporting half-close (SHUT_WR) in both directions.
void run_fallback_relay(int client_fd, int target_fd, const uint8_t* prefix_to_target = nullptr,
                        size_t prefix_len = 0, const uint8_t* prefix_to_client = nullptr,
                        size_t prefix_client_len = 0) {
    set_socket_timeouts(client_fd, kFallbackIdleTimeoutMs);
    set_socket_timeouts(target_fd, kFallbackIdleTimeoutMs);

    if (prefix_len > 0 && prefix_to_target != nullptr) {
        if (!fd_write_all(target_fd, prefix_to_target, prefix_len)) {
            return;
        }
    }
    if (prefix_client_len > 0 && prefix_to_client != nullptr) {
        if (!fd_write_all(client_fd, prefix_to_client, prefix_client_len)) {
            return;
        }
    }

    auto down = try_start_relay([client_fd, target_fd]() {
        uint8_t buf[32 * 1024];
        for (;;) {
            ssize_t n = fd_read_some(target_fd, buf, sizeof buf);
            if (n <= 0) break;
            if (!fd_write_all(client_fd, buf, static_cast<size_t>(n))) break;
        }
        ::shutdown(client_fd, SHUT_WR);
    });
    if (!down.joinable()) return;

    uint8_t buf[32 * 1024];
    for (;;) {
        ssize_t n = fd_read_some(client_fd, buf, sizeof buf);
        if (n <= 0) break;
        if (!fd_write_all(target_fd, buf, static_cast<size_t>(n))) break;
    }
    ::shutdown(target_fd, SHUT_WR);
    down.join();
}

// ----------------------- TLS 1.3 Client Handshake (ShadowTLS v2 & v3) -------

bool tls13_hkdf_expand_label(const EVP_MD* md, const std::vector<uint8_t>& secret,
                             const char* label, const uint8_t* context, size_t context_len,
                             size_t out_len, std::vector<uint8_t>& out) {
    const std::string full_label = std::string("tls13 ") + label;
    if (full_label.size() > 255 || context_len > 255 || out_len > 0xFFFF) return false;
    std::vector<uint8_t> info;
    info.reserve(2 + 1 + full_label.size() + 1 + context_len);
    info.push_back(static_cast<uint8_t>((out_len >> 8) & 0xFF));
    info.push_back(static_cast<uint8_t>(out_len & 0xFF));
    info.push_back(static_cast<uint8_t>(full_label.size()));
    info.insert(info.end(), full_label.begin(), full_label.end());
    info.push_back(static_cast<uint8_t>(context_len));
    if (context_len > 0 && context != nullptr) {
        info.insert(info.end(), context, context + context_len);
    }
    out.resize(out_len);
    return HKDF_expand(out.data(), out_len, md, secret.data(), secret.size(), info.data(),
                       info.size()) == 1;
}

bool digest_bytes(const EVP_MD* md, const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
    out.resize(EVP_MD_size(md));
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out.data(), &out_len, md, nullptr) == 1 &&
           out_len == out.size();
}

struct Tls13Aead {
    bssl::ScopedEVP_AEAD_CTX ctx;
    std::array<uint8_t, 12> iv{};
    uint64_t seq{0};

    bool init(const EVP_MD* md, const EVP_AEAD* aead, const std::vector<uint8_t>& traffic_secret) {
        std::vector<uint8_t> key;
        std::vector<uint8_t> iv_vec;
        if (!tls13_hkdf_expand_label(md, traffic_secret, "key", nullptr, 0,
                                     EVP_AEAD_key_length(aead), key) ||
            !tls13_hkdf_expand_label(md, traffic_secret, "iv", nullptr, 0, 12, iv_vec)) {
            return false;
        }
        std::memcpy(iv.data(), iv_vec.data(), 12);
        seq = 0;
        return EVP_AEAD_CTX_init(ctx.get(), aead, key.data(), key.size(),
                                 EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr) == 1;
    }

    std::array<uint8_t, 12> next_nonce() {
        std::array<uint8_t, 12> nonce = iv;
        uint64_t s = seq++;
        for (int i = 0; i < 8; ++i) {
            nonce[11 - i] ^= static_cast<uint8_t>((s >> (i * 8)) & 0xFF);
        }
        return nonce;
    }

    bool open_record(const uint8_t* record, size_t record_len, uint8_t& inner_type,
                     std::vector<uint8_t>& plain) {
        if (record_len < 5 + 17) return false;
        auto nonce = next_nonce();
        const uint8_t* ct = record + 5;
        size_t ct_len = record_len - 5;
        plain.resize(ct_len);
        size_t out_len = 0;
        if (EVP_AEAD_CTX_open(ctx.get(), plain.data(), &out_len, plain.size(), nonce.data(),
                              nonce.size(), ct, ct_len, record, 5) != 1) {
            ERR_clear_error();
            return false;
        }
        plain.resize(out_len);
        while (!plain.empty() && plain.back() == 0) {
            plain.pop_back();
        }
        if (plain.empty()) return false;
        inner_type = plain.back();
        plain.pop_back();
        return true;
    }

    bool seal_record(uint8_t inner_type, const uint8_t* payload, size_t payload_len,
                     std::vector<uint8_t>& wire) {
        std::vector<uint8_t> inner;
        inner.reserve(payload_len + 1);
        inner.insert(inner.end(), payload, payload + payload_len);
        inner.push_back(inner_type);

        size_t max_overhead = EVP_AEAD_max_overhead(EVP_AEAD_CTX_aead(ctx.get()));
        size_t max_ct = inner.size() + max_overhead;
        if (max_ct > 0xFFFF) return false;

        auto nonce = next_nonce();
        wire.resize(5 + max_ct);
        wire[0] = kTlsApplicationData;
        wire[1] = 0x03;
        wire[2] = 0x03;
        // Temporary length; exact ciphertext length is known right before sealing for 16B tag.
        size_t exact_ct = inner.size() + 16;
        wire[3] = static_cast<uint8_t>((exact_ct >> 8) & 0xFF);
        wire[4] = static_cast<uint8_t>(exact_ct & 0xFF);

        size_t out_len = 0;
        if (EVP_AEAD_CTX_seal(ctx.get(), wire.data() + 5, &out_len, max_ct, nonce.data(),
                              nonce.size(), inner.data(), inner.size(), wire.data(), 5) != 1 ||
            out_len != exact_ct) {
            ERR_clear_error();
            return false;
        }
        wire.resize(5 + out_len);
        return true;
    }
};

bool verify_tls13_cert_chain(const std::vector<bssl::UniquePtr<X509>>& certs,
                             const AnyTlsLandingConfig& cfg, const std::string& verify_host) {
    if (certs.empty()) return false;
    if (cfg.insecure) return true;

    bssl::UniquePtr<X509_STORE> store(X509_STORE_new());
    if (!store) return false;
    if (!cfg.ca_pem.empty()) {
        BIO* bio = ::BIO_new_mem_buf(cfg.ca_pem.data(), static_cast<int>(cfg.ca_pem.size()));
        if (!bio) return false;
        bool added = false;
        for (;;) {
            X509* ca = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
            if (!ca) break;
            if (X509_STORE_add_cert(store.get(), ca) == 1) added = true;
            X509_free(ca);
        }
        ERR_clear_error();
        ::BIO_free(bio);
        if (!added) return false;
    } else {
        X509_STORE_set_default_paths(store.get());
    }

    bssl::UniquePtr<STACK_OF(X509)> chain(sk_X509_new_null());
    if (!chain) return false;
    for (size_t i = 1; i < certs.size(); ++i) {
        sk_X509_push(chain.get(), certs[i].get());
    }

    bssl::UniquePtr<X509_STORE_CTX> sctx(X509_STORE_CTX_new());
    if (!sctx || X509_STORE_CTX_init(sctx.get(), store.get(), certs[0].get(), chain.get()) != 1) {
        return false;
    }

    if (!verify_host.empty()) {
        X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(sctx.get());
        if (dns_wire::ip_literal_family(verify_host) != 0) {
            X509_VERIFY_PARAM_set1_ip_asc(param, verify_host.c_str());
        } else {
            X509_VERIFY_PARAM_set1_host(param, verify_host.c_str(), verify_host.size());
        }
    }

    int ok = X509_verify_cert(sctx.get());
    ERR_clear_error();
    return ok == 1;
}

bool verify_tls13_cert_verify_sig(EVP_PKEY* pkey, uint16_t sig_scheme, const uint8_t* sig,
                                  size_t sig_len, const std::vector<uint8_t>& transcript_hash) {
    if (!pkey) return false;
    static constexpr char kContext[] = "TLS 1.3, server CertificateVerify";
    std::vector<uint8_t> signed_data(64, 0x20);
    signed_data.insert(signed_data.end(), kContext, kContext + sizeof(kContext) - 1);
    signed_data.push_back(0x00);
    signed_data.insert(signed_data.end(), transcript_hash.begin(), transcript_hash.end());

    bssl::ScopedEVP_MD_CTX mctx;
    EVP_PKEY_CTX* pctx = nullptr;

    if (sig_scheme == 0x0807) {  // ed25519
        if (EVP_DigestVerifyInit(mctx.get(), &pctx, nullptr, nullptr, pkey) != 1) return false;
    } else {
        const EVP_MD* sig_md = nullptr;
        bool is_pss = false;
        switch (sig_scheme) {
            case 0x0804:
                sig_md = EVP_sha256();
                is_pss = true;
                break;
            case 0x0805:
                sig_md = EVP_sha384();
                is_pss = true;
                break;
            case 0x0806:
                sig_md = EVP_sha512();
                is_pss = true;
                break;
            case 0x0403:
            case 0x0401:
                sig_md = EVP_sha256();
                break;
            case 0x0503:
            case 0x0501:
                sig_md = EVP_sha384();
                break;
            case 0x0603:
            case 0x0601:
                sig_md = EVP_sha512();
                break;
            default:
                return false;
        }
        if (EVP_DigestVerifyInit(mctx.get(), &pctx, sig_md, nullptr, pkey) != 1) {
            ERR_clear_error();
            return false;
        }
        if (is_pss) {
            if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, -1) != 1) {
                ERR_clear_error();
                return false;
            }
        }
    }

    int ok = EVP_DigestVerify(mctx.get(), sig, sig_len, signed_data.data(), signed_data.size());
    ERR_clear_error();
    return ok == 1;
}

std::vector<uint8_t> build_shadow_tls13_client_hello(
    const std::string& sni, const std::vector<std::string>& alpn, const uint8_t x25519_pub[32],
    const uint8_t p256_pub[65], bool is_v3, const std::string& shadow_password,
    const uint8_t* forced_client_random = nullptr, const uint8_t* forced_session_id = nullptr,
    uint16_t only_key_share_group = 0, const std::vector<uint8_t>* hrr_cookie = nullptr) {
    uint8_t client_random[32];
    uint8_t session_id[32];
    if (forced_client_random) {
        std::memcpy(client_random, forced_client_random, sizeof client_random);
    } else {
        RAND_bytes(client_random, sizeof client_random);
    }
    if (forced_session_id) {
        std::memcpy(session_id, forced_session_id, sizeof session_id);
    } else {
        RAND_bytes(session_id, sizeof session_id);
        if (is_v3) {
            std::memset(session_id + 28, 0, 4);
        }
    }

    std::vector<uint8_t> exts;
    auto push_u16 = [](std::vector<uint8_t>& b, uint16_t v) {
        b.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        b.push_back(static_cast<uint8_t>(v & 0xFF));
    };
    auto add_ext = [&](uint16_t type, const std::vector<uint8_t>& body) {
        push_u16(exts, type);
        push_u16(exts, static_cast<uint16_t>(body.size()));
        exts.insert(exts.end(), body.begin(), body.end());
    };

    // 0x0000 server_name
    if (!sni.empty() && dns_wire::ip_literal_family(sni) == 0 && sni.size() <= 250) {
        std::vector<uint8_t> body;
        push_u16(body, static_cast<uint16_t>(sni.size() + 3));
        body.push_back(0x00);
        push_u16(body, static_cast<uint16_t>(sni.size()));
        body.insert(body.end(), sni.begin(), sni.end());
        add_ext(0x0000, body);
    }

    // 0x000a supported_groups: x25519 (0x001d), secp256r1 (0x0017)
    {
        std::vector<uint8_t> body;
        push_u16(body, 4);
        push_u16(body, 0x001d);
        push_u16(body, 0x0017);
        add_ext(0x000a, body);
    }

    // 0x000d signature_algorithms
    {
        const uint16_t algs[] = {0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
                                 0x0806, 0x0807, 0x0401, 0x0501, 0x0601};
        std::vector<uint8_t> body;
        push_u16(body, static_cast<uint16_t>(sizeof(algs)));
        for (uint16_t a : algs) push_u16(body, a);
        add_ext(0x000d, body);
    }

    // 0x0010 ALPN: v3 defaults to ["h2", "http/1.1"]; v2 strips "h2" and defaults
    // to ["http/1.1"] because v2 does not authenticate server->client ApplicationData
    // records and an HTTP/2 decoy server may emit an unsolicited SETTINGS preface.
    {
        std::vector<std::string> protos = alpn;
        if (protos.empty()) {
            protos = is_v3 ? std::vector<std::string>{"h2", "http/1.1"}
                           : std::vector<std::string>{"http/1.1"};
        } else if (!is_v3) {
            protos.erase(std::remove(protos.begin(), protos.end(), "h2"), protos.end());
        }
        std::vector<uint8_t> list;
        for (const auto& p : protos) {
            if (!p.empty() && p.size() <= 255) {
                list.push_back(static_cast<uint8_t>(p.size()));
                list.insert(list.end(), p.begin(), p.end());
            }
        }
        if (!list.empty()) {
            std::vector<uint8_t> body;
            push_u16(body, static_cast<uint16_t>(list.size()));
            body.insert(body.end(), list.begin(), list.end());
            add_ext(0x0010, body);
        }
    }

    // 0x002b supported_versions: TLS 1.3 (0x0304)
    // Note: psk_key_exchange_modes (0x002d) is intentionally omitted so RFC 8446
    // §4.2.9 compliant servers never emit post-handshake NewSessionTicket records.
    {
        std::vector<uint8_t> body = {0x02, 0x03, 0x04};
        add_ext(0x002b, body);
    }

    // 0x002c cookie (echoed verbatim when requested by HelloRetryRequest)
    if (hrr_cookie && !hrr_cookie->empty()) {
        add_ext(0x002c, *hrr_cookie);
    }

    // 0x0033 key_share: x25519 (32B) and/or secp256r1 (65B)
    {
        std::vector<uint8_t> shares;
        if (only_key_share_group == 0 || only_key_share_group == 0x001d) {
            push_u16(shares, 0x001d);
            push_u16(shares, 32);
            shares.insert(shares.end(), x25519_pub, x25519_pub + 32);
        }
        if (only_key_share_group == 0 || only_key_share_group == 0x0017) {
            push_u16(shares, 0x0017);
            push_u16(shares, 65);
            shares.insert(shares.end(), p256_pub, p256_pub + 65);
        }

        std::vector<uint8_t> body;
        push_u16(body, static_cast<uint16_t>(shares.size()));
        body.insert(body.end(), shares.begin(), shares.end());
        add_ext(0x0033, body);
    }

    std::vector<uint8_t> ch_body;
    push_u16(ch_body, 0x0303);
    ch_body.insert(ch_body.end(), client_random, client_random + 32);
    ch_body.push_back(32);
    ch_body.insert(ch_body.end(), session_id, session_id + 32);
    // Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    push_u16(ch_body, 6);
    push_u16(ch_body, 0x1301);
    push_u16(ch_body, 0x1302);
    push_u16(ch_body, 0x1303);
    // Compression methods: null
    ch_body.push_back(1);
    ch_body.push_back(0);
    push_u16(ch_body, static_cast<uint16_t>(exts.size()));
    ch_body.insert(ch_body.end(), exts.begin(), exts.end());

    std::vector<uint8_t> hello;
    hello.reserve(4 + ch_body.size());
    hello.push_back(0x01);  // ClientHello
    hello.push_back(static_cast<uint8_t>((ch_body.size() >> 16) & 0xFF));
    hello.push_back(static_cast<uint8_t>((ch_body.size() >> 8) & 0xFF));
    hello.push_back(static_cast<uint8_t>(ch_body.size() & 0xFF));
    hello.insert(hello.end(), ch_body.begin(), ch_body.end());

    if (is_v3 && !forced_session_id) {
        HmacSha1 mac(shadow_password);
        mac.update(hello.data(), hello.size());
        auto t = mac.tag4();
        std::memcpy(hello.data() + kShadowV3SidEnd - kShadowV3TagLen, t.data(), kShadowV3TagLen);
    }
    return hello;
}

std::shared_ptr<TransportIo> connect_shadowtls_v2_or_v3(int fd,
                                                        const AnyTlsLandingConfig& cfg) {
    const bool is_v3 = (cfg.shadowtls_version == 3);
    if (cfg.shadowtls_password.empty()) {
        ::close(fd);
        return nullptr;
    }
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeDeadlineMs);

    std::string sni = strip_ipv6_brackets(
        !cfg.shadowtls_sni.empty()
            ? cfg.shadowtls_sni
            : (!cfg.server_name.empty() ? cfg.server_name : cfg.address));

    uint8_t x25519_pub[32]{};
    uint8_t x25519_priv[32]{};
    X25519_keypair(x25519_pub, x25519_priv);

    bssl::UniquePtr<EC_KEY> p256(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    uint8_t p256_pub[65]{};
    if (!p256 || EC_KEY_generate_key(p256.get()) != 1 ||
        EC_POINT_point2oct(EC_KEY_get0_group(p256.get()), EC_KEY_get0_public_key(p256.get()),
                           POINT_CONVERSION_UNCOMPRESSED, p256_pub, sizeof p256_pub,
                           nullptr) != sizeof p256_pub) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> client_hello = build_shadow_tls13_client_hello(
        sni, cfg.alpn, x25519_pub, p256_pub, is_v3, cfg.shadowtls_password);

    std::vector<uint8_t> ch_record;
    ch_record.reserve(5 + client_hello.size());
    ch_record.push_back(kTlsHandshake);
    ch_record.push_back(0x03);
    ch_record.push_back(0x01);
    ch_record.push_back(static_cast<uint8_t>((client_hello.size() >> 8) & 0xFF));
    ch_record.push_back(static_cast<uint8_t>(client_hello.size() & 0xFF));
    ch_record.insert(ch_record.end(), client_hello.begin(), client_hello.end());

    if (!fd_write_all(fd, ch_record.data(), ch_record.size())) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> transcript = client_hello;
    HmacSha1 v2_digest(cfg.shadowtls_password);

    std::vector<uint8_t> sh_record;
    if (read_tls_record_deadline(fd, sh_record, deadline) != RecordReadResult::Ok) {
        ::close(fd);
        return nullptr;
    }
    if (!is_v3) {
        v2_digest.update(sh_record.data(), sh_record.size());
    }

    auto server_random_opt = extract_server_random(sh_record);
    if (!server_random_opt.has_value() || !is_tls13_server_hello(sh_record)) {
        ::close(fd);
        return nullptr;
    }
    auto server_random = *server_random_opt;

    // Parse ServerHello body; RFC 8446 §5.1 requires alignment with the record boundary.
    const uint8_t* sh = sh_record.data() + 5;
    size_t sh_len = sh_record.size() - 5;
    if (sh_len < 42) {
        ::close(fd);
        return nullptr;
    }
    uint32_t sh_msg_len = (uint32_t(sh[1]) << 16) | (uint32_t(sh[2]) << 8) | uint32_t(sh[3]);
    if (4 + sh_msg_len != sh_len) {
        ::close(fd);
        return nullptr;
    }
    size_t sh_end = 4 + sh_msg_len;

    // Handle TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.4 & §4.4.1).
    if (is_hrr_random(server_random)) {
        size_t hpos = 4 + 2 + 32;
        uint8_t h_sid_len = sh[hpos];
        if (h_sid_len != 32 ||
            std::memcmp(sh + hpos + 1, client_hello.data() + kShadowV3SidOffset, 32) != 0) {
            ::close(fd);
            return nullptr;
        }
        hpos += 1 + h_sid_len;
        if (hpos + 2 + 1 + 2 > sh_end) {
            ::close(fd);
            return nullptr;
        }
        uint16_t hrr_suite = static_cast<uint16_t>((uint16_t(sh[hpos]) << 8) | sh[hpos + 1]);
        hpos += 2;
        if (sh[hpos] != 0) {
            ::close(fd);
            return nullptr;
        }
        hpos += 1;
        uint16_t hrr_ext_total = static_cast<uint16_t>((uint16_t(sh[hpos]) << 8) | sh[hpos + 1]);
        hpos += 2;
        if (hpos + hrr_ext_total != sh_end) {
            ::close(fd);
            return nullptr;
        }

        uint16_t selected_group = 0;
        std::vector<uint8_t> hrr_cookie;
        while (hpos + 4 <= sh_end) {
            uint16_t etype = static_cast<uint16_t>((uint16_t(sh[hpos]) << 8) | sh[hpos + 1]);
            uint16_t elen = static_cast<uint16_t>((uint16_t(sh[hpos + 2]) << 8) | sh[hpos + 3]);
            hpos += 4;
            if (hpos + elen > sh_end) {
                ::close(fd);
                return nullptr;
            }
            if (etype == 0x0033 && elen == 2) {
                selected_group = static_cast<uint16_t>((uint16_t(sh[hpos]) << 8) | sh[hpos + 1]);
            } else if (etype == 0x002c && elen > 0) {
                hrr_cookie.assign(sh + hpos, sh + hpos + elen);
            }
            hpos += elen;
        }

        if (selected_group != 0 && selected_group != 0x001d && selected_group != 0x0017) {
            ::close(fd);
            return nullptr;
        }

        const EVP_MD* hrr_md = nullptr;
        if (hrr_suite == 0x1301 || hrr_suite == 0x1303) {
            hrr_md = EVP_sha256();
        } else if (hrr_suite == 0x1302) {
            hrr_md = EVP_sha384();
        } else {
            ::close(fd);
            return nullptr;
        }

        // Replace transcript with synthetic message_hash(ClientHello1) || HRR.
        std::vector<uint8_t> ch1_hash;
        if (!digest_bytes(hrr_md, client_hello.data(), client_hello.size(), ch1_hash)) {
            ::close(fd);
            return nullptr;
        }
        transcript.clear();
        transcript.reserve(4 + ch1_hash.size() + sh_end);
        transcript.push_back(0xfe);  // message_hash
        transcript.push_back(0x00);
        transcript.push_back(0x00);
        transcript.push_back(static_cast<uint8_t>(ch1_hash.size()));
        transcript.insert(transcript.end(), ch1_hash.begin(), ch1_hash.end());
        transcript.insert(transcript.end(), sh, sh + sh_end);

        // Build and send ClientHello2 echoing ClientHello1's random and session_id.
        std::vector<uint8_t> ch2 = build_shadow_tls13_client_hello(
            sni, cfg.alpn, x25519_pub, p256_pub, /*is_v3=*/false, cfg.shadowtls_password,
            client_hello.data() + 6, client_hello.data() + kShadowV3SidOffset, selected_group,
            hrr_cookie.empty() ? nullptr : &hrr_cookie);

        std::vector<uint8_t> ch2_rec;
        ch2_rec.reserve(5 + ch2.size());
        ch2_rec.push_back(kTlsHandshake);
        ch2_rec.push_back(0x03);
        ch2_rec.push_back(0x03);
        ch2_rec.push_back(static_cast<uint8_t>((ch2.size() >> 8) & 0xFF));
        ch2_rec.push_back(static_cast<uint8_t>(ch2.size() & 0xFF));
        ch2_rec.insert(ch2_rec.end(), ch2.begin(), ch2.end());
        if (!fd_write_all(fd, ch2_rec.data(), ch2_rec.size())) {
            ::close(fd);
            return nullptr;
        }
        transcript.insert(transcript.end(), ch2.begin(), ch2.end());

        // Read ServerHello2 (skipping any optional middlebox ChangeCipherSpec).
        bool got_sh2 = false;
        for (int tries = 0; tries < 4; ++tries) {
            if (read_tls_record_deadline(fd, sh_record, deadline) != RecordReadResult::Ok) {
                ::close(fd);
                return nullptr;
            }
            if (!is_v3) {
                v2_digest.update(sh_record.data(), sh_record.size());
            }
            if (sh_record[0] == kTlsChangeCipherSpec) continue;
            if (sh_record[0] == kTlsHandshake) {
                got_sh2 = true;
                break;
            }
            ::close(fd);
            return nullptr;
        }
        if (!got_sh2) {
            ::close(fd);
            return nullptr;
        }

        server_random_opt = extract_server_random(sh_record);
        if (!server_random_opt.has_value() || !is_tls13_server_hello(sh_record) ||
            is_hrr_random(*server_random_opt)) {
            ::close(fd);
            return nullptr;
        }
        server_random = *server_random_opt;
        sh = sh_record.data() + 5;
        sh_len = sh_record.size() - 5;
        if (sh_len < 42) {
            ::close(fd);
            return nullptr;
        }
        sh_msg_len = (uint32_t(sh[1]) << 16) | (uint32_t(sh[2]) << 8) | uint32_t(sh[3]);
        if (4 + sh_msg_len != sh_len) {
            ::close(fd);
            return nullptr;
        }
        sh_end = 4 + sh_msg_len;
    }

    size_t pos = 4 + 2 + 32;
    uint8_t sid_echo_len = sh[pos];
    if (sid_echo_len != 32 ||
        std::memcmp(sh + pos + 1, client_hello.data() + kShadowV3SidOffset, 32) != 0) {
        ::close(fd);
        return nullptr;
    }
    pos += 1 + sid_echo_len;
    if (pos + 2 + 1 + 2 > sh_end) {
        ::close(fd);
        return nullptr;
    }
    uint16_t cipher_suite = static_cast<uint16_t>((uint16_t(sh[pos]) << 8) | sh[pos + 1]);
    pos += 2;
    if (sh[pos] != 0) {
        ::close(fd);
        return nullptr;
    }
    pos += 1;
    uint16_t ext_total = static_cast<uint16_t>((uint16_t(sh[pos]) << 8) | sh[pos + 1]);
    pos += 2;
    if (pos + ext_total != sh_end) {
        ::close(fd);
        return nullptr;
    }

    uint16_t key_group = 0;
    std::vector<uint8_t> peer_share;
    while (pos + 4 <= sh_end) {
        uint16_t etype = static_cast<uint16_t>((uint16_t(sh[pos]) << 8) | sh[pos + 1]);
        uint16_t elen = static_cast<uint16_t>((uint16_t(sh[pos + 2]) << 8) | sh[pos + 3]);
        pos += 4;
        if (pos + elen > sh_end) {
            ::close(fd);
            return nullptr;
        }
        if (etype == 0x0033 && elen >= 4) {  // key_share
            key_group = static_cast<uint16_t>((uint16_t(sh[pos]) << 8) | sh[pos + 1]);
            uint16_t klen = static_cast<uint16_t>((uint16_t(sh[pos + 2]) << 8) | sh[pos + 3]);
            if (4 + klen != elen) {
                ::close(fd);
                return nullptr;
            }
            peer_share.assign(sh + pos + 4, sh + pos + 4 + klen);
        }
        pos += elen;
    }

    std::vector<uint8_t> shared_secret(32, 0);
    if (key_group == 0x001d && peer_share.size() == 32) {
        if (X25519(shared_secret.data(), x25519_priv, peer_share.data()) != 1) {
            ::close(fd);
            return nullptr;
        }
    } else if (key_group == 0x0017 && peer_share.size() == 65) {
        const EC_GROUP* grp = EC_KEY_get0_group(p256.get());
        bssl::UniquePtr<EC_POINT> pt(EC_POINT_new(grp));
        if (!pt ||
            EC_POINT_oct2point(grp, pt.get(), peer_share.data(), peer_share.size(), nullptr) != 1 ||
            ECDH_compute_key(shared_secret.data(), 32, pt.get(), p256.get(), nullptr) != 32) {
            ::close(fd);
            return nullptr;
        }
    } else {
        ::close(fd);
        return nullptr;
    }

    OPENSSL_cleanse(x25519_priv, sizeof x25519_priv);

    const EVP_MD* md = nullptr;
    const EVP_AEAD* aead = nullptr;
    switch (cipher_suite) {
        case 0x1301:
            md = EVP_sha256();
            aead = EVP_aead_aes_128_gcm();
            break;
        case 0x1302:
            md = EVP_sha384();
            aead = EVP_aead_aes_256_gcm();
            break;
        case 0x1303:
            md = EVP_sha256();
            aead = EVP_aead_chacha20_poly1305();
            break;
        default:
            ::close(fd);
            return nullptr;
    }

    transcript.insert(transcript.end(), sh, sh + sh_end);

    // Derive TLS 1.3 Handshake Traffic Secrets (RFC 8446 §7.1).
    const size_t hash_len = EVP_MD_size(md);
    std::vector<uint8_t> zeros(hash_len, 0);
    std::vector<uint8_t> empty_hash;
    std::vector<uint8_t> sh_hash;
    if (!digest_bytes(md, nullptr, 0, empty_hash) ||
        !digest_bytes(md, transcript.data(), transcript.size(), sh_hash)) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> early_secret(EVP_MAX_MD_SIZE);
    size_t early_len = 0;
    if (HKDF_extract(early_secret.data(), &early_len, md, zeros.data(), zeros.size(),
                     zeros.data(), zeros.size()) != 1) {
        ::close(fd);
        return nullptr;
    }
    early_secret.resize(early_len);

    std::vector<uint8_t> derived_secret;
    if (!tls13_hkdf_expand_label(md, early_secret, "derived", empty_hash.data(),
                                 empty_hash.size(), hash_len, derived_secret)) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> hs_secret(EVP_MAX_MD_SIZE);
    size_t hs_len = 0;
    if (HKDF_extract(hs_secret.data(), &hs_len, md, shared_secret.data(), shared_secret.size(),
                     derived_secret.data(), derived_secret.size()) != 1) {
        OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
        ::close(fd);
        return nullptr;
    }
    OPENSSL_cleanse(shared_secret.data(), shared_secret.size());
    hs_secret.resize(hs_len);

    std::vector<uint8_t> client_hs_secret;
    std::vector<uint8_t> server_hs_secret;
    if (!tls13_hkdf_expand_label(md, hs_secret, "c hs traffic", sh_hash.data(), sh_hash.size(),
                                 hash_len, client_hs_secret) ||
        !tls13_hkdf_expand_label(md, hs_secret, "s hs traffic", sh_hash.data(), sh_hash.size(),
                                 hash_len, server_hs_secret)) {
        ::close(fd);
        return nullptr;
    }

    Tls13Aead server_aead;
    Tls13Aead client_aead;
    if (!server_aead.init(md, aead, server_hs_secret) ||
        !client_aead.init(md, aead, client_hs_secret)) {
        ::close(fd);
        return nullptr;
    }

    HmacSha1 v3_hs_hmac(cfg.shadowtls_password, server_random, std::nullopt);
    const auto v3_xor_mask = derive_v3_xor_key(cfg.shadowtls_password, server_random);
    bool v3_server_authenticated = false;

    std::vector<bssl::UniquePtr<X509>> server_certs;
    bool ee_seen = false;
    bool cert_req_seen = false;
    bool cert_seen = false;
    bool cert_verify_seen = false;
    bool server_finished_seen = false;
    std::vector<uint8_t> hs_stream;
    std::vector<uint8_t> frame;
    std::vector<uint8_t> plain;
    constexpr size_t kMaxTls13HsMsgLen = 131072;
    constexpr size_t kMaxTls13HsStreamBytes = 262144;

    while (!server_finished_seen) {
        if (read_tls_record_deadline(fd, frame, deadline) != RecordReadResult::Ok) {
            ::close(fd);
            return nullptr;
        }
        if (!is_v3) {
            v2_digest.update(frame.data(), frame.size());
        }

        if (frame[0] == kTlsChangeCipherSpec) {
            continue;
        }
        if (frame[0] != kTlsApplicationData) {
            ::close(fd);
            return nullptr;
        }

        if (is_v3) {
            if (!verify_v3_record(v3_hs_hmac, frame, /*chained=*/false)) {
                ::close(fd);
                return nullptr;
            }
            apply_v3_xor(frame.data() + 5 + kShadowV3TagLen,
                         frame.size() - (5 + kShadowV3TagLen), v3_xor_mask);
            frame.erase(frame.begin() + 5, frame.begin() + 5 + kShadowV3TagLen);
            size_t restored_len = frame.size() - 5;
            frame[3] = static_cast<uint8_t>((restored_len >> 8) & 0xFF);
            frame[4] = static_cast<uint8_t>(restored_len & 0xFF);
            v3_server_authenticated = true;
        }

        uint8_t inner_type = 0;
        if (!server_aead.open_record(frame.data(), frame.size(), inner_type, plain)) {
            ::close(fd);
            return nullptr;
        }
        if (inner_type != kTlsHandshake ||
            plain.size() > kMaxTls13HsStreamBytes - hs_stream.size()) {
            ::close(fd);
            return nullptr;
        }
        hs_stream.insert(hs_stream.end(), plain.begin(), plain.end());

        size_t consumed = 0;
        while (!server_finished_seen && hs_stream.size() - consumed >= 4) {
            const uint8_t* msg = hs_stream.data() + consumed;
            uint8_t mtype = msg[0];
            size_t mlen = (size_t(msg[1]) << 16) | (size_t(msg[2]) << 8) | size_t(msg[3]);
            if (mlen > kMaxTls13HsMsgLen) {
                ::close(fd);
                return nullptr;
            }
            if (hs_stream.size() - consumed < 4 + mlen) break;
            const uint8_t* mbody = msg + 4;

            if (mtype == 8) {  // EncryptedExtensions
                if (ee_seen) {
                    ::close(fd);
                    return nullptr;
                }
                ee_seen = true;
                transcript.insert(transcript.end(), msg, msg + 4 + mlen);
            } else if (mtype == 13) {  // CertificateRequest
                if (!ee_seen || cert_req_seen || cert_seen) {
                    ::close(fd);
                    return nullptr;
                }
                cert_req_seen = true;
                transcript.insert(transcript.end(), msg, msg + 4 + mlen);
            } else if (mtype == 11) {  // Certificate
                if (!ee_seen || cert_seen || mlen < 4) {
                    ::close(fd);
                    return nullptr;
                }
                size_t cpos = 0;
                uint8_t ctx_len = mbody[cpos++];
                if (cpos + ctx_len + 3 > mlen) {
                    ::close(fd);
                    return nullptr;
                }
                cpos += ctx_len;
                size_t list_len =
                    (size_t(mbody[cpos]) << 16) | (size_t(mbody[cpos + 1]) << 8) | mbody[cpos + 2];
                cpos += 3;
                if (cpos + list_len != mlen) {
                    ::close(fd);
                    return nullptr;
                }
                while (cpos + 3 <= mlen) {
                    size_t der_len = (size_t(mbody[cpos]) << 16) |
                                     (size_t(mbody[cpos + 1]) << 8) | mbody[cpos + 2];
                    cpos += 3;
                    if (cpos + der_len + 2 > mlen) {
                        ::close(fd);
                        return nullptr;
                    }
                    const uint8_t* der_ptr = mbody + cpos;
                    X509* x = d2i_X509(nullptr, &der_ptr, static_cast<long>(der_len));
                    if (!x) {
                        ERR_clear_error();
                        ::close(fd);
                        return nullptr;
                    }
                    server_certs.emplace_back(x);
                    cpos += der_len;
                    size_t cert_ext_len = (size_t(mbody[cpos]) << 8) | mbody[cpos + 1];
                    cpos += 2 + cert_ext_len;
                    if (cpos > mlen) {
                        ::close(fd);
                        return nullptr;
                    }
                }
                if (!verify_tls13_cert_chain(server_certs, cfg, sni)) {
                    ::close(fd);
                    return nullptr;
                }
                cert_seen = true;
                transcript.insert(transcript.end(), msg, msg + 4 + mlen);
            } else if (mtype == 15) {  // CertificateVerify
                if (!cert_seen || cert_verify_seen || server_certs.empty() || mlen < 4) {
                    ::close(fd);
                    return nullptr;
                }
                uint16_t sig_scheme = static_cast<uint16_t>((uint16_t(mbody[0]) << 8) | mbody[1]);
                size_t sig_len = (size_t(mbody[2]) << 8) | mbody[3];
                if (4 + sig_len != mlen) {
                    ::close(fd);
                    return nullptr;
                }
                std::vector<uint8_t> thash;
                if (!digest_bytes(md, transcript.data(), transcript.size(), thash)) {
                    ::close(fd);
                    return nullptr;
                }
                bssl::UniquePtr<EVP_PKEY> pkey(X509_get_pubkey(server_certs[0].get()));
                if (!verify_tls13_cert_verify_sig(pkey.get(), sig_scheme, mbody + 4, sig_len,
                                                  thash)) {
                    ::close(fd);
                    return nullptr;
                }
                cert_verify_seen = true;
                transcript.insert(transcript.end(), msg, msg + 4 + mlen);
            } else if (mtype == 20) {  // Finished
                if (!cert_verify_seen || mlen != hash_len) {
                    ::close(fd);
                    return nullptr;
                }
                std::vector<uint8_t> fin_key;
                std::vector<uint8_t> thash;
                if (!tls13_hkdf_expand_label(md, server_hs_secret, "finished", nullptr, 0,
                                             hash_len, fin_key) ||
                    !digest_bytes(md, transcript.data(), transcript.size(), thash)) {
                    ::close(fd);
                    return nullptr;
                }
                uint8_t expected[EVP_MAX_MD_SIZE]{};
                unsigned int expected_len = 0;
                if (!HMAC(md, fin_key.data(), fin_key.size(), thash.data(), thash.size(),
                          expected, &expected_len) ||
                    expected_len != hash_len ||
                    CRYPTO_memcmp(expected, mbody, hash_len) != 0) {
                    ::close(fd);
                    return nullptr;
                }
                transcript.insert(transcript.end(), msg, msg + 4 + mlen);
                server_finished_seen = true;
            } else {
                ::close(fd);
                return nullptr;
            }
            consumed += 4 + mlen;
        }
        hs_stream.erase(hs_stream.begin(), hs_stream.begin() + static_cast<long>(consumed));
        if (server_finished_seen && !hs_stream.empty()) {
            ::close(fd);
            return nullptr;
        }
    }

    if (is_v3 && !v3_server_authenticated) {
        ::close(fd);
        return nullptr;
    }

    // Send Client ChangeCipherSpec + TLS 1.3 Client Finished so the decoy handshake completes.
    std::vector<uint8_t> c_fin_key;
    std::vector<uint8_t> full_thash;
    if (!tls13_hkdf_expand_label(md, client_hs_secret, "finished", nullptr, 0, hash_len,
                                 c_fin_key) ||
        !digest_bytes(md, transcript.data(), transcript.size(), full_thash)) {
        ::close(fd);
        return nullptr;
    }
    uint8_t c_verify[EVP_MAX_MD_SIZE]{};
    unsigned int c_verify_len = 0;
    if (!HMAC(md, c_fin_key.data(), c_fin_key.size(), full_thash.data(), full_thash.size(),
              c_verify, &c_verify_len) ||
        c_verify_len != hash_len) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> c_fin_msg;
    c_fin_msg.reserve(4 + hash_len);
    c_fin_msg.push_back(20);
    c_fin_msg.push_back(0);
    c_fin_msg.push_back(0);
    c_fin_msg.push_back(static_cast<uint8_t>(hash_len));
    c_fin_msg.insert(c_fin_msg.end(), c_verify, c_verify + hash_len);

    std::vector<uint8_t> sealed_fin;
    if (!client_aead.seal_record(kTlsHandshake, c_fin_msg.data(), c_fin_msg.size(), sealed_fin)) {
        ::close(fd);
        return nullptr;
    }

    std::vector<uint8_t> client_flight = {kTlsChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01};
    client_flight.insert(client_flight.end(), sealed_fin.begin(), sealed_fin.end());
    if (!fd_write_all(fd, client_flight.data(), client_flight.size())) {
        ::close(fd);
        return nullptr;
    }

    if (is_v3) {
        HmacSha1 read_mac(cfg.shadowtls_password, server_random, static_cast<uint8_t>('S'));
        HmacSha1 write_mac(cfg.shadowtls_password, server_random, static_cast<uint8_t>('C'));
        return std::make_shared<ShadowTlsV3Transport>(fd, std::move(read_mac),
                                                      std::move(write_mac), v3_hs_hmac);
    }

    auto proof = v2_digest.tag8();
    return std::make_shared<ShadowTlsV2Transport>(fd, std::vector<uint8_t>{}, proof);
}

// ShadowTLS v1 client handshake: TLS 1.2 (max_proto_version = TLS1_2_VERSION) over
// record-bounded memory BIO, then transitions to plaintext TCP stream.
std::shared_ptr<TransportIo> connect_shadowtls_v1(int fd, const AnyTlsLandingConfig& cfg) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ::close(fd);
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);

    std::vector<std::string> protos = cfg.alpn;
    if (protos.empty()) protos = {"h2", "http/1.1"};
    std::vector<uint8_t> alpn_wire;
    for (const auto& p : protos) {
        if (!p.empty() && p.size() <= 255) {
            alpn_wire.push_back(static_cast<uint8_t>(p.size()));
            alpn_wire.insert(alpn_wire.end(), p.begin(), p.end());
        }
    }
    if (!alpn_wire.empty()) {
        SSL_CTX_set_alpn_protos(ctx, alpn_wire.data(), static_cast<unsigned>(alpn_wire.size()));
    }

    if (cfg.insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        if (!cfg.ca_pem.empty()) {
            BIO* cbio = ::BIO_new_mem_buf(cfg.ca_pem.data(), static_cast<int>(cfg.ca_pem.size()));
            bool added = false;
            if (cbio) {
                for (;;) {
                    X509* ca = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
                    if (!ca) break;
                    if (X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca) == 1) added = true;
                    X509_free(ca);
                }
                ERR_clear_error();
                ::BIO_free(cbio);
            }
            if (!added) {
                SSL_CTX_free(ctx);
                ::close(fd);
                return nullptr;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ctx);
        }
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        ::close(fd);
        return nullptr;
    }

    std::string sni = strip_ipv6_brackets(
        !cfg.shadowtls_sni.empty()
            ? cfg.shadowtls_sni
            : (!cfg.server_name.empty() ? cfg.server_name : cfg.address));
    if (!sni.empty()) {
        int fam = dns_wire::ip_literal_family(sni);
        if (fam == 0) SSL_set_tlsext_host_name(ssl, sni.c_str());
        if (!cfg.insecure) {
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
            if (fam != 0) {
                X509_VERIFY_PARAM_set1_ip_asc(param, sni.c_str());
            } else {
                X509_VERIFY_PARAM_set1_host(param, sni.c_str(), sni.size());
            }
        }
    }

    BIO* rbio = ::BIO_new(::BIO_s_mem());
    BIO* wbio = ::BIO_new(::BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) ::BIO_free(rbio);
        if (wbio) ::BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        ::close(fd);
        return nullptr;
    }
    SSL_set_bio(ssl, rbio, wbio);

    bool ok = false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeDeadlineMs);
    for (;;) {
        if (std::chrono::steady_clock::now() >= deadline) break;
        int rc = SSL_connect(ssl);
        int err = (rc == 1) ? SSL_ERROR_NONE : SSL_get_error(ssl, rc);

        size_t pending = ::BIO_ctrl_pending(wbio);
        if (pending > 0) {
            std::vector<uint8_t> out(pending);
            int got = ::BIO_read(wbio, out.data(), static_cast<int>(pending));
            if (got <= 0 || !fd_write_all(fd, out.data(), static_cast<size_t>(got))) {
                break;
            }
        }
        if (rc == 1) {
            ok = true;
            break;
        }
        if (err == SSL_ERROR_WANT_READ) {
            std::vector<uint8_t> rec;
            if (read_tls_record_deadline(fd, rec, deadline) != RecordReadResult::Ok) break;
            if (::BIO_write(rbio, rec.data(), static_cast<int>(rec.size())) !=
                static_cast<int>(rec.size())) {
                break;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            continue;
        } else {
            ERR_clear_error();
            break;
        }
    }

    // Drop SSL state without sending close_notify; AnyTLS continues in plaintext on `fd`.
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    if (!ok) {
        ::close(fd);
        return nullptr;
    }
    return std::make_shared<PlainTcpTransport>(fd);
}

}  // namespace

void apply_v3_xor(uint8_t* bytes, size_t len, const std::array<uint8_t, 32>& mask) {
    if (len == 0) return;

    uint64_t m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    std::memcpy(&m0, mask.data() + 0, 8);
    std::memcpy(&m1, mask.data() + 8, 8);
    std::memcpy(&m2, mask.data() + 16, 8);
    std::memcpy(&m3, mask.data() + 24, 8);

    size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
        std::memcpy(&w0, bytes + i + 0, 8);
        std::memcpy(&w1, bytes + i + 8, 8);
        std::memcpy(&w2, bytes + i + 16, 8);
        std::memcpy(&w3, bytes + i + 24, 8);
        w0 ^= m0;
        w1 ^= m1;
        w2 ^= m2;
        w3 ^= m3;
        std::memcpy(bytes + i + 0, &w0, 8);
        std::memcpy(bytes + i + 8, &w1, 8);
        std::memcpy(bytes + i + 16, &w2, 8);
        std::memcpy(bytes + i + 24, &w3, 8);
    }

    const uint64_t mw[4] = {m0, m1, m2, m3};
    for (size_t k = 0; i + 8 <= len; ++k, i += 8) {
        uint64_t w = 0;
        std::memcpy(&w, bytes + i, 8);
        w ^= mw[k];
        std::memcpy(bytes + i, &w, 8);
    }

    for (; i < len; ++i) {
        bytes[i] ^= mask[i & 31];
    }
}

// --------------------------------------------------------------- HmacSha1 ---

HmacSha1::HmacSha1(const std::string& password) {
    uint8_t key_block[64]{};
    if (password.size() > sizeof key_block) {
        SHA1(reinterpret_cast<const uint8_t*>(password.data()), password.size(), key_block);
    } else if (!password.empty()) {
        std::memcpy(key_block, password.data(), password.size());
    }
    uint8_t ipad[64];
    uint8_t opad[64];
    for (size_t i = 0; i < 64; ++i) {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    SHA1_Init(&inner_);
    SHA1_Update(&inner_, ipad, sizeof ipad);
    SHA1_Init(&outer_base_);
    SHA1_Update(&outer_base_, opad, sizeof opad);
}

HmacSha1::HmacSha1(const std::string& password, const std::array<uint8_t, 32>& random,
                   std::optional<uint8_t> direction)
    : HmacSha1(password) {
    update(random.data(), random.size());
    if (direction.has_value()) {
        uint8_t d = *direction;
        update(&d, 1);
    }
}

void HmacSha1::update(const uint8_t* data, size_t len) {
    if (len > 0 && data != nullptr) {
        SHA1_Update(&inner_, data, len);
    }
}

std::array<uint8_t, 4> HmacSha1::tag4() const {
    SHA_CTX in = inner_;
    SHA_CTX out = outer_base_;
    uint8_t digest[SHA_DIGEST_LENGTH];
    SHA1_Final(digest, &in);
    SHA1_Update(&out, digest, sizeof digest);
    SHA1_Final(digest, &out);
    return {digest[0], digest[1], digest[2], digest[3]};
}

std::array<uint8_t, 8> HmacSha1::tag8() const {
    SHA_CTX in = inner_;
    SHA_CTX out = outer_base_;
    uint8_t digest[SHA_DIGEST_LENGTH];
    SHA1_Final(digest, &in);
    SHA1_Update(&out, digest, sizeof digest);
    SHA1_Final(digest, &out);
    std::array<uint8_t, 8> tag{};
    std::memcpy(tag.data(), digest, 8);
    return tag;
}

// -------------------------------------------------- ClientHello Inspection ---

std::optional<std::string> extract_client_hello_sni(const std::vector<uint8_t>& record) {
    if (record.size() < 5 + 43 || record[0] != kTlsHandshake) return std::nullopt;
    const uint8_t* hello = record.data() + 5;
    size_t len = record.size() - 5;
    if (hello[0] != 0x01) return std::nullopt;
    size_t msg_len = (size_t(hello[1]) << 16) | (size_t(hello[2]) << 8) | size_t(hello[3]);
    if (4 + msg_len > len) return std::nullopt;
    size_t end = 4 + msg_len;

    size_t pos = 4 + 2 + 32;  // version(2) + random(32)
    if (pos >= end) return std::nullopt;
    pos += 1 + hello[pos];  // session_id
    if (pos + 2 > end) return std::nullopt;
    size_t cs_len = (size_t(hello[pos]) << 8) | hello[pos + 1];
    pos += 2 + cs_len;
    if (pos + 1 > end) return std::nullopt;
    pos += 1 + hello[pos];  // compression_methods
    if (pos + 2 > end) return std::nullopt;
    size_t ext_total = (size_t(hello[pos]) << 8) | hello[pos + 1];
    pos += 2;
    if (pos + ext_total > end) return std::nullopt;
    size_t ext_end = pos + ext_total;

    while (pos + 4 <= ext_end) {
        uint16_t etype = static_cast<uint16_t>((uint16_t(hello[pos]) << 8) | hello[pos + 1]);
        uint16_t elen = static_cast<uint16_t>((uint16_t(hello[pos + 2]) << 8) | hello[pos + 3]);
        pos += 4;
        if (pos + elen > ext_end) return std::nullopt;
        if (etype == 0x0000 && elen >= 2) {
            size_t list_len = (size_t(hello[pos]) << 8) | hello[pos + 1];
            if (2 + list_len > elen) return std::nullopt;
            size_t spos = pos + 2;
            size_t send = spos + list_len;
            while (spos + 3 <= send) {
                uint8_t ntype = hello[spos];
                size_t nlen = (size_t(hello[spos + 1]) << 8) | hello[spos + 2];
                spos += 3;
                if (spos + nlen > send) return std::nullopt;
                if (ntype == 0 && nlen > 0) {
                    return std::string(reinterpret_cast<const char*>(hello + spos), nlen);
                }
                spos += nlen;
            }
        }
        pos += elen;
    }
    return std::nullopt;
}

std::optional<std::string> find_shadowtls_v3_password(
    const std::vector<uint8_t>& record, const std::vector<std::string>& passwords) {
    if (record.size() < 5 + kShadowV3SidEnd || record[0] != kTlsHandshake) return std::nullopt;
    const uint8_t* hello = record.data() + 5;
    size_t hello_len = record.size() - 5;
    if (hello[0] != 0x01 || hello[kShadowV3SidOffset - 1] != 32) return std::nullopt;

    const uint8_t* auth = hello + kShadowV3SidEnd - kShadowV3TagLen;
    static constexpr uint8_t kZeros[kShadowV3TagLen] = {0, 0, 0, 0};

    for (const auto& pw : passwords) {
        if (pw.empty()) continue;
        HmacSha1 mac(pw);
        mac.update(hello, kShadowV3SidEnd - kShadowV3TagLen);
        mac.update(kZeros, kShadowV3TagLen);
        mac.update(hello + kShadowV3SidEnd, hello_len - kShadowV3SidEnd);
        auto expected = mac.tag4();
        if (CRYPTO_memcmp(expected.data(), auth, kShadowV3TagLen) == 0) {
            return pw;
        }
    }
    return std::nullopt;
}

// -------------------------------------------------- ShadowTlsV2Transport ---

ShadowTlsV2Transport::ShadowTlsV2Transport(int fd, std::vector<uint8_t> initial_read,
                                           std::optional<std::array<uint8_t, 8>> first_write_proof)
    : fd_(fd), prebuf_(std::move(initial_read)), first_write_proof_(first_write_proof) {}

ShadowTlsV2Transport::~ShadowTlsV2Transport() {
    close();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

ssize_t ShadowTlsV2Transport::read_some(uint8_t* buf, size_t cap) {
    if (cap == 0) return 0;
    if (prebuf_pos_ < prebuf_.size()) {
        size_t n = std::min(cap, prebuf_.size() - prebuf_pos_);
        std::memcpy(buf, prebuf_.data() + prebuf_pos_, n);
        prebuf_pos_ += n;
        if (prebuf_pos_ == prebuf_.size()) {
            std::vector<uint8_t>().swap(prebuf_);
            prebuf_pos_ = 0;
        }
        return static_cast<ssize_t>(n);
    }

    auto read_wire = [this](uint8_t* dst, size_t len) -> ssize_t {
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) return 0;
            ssize_t got = fd_read_some(fd_, dst, len);
            if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                should_retry_idle_eagain()) {
                continue;
            }
            if (got > 0) note_io_activity();
            return got;
        }
    };

    auto refill_rx = [this, &read_wire]() -> ssize_t {
        rx_wire_.ensure_capacity(kTransportRxBufSize);
        ssize_t got = read_wire(rx_wire_.data(), kTransportRxBufSize);
        if (got > 0) {
            rx_pos_ = 0;
            rx_len_ = static_cast<size_t>(got);
        }
        return got;
    };

    uint32_t consec_empty = 0;
    while (record_left_ == 0) {
        if (closed_.load(std::memory_order_acquire)) return 0;
        if (rx_pos_ == rx_len_) {
            ssize_t got = refill_rx();
            if (got == 0) {
                return (head_used_ == 0) ? 0 : -1;
            }
            if (got < 0) return -1;
        }
        size_t take = std::min<size_t>(5 - head_used_, rx_len_ - rx_pos_);
        std::memcpy(head_ + head_used_, rx_wire_.data() + rx_pos_, take);
        rx_pos_ += take;
        head_used_ += take;
        if (head_used_ == 5) {
            head_used_ = 0;
            if (head_[0] == kTlsAlert) return 0;
            if (head_[0] != kTlsApplicationData || head_[1] != 0x03 || head_[2] != 0x03) {
                return -1;
            }
            record_left_ = (size_t(head_[3]) << 8) | size_t(head_[4]);
            if (record_left_ == 0 && ++consec_empty > 32) {
                return -1;
            }
        }
    }

    size_t want = std::min(cap, record_left_);
    if (rx_pos_ < rx_len_) {
        size_t n = std::min(want, rx_len_ - rx_pos_);
        std::memcpy(buf, rx_wire_.data() + rx_pos_, n);
        rx_pos_ += n;
        record_left_ -= n;
        return static_cast<ssize_t>(n);
    }

    if (want >= kTransportRxBufSize) {
        if (closed_.load(std::memory_order_acquire)) return -1;
        ssize_t n = read_wire(buf, want);
        if (n <= 0) return -1;
        record_left_ -= static_cast<size_t>(n);
        return n;
    }

    ssize_t got = refill_rx();
    if (got <= 0) return -1;
    size_t n = std::min(want, rx_len_ - rx_pos_);
    std::memcpy(buf, rx_wire_.data() + rx_pos_, n);
    rx_pos_ += n;
    record_left_ -= n;
    return static_cast<ssize_t>(n);
}

bool ShadowTlsV2Transport::write_locked(const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_acquire)) return false;

    size_t offset = 0;
    while (offset < len) {
        auto proof = first_write_proof_;
        first_write_proof_.reset();
        size_t proof_len = proof.has_value() ? 8 : 0;
        size_t chunk = std::min<size_t>(kMaxTlsPlain - proof_len, len - offset);
        uint16_t rec_len = static_cast<uint16_t>(proof_len + chunk);

        uint8_t hdr[13];
        hdr[0] = kTlsApplicationData;
        hdr[1] = 0x03;
        hdr[2] = 0x03;
        hdr[3] = static_cast<uint8_t>((rec_len >> 8) & 0xFF);
        hdr[4] = static_cast<uint8_t>(rec_len & 0xFF);
        if (proof.has_value()) {
            std::memcpy(hdr + 5, proof->data(), 8);
        }
        if (!fd_writev_all(fd_, hdr, 5 + proof_len, data + offset, chunk)) {
            close();
            return false;
        }
        offset += chunk;
    }
    return true;
}

void ShadowTlsV2Transport::close() {
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }
}

void ShadowTlsV2Transport::clear_read_timeout() {
    enter_steady_idle_mode(fd_, kSessionIdleTimeoutMs);
}

void ShadowTlsV2Transport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_release);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

// -------------------------------------------------- ShadowTlsV3Transport ---

ShadowTlsV3Transport::ShadowTlsV3Transport(int fd, HmacSha1 read_mac, HmacSha1 write_mac,
                                           std::optional<HmacSha1> ignore_mac,
                                           std::vector<uint8_t> initial_read)
    : TransportIo(true, kMaxTlsPlain - kShadowV3TagLen - kFrameHeaderSize),
      fd_(fd),
      read_mac_(std::move(read_mac)),
      ignore_mac_(std::move(ignore_mac)),
      active_in_rx_buf_(false),
      active_pos_(0),
      active_end_(initial_read.size()),
      write_mac_(std::move(write_mac)) {
    if (!initial_read.empty()) {
        rx_wire_.ensure_capacity(initial_read.size());
        std::memcpy(rx_wire_.data(), initial_read.data(), initial_read.size());
    }
}

ShadowTlsV3Transport::~ShadowTlsV3Transport() {
    close();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

ssize_t ShadowTlsV3Transport::read_some(uint8_t* buf, size_t cap) {
    if (cap == 0) return 0;

    auto read_wire = [this](uint8_t* dst, size_t len) -> ssize_t {
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) return 0;
            ssize_t got = fd_read_some(fd_, dst, len);
            if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                should_retry_idle_eagain()) {
                continue;
            }
            if (got > 0) note_io_activity();
            return got;
        }
    };

    size_t rx_refill_size = 16384;
    auto refill_rx = [this, &rx_refill_size, &read_wire]() -> ssize_t {
        rx_buf_.ensure_capacity(rx_refill_size);
        ssize_t got = read_wire(rx_buf_.data(), rx_refill_size);
        if (got > 0) {
            rx_buf_pos_ = 0;
            rx_buf_len_ = static_cast<size_t>(got);
            if (static_cast<size_t>(got) == rx_refill_size && rx_refill_size < 65536) {
                rx_refill_size = 65536;
            }
        }
        return got;
    };

    uint32_t consec_empty = 0;
    while (active_pos_ == active_end_) {
        if (closed_.load(std::memory_order_acquire)) return 0;

        uint8_t hdr[5];
        size_t hdr_have = 0;
        while (hdr_have < 5) {
            if (rx_buf_pos_ == rx_buf_len_) {
                ssize_t got = refill_rx();
                if (got == 0) {
                    return (hdr_have == 0) ? 0 : -1;
                }
                if (got < 0) return -1;
            }
            size_t take = std::min<size_t>(5 - hdr_have, rx_buf_len_ - rx_buf_pos_);
            std::memcpy(hdr + hdr_have, rx_buf_.data() + rx_buf_pos_, take);
            rx_buf_pos_ += take;
            hdr_have += take;
        }

        const size_t body_len = (size_t(hdr[3]) << 8) | size_t(hdr[4]);
        const uint8_t* body = nullptr;
        bool in_rx_buf = false;
        size_t body_offset_in_rx = 0;

        if (rx_buf_len_ - rx_buf_pos_ >= body_len) {
            body_offset_in_rx = rx_buf_pos_;
            body = rx_buf_.data() + body_offset_in_rx;
            rx_buf_pos_ += body_len;
            in_rx_buf = true;
        } else {
            rx_wire_.ensure_capacity(body_len);
            size_t have = rx_buf_len_ - rx_buf_pos_;
            if (have > 0) {
                std::memcpy(rx_wire_.data(), rx_buf_.data() + rx_buf_pos_, have);
                rx_buf_pos_ = rx_buf_len_;
            }
            while (have < body_len) {
                size_t rem = body_len - have;
                if (rem >= kTransportRxBufSize) {
                    ssize_t got = read_wire(rx_wire_.data() + have, rem);
                    if (got <= 0) return -1;
                    have += static_cast<size_t>(got);
                } else {
                    ssize_t got = refill_rx();
                    if (got <= 0) return -1;
                    size_t take = std::min(rem, rx_buf_len_ - rx_buf_pos_);
                    std::memcpy(rx_wire_.data() + have, rx_buf_.data() + rx_buf_pos_, take);
                    rx_buf_pos_ += take;
                    have += take;
                }
            }
            body = rx_wire_.data();
            in_rx_buf = false;
        }

        if (hdr[0] == kTlsAlert) return 0;

        if (ignore_mac_.has_value()) {
            if (verify_v3_record_parts(*ignore_mac_, hdr, body, body_len, /*chained=*/false)) {
                if (++consec_empty > 32) return -1;
                continue;
            }
            ignore_mac_.reset();
        }

        if (!verify_v3_record_parts(read_mac_, hdr, body, body_len, /*chained=*/true)) {
            return -1;
        }

        if (body_len > kShadowV3TagLen) {
            active_in_rx_buf_ = in_rx_buf;
            if (in_rx_buf) {
                active_pos_ = body_offset_in_rx + kShadowV3TagLen;
                active_end_ = body_offset_in_rx + body_len;
            } else {
                active_pos_ = kShadowV3TagLen;
                active_end_ = body_len;
            }
        } else if (++consec_empty > 32) {
            return -1;
        }
    }

    const uint8_t* src = (active_in_rx_buf_ ? rx_buf_.data() : rx_wire_.data()) + active_pos_;
    size_t n = std::min(cap, active_end_ - active_pos_);
    std::memcpy(buf, src, n);
    active_pos_ += n;
    return static_cast<ssize_t>(n);
}

bool ShadowTlsV3Transport::write_locked(const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_acquire)) return false;

    constexpr size_t kMaxPayload = kMaxTlsPlain - kShadowV3TagLen;
    size_t offset = 0;
    while (offset < len) {
        uint8_t hdrs[kMaxBatchRecords][5 + kShadowV3TagLen];
        iovec iov[kMaxBatchRecords * 2];
        int niov = 0;
        for (size_t i = 0; i < kMaxBatchRecords && offset < len; ++i) {
            const size_t chunk = std::min<size_t>(kMaxPayload, len - offset);
            write_mac_.update(data + offset, chunk);
            auto tag = write_mac_.tag4();
            write_mac_.update(tag.data(), tag.size());

            const uint16_t rec_len = static_cast<uint16_t>(kShadowV3TagLen + chunk);
            hdrs[i][0] = kTlsApplicationData;
            hdrs[i][1] = 0x03;
            hdrs[i][2] = 0x03;
            hdrs[i][3] = static_cast<uint8_t>((rec_len >> 8) & 0xFF);
            hdrs[i][4] = static_cast<uint8_t>(rec_len & 0xFF);
            std::memcpy(hdrs[i] + 5, tag.data(), kShadowV3TagLen);

            iov[niov].iov_base = hdrs[i];
            iov[niov].iov_len = sizeof hdrs[i];
            ++niov;
            iov[niov].iov_base = const_cast<uint8_t*>(data + offset);
            iov[niov].iov_len = chunk;
            ++niov;
            offset += chunk;
        }
        if (!fd_writev_list_all(fd_, iov, niov)) {
            close();
            return false;
        }
    }
    return true;
}

void ShadowTlsV3Transport::close() {
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }
}

void ShadowTlsV3Transport::clear_read_timeout() {
    enter_steady_idle_mode(fd_, kSessionIdleTimeoutMs);
}

void ShadowTlsV3Transport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_release);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

// -------------------------------------------------- ShadowTlsReplayCache ----

ShadowTlsReplayCache::ShadowTlsReplayCache(size_t max_entries, int64_t window_ms)
    : max_entries_(std::max<size_t>(1, max_entries)),
      window_ms_(std::max<int64_t>(1, window_ms)) {}

int64_t ShadowTlsReplayCache::default_now_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool ShadowTlsReplayCache::check_and_insert_client_hello(const std::vector<uint8_t>& record,
                                                         int64_t now_ms) {
    if (record.size() < 5 + kShadowV3SidEnd || record[0] != kTlsHandshake) return false;
    const uint8_t* hello = record.data() + 5;
    if (hello[0] != 0x01 || hello[kShadowV3SidOffset - 1] != 32) return false;

    // Hash contiguous `client_random[32] | session_id_len(0x20) | session_id[32]`.
    const auto digest = sha256_bytes(hello + 6, 32 + 1 + 32);

    std::lock_guard<std::mutex> lock(mutex_);
    while (!order_.empty() && (now_ms - order_.front().seen_ms) >= window_ms_) {
        seen_.erase(order_.front().digest);
        order_.pop_front();
    }
    if (seen_.find(digest) != nullptr) {
        return false;
    }
    while (order_.size() >= max_entries_) {
        seen_.erase(order_.front().digest);
        order_.pop_front();
    }
    seen_.insert_or_assign(digest, now_ms);
    order_.push_back(Entry{digest, now_ms});
    return true;
}

// -------------------------------------------------- Server Accept & Fallback -

std::shared_ptr<TransportIo> accept_shadowtls_server(int client_fd,
                                                     const ShadowTlsServerConfig& config,
                                                     const std::vector<std::string>& passwords,
                                                     const DnsResolver* dns,
                                                     const HasPasswordPrefixFn& has_user_prefix,
                                                     ShadowTlsReplayCache* replay_cache) {
    if (client_fd < 0) return nullptr;
    set_tcp_defaults(client_fd);
    set_socket_timeouts(client_fd, kHandshakeTimeoutMs);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeDeadlineMs);

    auto close_both = [](int /*cfd*/, int tfd) {
        if (tfd >= 0) ::close(tfd);
    };

    // Read initial 5 bytes to determine whether the incoming stream is a TLS ClientHello.
    uint8_t hdr[5]{};
    ssize_t first_got = fd_read_some_deadline(client_fd, hdr, sizeof hdr, deadline);
    if (first_got <= 0) {
        return nullptr;
    }

    int target_fd = dial_tcp_host(config.handshake_host, config.handshake_port, dns);
    if (target_fd < 0) {
        return nullptr;
    }

    std::vector<uint8_t> initial(hdr, hdr + first_got);
    auto non_tls_prefix = [&]() {
        return initial[0] != kTlsHandshake ||
               (initial.size() >= 2 && initial[1] != 0x03) ||
               (initial.size() >= 3 && initial[2] > 0x04);
    };
    while (initial.size() < 5) {
        if (non_tls_prefix()) {
            run_fallback_relay(client_fd, target_fd, initial.data(), initial.size());
            close_both(client_fd, target_fd);
            return nullptr;
        }
        uint8_t rem[5]{};
        ssize_t n = fd_read_some_deadline(client_fd, rem, 5 - initial.size(), deadline);
        if (n <= 0) {
            run_fallback_relay(client_fd, target_fd, initial.data(), initial.size());
            close_both(client_fd, target_fd);
            return nullptr;
        }
        initial.insert(initial.end(), rem, rem + n);
    }

    if (non_tls_prefix()) {
        run_fallback_relay(client_fd, target_fd, initial.data(), initial.size());
        close_both(client_fd, target_fd);
        return nullptr;
    }

    size_t ch_body_len = (size_t(initial[3]) << 8) | size_t(initial[4]);
    initial.resize(5 + ch_body_len);
    size_t have = 5;
    while (have < initial.size()) {
        ssize_t n =
            fd_read_some_deadline(client_fd, initial.data() + have, initial.size() - have, deadline);
        if (n <= 0) {
            run_fallback_relay(client_fd, target_fd, initial.data(), have);
            close_both(client_fd, target_fd);
            return nullptr;
        }
        have += static_cast<size_t>(n);
    }

    auto sni = extract_client_hello_sni(initial);
    if (!sni_matches_allowlist(sni, config.strict_sni)) {
        run_fallback_relay(client_fd, target_fd, initial.data(), initial.size());
        close_both(client_fd, target_fd);
        return nullptr;
    }

    // ----------------------------- ShadowTLS v1 -----------------------------
    if (config.version == 1) {
        if (!fd_write_all(target_fd, initial.data(), initial.size())) {
            close_both(client_fd, target_fd);
            return nullptr;
        }
        std::vector<uint8_t> server_first;
        if (read_tls_record_deadline(target_fd, server_first, deadline) != RecordReadResult::Ok ||
            !fd_write_all(client_fd, server_first.data(), server_first.size())) {
            close_both(client_fd, target_fd);
            return nullptr;
        }
        // ShadowTLS v1 clients always negotiate TLS 1.2; any TLS 1.3 or non-Handshake
        // ServerHello is an unauthenticated client and falls back transparently.
        if (server_first[0] != kTlsHandshake || is_tls13_server_hello(server_first)) {
            run_fallback_relay(client_fd, target_fd);
            close_both(client_fd, target_fd);
            return nullptr;
        }

        // Relay remaining TLS 1.2 handshake records until both directions complete CCS + Finished.
        std::atomic<bool> down_fallback{false};
        auto down = try_start_relay([&]() {
            bool ccs = false;
            for (;;) {
                std::vector<uint8_t> frame;
                if (read_tls_record_deadline(target_fd, frame, deadline) != RecordReadResult::Ok) {
                    down_fallback.store(true, std::memory_order_release);
                    return;
                }
                if (!fd_write_all(client_fd, frame.data(), frame.size())) {
                    down_fallback.store(true, std::memory_order_release);
                    return;
                }
                if (frame[0] == kTlsChangeCipherSpec && !ccs) {
                    ccs = true;
                } else if ((frame[0] == kTlsChangeCipherSpec || frame[0] == kTlsHandshake) &&
                           ccs) {
                    return;
                } else if (frame[0] == kTlsHandshake && !ccs) {
                    continue;
                } else {
                    down_fallback.store(true, std::memory_order_release);
                    return;
                }
            }
        });
        if (!down.joinable()) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        bool up_ccs = false;
        bool up_ok = true;
        bool up_eof = false;
        for (;;) {
            std::vector<uint8_t> frame;
            auto rr = read_tls_record_deadline(client_fd, frame, deadline);
            if (rr != RecordReadResult::Ok) {
                up_ok = false;
                up_eof = (rr == RecordReadResult::CleanEof);
                break;
            }
            if (!fd_write_all(target_fd, frame.data(), frame.size())) {
                up_ok = false;
                break;
            }
            if (frame[0] == kTlsChangeCipherSpec && !up_ccs) {
                up_ccs = true;
            } else if ((frame[0] == kTlsChangeCipherSpec || frame[0] == kTlsHandshake) && up_ccs) {
                break;
            } else if (frame[0] == kTlsHandshake && !up_ccs) {
                continue;
            } else {
                up_ok = false;
                break;
            }
        }
        if (up_eof) {
            ::shutdown(target_fd, SHUT_WR);
        }
        down.join();

        if (!up_ok || down_fallback.load(std::memory_order_acquire)) {
            if (!up_eof) {
                run_fallback_relay(client_fd, target_fd);
            } else {
                ::shutdown(client_fd, SHUT_WR);
            }
            close_both(client_fd, target_fd);
            return nullptr;
        }

        // Distinguish an authenticated AnyTLS client (first 32 bytes = sha256(user_password))
        // from an unauthenticated TLS 1.2 client without inspecting partial prefixes (which
        // would create a byte-by-byte oracle on the 32-byte digest) or dropping target bytes.
        std::vector<uint8_t> auth_prefix;
        auth_prefix.reserve(32);
        while (auth_prefix.size() < 32) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                if (!auth_prefix.empty()) {
                    run_fallback_relay(client_fd, target_fd, auth_prefix.data(),
                                       auth_prefix.size());
                }
                close_both(client_fd, target_fd);
                return nullptr;
            }
            auto rem_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            const int64_t cap_ms = auth_prefix.empty() ? kHandshakeDeadlineMs : 200;
            int wait_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, cap_ms));
            pollfd pfds[2]{};
            pfds[0].fd = client_fd;
            pfds[0].events = POLLIN;
            pfds[1].fd = target_fd;
            pfds[1].events = POLLIN;
            int prc = 0;
            do {
                prc = ::poll(pfds, 2, wait_ms);
            } while (prc < 0 && errno == EINTR);
            if (prc == 0) {
                if (!auth_prefix.empty()) {
                    run_fallback_relay(client_fd, target_fd, auth_prefix.data(),
                                       auth_prefix.size());
                }
                close_both(client_fd, target_fd);
                return nullptr;
            }
            if (prc < 0) {
                close_both(client_fd, target_fd);
                return nullptr;
            }
            if (pfds[1].revents & (POLLIN | POLLHUP)) {
                run_fallback_relay(client_fd, target_fd, auth_prefix.data(), auth_prefix.size());
                close_both(client_fd, target_fd);
                return nullptr;
            }
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                uint8_t chunk[32]{};
                ssize_t n = fd_read_some_deadline(client_fd, chunk, 32 - auth_prefix.size(),
                                                  deadline);
                if (n <= 0) {
                    run_fallback_relay(client_fd, target_fd, auth_prefix.data(),
                                       auth_prefix.size());
                    close_both(client_fd, target_fd);
                    return nullptr;
                }
                auth_prefix.insert(auth_prefix.end(), chunk, chunk + n);
            }
        }
        if (!has_user_prefix || !has_user_prefix(auth_prefix.data(), 32)) {
            run_fallback_relay(client_fd, target_fd, auth_prefix.data(), auth_prefix.size());
            close_both(client_fd, target_fd);
            return nullptr;
        }

        ::shutdown(target_fd, SHUT_RDWR);
        ::close(target_fd);
        return std::make_shared<PlainTcpTransport>(client_fd, std::move(auth_prefix));
    }

    // ----------------------------- ShadowTLS v2 -----------------------------
    if (config.version == 2) {
        if (!fd_write_all(target_fd, initial.data(), initial.size())) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        struct PwHashState {
            HmacSha1 digest;
            std::deque<std::array<uint8_t, 8>> recent_tags;
            uint8_t hdr_buf[5]{};
            size_t hdr_have{0};
            size_t body_rem{0};
            bool tls_sync{true};

            explicit PwHashState(const std::string& pw) : digest(pw) {}

            void push_tag(const std::array<uint8_t, 8>& t) {
                if (!recent_tags.empty() && recent_tags.back() == t) return;
                if (recent_tags.size() >= 64) recent_tags.pop_front();
                recent_tags.push_back(t);
            }

            void feed(const uint8_t* data, size_t len) {
                size_t pos = 0;
                while (pos < len) {
                    if (!tls_sync) {
                        digest.update(data + pos, len - pos);
                        push_tag(digest.tag8());
                        return;
                    }
                    if (body_rem > 0) {
                        size_t take = std::min(body_rem, len - pos);
                        digest.update(data + pos, take);
                        pos += take;
                        body_rem -= take;
                        if (body_rem == 0) {
                            push_tag(digest.tag8());
                        }
                        continue;
                    }
                    size_t take = std::min<size_t>(5 - hdr_have, len - pos);
                    std::memcpy(hdr_buf + hdr_have, data + pos, take);
                    digest.update(data + pos, take);
                    hdr_have += take;
                    pos += take;
                    if (hdr_have == 5) {
                        hdr_have = 0;
                        if (!looks_like_tls_record_header(hdr_buf)) {
                            tls_sync = false;
                            push_tag(digest.tag8());
                        } else {
                            body_rem = (size_t(hdr_buf[3]) << 8) | size_t(hdr_buf[4]);
                            if (body_rem == 0) {
                                push_tag(digest.tag8());
                            }
                        }
                    }
                }
            }
        };

        std::mutex hash_mutex;
        std::mutex client_tx_mutex;
        std::vector<PwHashState> states;
        states.reserve(passwords.size());
        for (const auto& pw : passwords) {
            if (!pw.empty()) states.emplace_back(pw);
        }
        std::vector<uint8_t> first_srv_rec;
        bool first_srv_done = false;
        bool server_is_tls13 = false;

        std::atomic<bool> stop_down{false};
        std::atomic<bool> authenticated{false};
        auto down = try_start_relay([&]() {
            uint8_t buf[16 * 1024];
            while (!stop_down.load(std::memory_order_acquire)) {
                if (std::chrono::steady_clock::now() >= deadline) break;
                pollfd pfd{};
                pfd.fd = target_fd;
                pfd.events = POLLIN;
                int prc = ::poll(&pfd, 1, 50);
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (prc == 0) continue;
                ssize_t n = fd_read_some(target_fd, buf, sizeof buf);
                if (n <= 0) break;

                {
                    std::lock_guard<std::mutex> hlock(hash_mutex);
                    if (!first_srv_done) {
                        const size_t cap_need =
                            (first_srv_rec.size() >= 5)
                                ? (5 + ((size_t(first_srv_rec[3]) << 8) | first_srv_rec[4]))
                                : 16389;
                        if (first_srv_rec.size() < cap_need) {
                            const size_t take =
                                std::min(static_cast<size_t>(n), cap_need - first_srv_rec.size());
                            first_srv_rec.insert(first_srv_rec.end(), buf, buf + take);
                        }
                        if (first_srv_rec.size() >= 5) {
                            const size_t rec_total =
                                5 + ((size_t(first_srv_rec[3]) << 8) | first_srv_rec[4]);
                            if (first_srv_rec.size() >= rec_total) {
                                first_srv_rec.resize(rec_total);
                                server_is_tls13 = is_tls13_server_hello(first_srv_rec);
                                std::vector<uint8_t>().swap(first_srv_rec);
                                first_srv_done = true;
                            }
                        }
                    }
                    for (auto& st : states) {
                        st.feed(buf, static_cast<size_t>(n));
                    }
                }

                std::lock_guard<std::mutex> tlock(client_tx_mutex);
                if (stop_down.load(std::memory_order_acquire)) break;
                if (!fd_write_all(client_fd, buf, static_cast<size_t>(n))) break;
            }
        });
        if (!down.joinable()) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        std::vector<uint8_t> first_anytls;
        std::vector<uint8_t> deferred_to_target;
        std::vector<uint8_t> fallback_pending;
        bool client_half_closed = false;
        int app_records = 0;

        auto flush_deferred = [&]() -> bool {
            if (deferred_to_target.empty()) return true;
            const bool ok =
                fd_write_all(target_fd, deferred_to_target.data(), deferred_to_target.size());
            deferred_to_target.clear();
            return ok;
        };

        for (;;) {
            uint8_t rhdr[5]{};
            ssize_t hgot = fd_read_some_deadline(client_fd, rhdr, sizeof rhdr, deadline);
            if (hgot == 0) {
                client_half_closed = true;
                break;
            }
            if (hgot < 0) {
                break;
            }
            std::vector<uint8_t> frame(rhdr, rhdr + hgot);
            bool header_ok = true;
            while (frame.size() < 5) {
                uint8_t tmp[5]{};
                ssize_t n =
                    fd_read_some_deadline(client_fd, tmp, 5 - frame.size(), deadline);
                if (n <= 0) {
                    if (n == 0) client_half_closed = true;
                    header_ok = false;
                    break;
                }
                frame.insert(frame.end(), tmp, tmp + n);
            }
            if (!header_ok || !looks_like_tls_record_header(frame.data())) {
                fallback_pending = std::move(frame);
                break;
            }
            size_t body_len = (size_t(frame[3]) << 8) | size_t(frame[4]);
            frame.resize(5 + body_len);
            size_t have = 5;
            while (have < frame.size()) {
                ssize_t n = fd_read_some_deadline(client_fd, frame.data() + have,
                                                  frame.size() - have, deadline);
                if (n <= 0) {
                    if (n == 0) client_half_closed = true;
                    frame.resize(have);
                    fallback_pending = std::move(frame);
                    break;
                }
                have += static_cast<size_t>(n);
            }
            if (!fallback_pending.empty()) {
                break;
            }

            bool is_tls13 = false;
            if (frame[0] == kTlsApplicationData) {
                bool matched = false;
                {
                    std::lock_guard<std::mutex> hlock(hash_mutex);
                    is_tls13 = server_is_tls13;
                    if (frame.size() >= 5 + 8) {
                        const uint8_t* proof = frame.data() + 5;
                        for (const auto& st : states) {
                            for (auto it = st.recent_tags.rbegin(); it != st.recent_tags.rend();
                                 ++it) {
                                if (CRYPTO_memcmp(it->data(), proof, 8) == 0) {
                                    matched = true;
                                    break;
                                }
                            }
                            if (matched) break;
                        }
                    }
                }
                if (matched) {
                    {
                        std::lock_guard<std::mutex> tlock(client_tx_mutex);
                        stop_down.store(true, std::memory_order_release);
                    }
                    authenticated.store(true, std::memory_order_release);
                    first_anytls.assign(frame.begin() + 5 + 8, frame.end());
                    break;
                }
                ++app_records;

                // Hold TLS 1.3 ClientFinished briefly before forwarding to `target_fd`
                // so the decoy server cannot emit NewSessionTicket or an HTTP/2 SETTINGS
                // preface onto `client_fd` ahead of an authenticated client's v2 proof.
                if (is_tls13 && app_records == 1) {
                    deferred_to_target.insert(deferred_to_target.end(), frame.begin(), frame.end());
                    auto now = std::chrono::steady_clock::now();
                    if (now < deadline) {
                        auto rem_ms =
                            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                                .count();
                        int peek_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, 250));
                        pollfd pfd{client_fd, POLLIN, 0};
                        int prc = 0;
                        do {
                            prc = ::poll(&pfd, 1, peek_ms);
                        } while (prc < 0 && errno == EINTR);
                        if (prc > 0) continue;
                    }
                    if (!flush_deferred()) break;
                    continue;
                }
            }

            if (!flush_deferred() || !fd_write_all(target_fd, frame.data(), frame.size())) {
                break;
            }
            if (app_records > 2) {
                break;
            }
        }

        if (authenticated.load(std::memory_order_acquire)) {
            ::shutdown(target_fd, SHUT_RDWR);
            down.join();
            ::close(target_fd);
            return std::make_shared<ShadowTlsV2Transport>(client_fd, std::move(first_anytls));
        }

        if (!fallback_pending.empty()) {
            deferred_to_target.insert(deferred_to_target.end(), fallback_pending.begin(),
                                      fallback_pending.end());
            fallback_pending.clear();
        }

        if (client_half_closed) {
            (void)flush_deferred();
            ::shutdown(target_fd, SHUT_WR);
            down.join();
            ::shutdown(client_fd, SHUT_WR);
            close_both(client_fd, target_fd);
            return nullptr;
        }

        {
            std::lock_guard<std::mutex> tlock(client_tx_mutex);
            stop_down.store(true, std::memory_order_release);
        }
        down.join();
        run_fallback_relay(client_fd, target_fd, deferred_to_target.data(),
                           deferred_to_target.size());
        close_both(client_fd, target_fd);
        return nullptr;
    }

    // ----------------------------- ShadowTLS v3 -----------------------------
    if (config.version == 3) {
        static ShadowTlsReplayCache default_replay_cache;
        ShadowTlsReplayCache& active_replay_cache =
            replay_cache ? *replay_cache : default_replay_cache;
        auto matched_pw = find_shadowtls_v3_password(initial, passwords);
        if (!matched_pw.has_value() ||
            !active_replay_cache.check_and_insert_client_hello(initial)) {
            run_fallback_relay(client_fd, target_fd, initial.data(), initial.size());
            close_both(client_fd, target_fd);
            return nullptr;
        }

        if (!fd_write_all(target_fd, initial.data(), initial.size())) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        std::vector<uint8_t> server_hello;
        if (read_tls_record_deadline(target_fd, server_hello, deadline) != RecordReadResult::Ok ||
            !fd_write_all(client_fd, server_hello.data(), server_hello.size())) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        auto server_random = extract_server_random(server_hello);
        if (!server_random.has_value()) {
            run_fallback_relay(client_fd, target_fd);
            close_both(client_fd, target_fd);
            return nullptr;
        }

        // Handle TLS 1.3 HelloRetryRequest (HRR): relay optional CCS and ClientHello2,
        // then extract the real server_random from ServerHello2.
        if (is_hrr_random(*server_random)) {
            bool got_ch2 = false;
            int hrr_relay_records = 0;
            while (!got_ch2 && hrr_relay_records < 6) {
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    close_both(client_fd, target_fd);
                    return nullptr;
                }
                auto rem_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                int wait_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, kHandshakeDeadlineMs));
                pollfd pfds[2]{};
                pfds[0].fd = client_fd;
                pfds[0].events = POLLIN;
                pfds[1].fd = target_fd;
                pfds[1].events = POLLIN;
                int prc = 0;
                do {
                    prc = ::poll(pfds, 2, wait_ms);
                } while (prc < 0 && errno == EINTR);
                if (prc <= 0) {
                    close_both(client_fd, target_fd);
                    return nullptr;
                }
                if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
                    std::vector<uint8_t> srv_rec;
                    if (read_tls_record_deadline(target_fd, srv_rec, deadline) !=
                            RecordReadResult::Ok ||
                        !fd_write_all(client_fd, srv_rec.data(), srv_rec.size())) {
                        close_both(client_fd, target_fd);
                        return nullptr;
                    }
                    ++hrr_relay_records;
                    if (srv_rec[0] != kTlsChangeCipherSpec) {
                        run_fallback_relay(client_fd, target_fd);
                        close_both(client_fd, target_fd);
                        return nullptr;
                    }
                }
                if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                    std::vector<uint8_t> cli_rec;
                    if (read_tls_record_deadline(client_fd, cli_rec, deadline) !=
                            RecordReadResult::Ok ||
                        !fd_write_all(target_fd, cli_rec.data(), cli_rec.size())) {
                        close_both(client_fd, target_fd);
                        return nullptr;
                    }
                    ++hrr_relay_records;
                    if (cli_rec[0] == kTlsHandshake) {
                        got_ch2 = true;
                    } else if (cli_rec[0] != kTlsChangeCipherSpec) {
                        run_fallback_relay(client_fd, target_fd);
                        close_both(client_fd, target_fd);
                        return nullptr;
                    }
                }
            }
            if (!got_ch2) {
                close_both(client_fd, target_fd);
                return nullptr;
            }

            bool got_sh2 = false;
            for (int tries = 0; tries < 4; ++tries) {
                if (read_tls_record_deadline(target_fd, server_hello, deadline) !=
                        RecordReadResult::Ok ||
                    !fd_write_all(client_fd, server_hello.data(), server_hello.size())) {
                    close_both(client_fd, target_fd);
                    return nullptr;
                }
                if (server_hello[0] == kTlsChangeCipherSpec) continue;
                if (server_hello[0] == kTlsHandshake) {
                    got_sh2 = true;
                    break;
                }
                run_fallback_relay(client_fd, target_fd);
                close_both(client_fd, target_fd);
                return nullptr;
            }
            if (!got_sh2) {
                close_both(client_fd, target_fd);
                return nullptr;
            }
            server_random = extract_server_random(server_hello);
            if (!server_random.has_value() || is_hrr_random(*server_random)) {
                run_fallback_relay(client_fd, target_fd);
                close_both(client_fd, target_fd);
                return nullptr;
            }
        }

        // If the decoy server downgraded to TLS 1.2 (not TLS 1.3), do NOT XOR-modify
        // ApplicationData records; transparently fall back like ihciah/shadow-tls v3.
        if (!is_tls13_server_hello(server_hello)) {
            run_fallback_relay(client_fd, target_fd);
            close_both(client_fd, target_fd);
            return nullptr;
        }

        HmacSha1 initial_c_mac(*matched_pw, *server_random, static_cast<uint8_t>('C'));
        HmacSha1 hs_mac(*matched_pw, *server_random, std::nullopt);
        const auto xor_mask = derive_v3_xor_key(*matched_pw, *server_random);

        std::mutex client_tx_mutex;
        std::atomic<bool> switched{false};

        auto down = try_start_relay([&]() {
            std::vector<uint8_t> frame;
            for (;;) {
                if (read_tls_record_deadline(target_fd, frame, deadline) != RecordReadResult::Ok) {
                    break;
                }

                std::lock_guard<std::mutex> lock(client_tx_mutex);
                if (switched.load(std::memory_order_acquire)) break;

                if (frame[0] == kTlsApplicationData) {
                    size_t body_len = frame.size() - 5;
                    if (body_len + kShadowV3TagLen > 0xFFFF) break;
                    apply_v3_xor(frame.data() + 5, body_len, xor_mask);
                    hs_mac.update(frame.data() + 5, body_len);
                    auto t = hs_mac.tag4();
                    uint16_t tagged_len = static_cast<uint16_t>(body_len + kShadowV3TagLen);
                    uint8_t header[9] = {kTlsApplicationData,
                                         frame[1],
                                         frame[2],
                                         static_cast<uint8_t>((tagged_len >> 8) & 0xFF),
                                         static_cast<uint8_t>(tagged_len & 0xFF),
                                         t[0],
                                         t[1],
                                         t[2],
                                         t[3]};
                    if (!fd_writev_all(client_fd, header, sizeof header, frame.data() + 5,
                                       body_len)) {
                        break;
                    }
                } else {
                    if (!fd_write_all(client_fd, frame.data(), frame.size())) break;
                }
            }
        });
        if (!down.joinable()) {
            close_both(client_fd, target_fd);
            return nullptr;
        }

        std::optional<HmacSha1> active_read_mac;
        std::vector<uint8_t> first_anytls;
        std::vector<uint8_t> frame;
        int unauth_app_records = 0;
        for (;;) {
            if (read_tls_record_deadline(client_fd, frame, deadline) != RecordReadResult::Ok) {
                break;
            }
            HmacSha1 candidate(initial_c_mac);
            if (frame.size() >= 5 + kShadowV3TagLen &&
                verify_v3_record(candidate, frame, /*chained=*/true)) {
                {
                    std::lock_guard<std::mutex> lock(client_tx_mutex);
                    switched.store(true, std::memory_order_release);
                }
                active_read_mac.emplace(std::move(candidate));
                first_anytls.assign(frame.begin() + 5 + kShadowV3TagLen, frame.end());
                break;
            }
            if (frame[0] == kTlsApplicationData) {
                ++unauth_app_records;
                if (unauth_app_records > kMaxV3HandshakeAppRecords) {
                    break;
                }
            }
            if (!fd_write_all(target_fd, frame.data(), frame.size())) {
                break;
            }
        }

        ::shutdown(target_fd, SHUT_RDWR);
        down.join();
        ::close(target_fd);

        if (!active_read_mac.has_value()) {
            return nullptr;
        }

        HmacSha1 write_mac(*matched_pw, *server_random, static_cast<uint8_t>('S'));
        return std::make_shared<ShadowTlsV3Transport>(client_fd, std::move(*active_read_mac),
                                                      std::move(write_mac), std::nullopt,
                                                      std::move(first_anytls));
    }

    close_both(client_fd, target_fd);
    return nullptr;
}

std::shared_ptr<TransportIo> connect_shadowtls_client(int fd, const AnyTlsLandingConfig& config) {
    if (fd < 0) return nullptr;
    switch (config.shadowtls_version) {
        case 1:
            return connect_shadowtls_v1(fd, config);
        case 2:
        case 3:
            return connect_shadowtls_v2_or_v3(fd, config);
        default:
            ::close(fd);
            return nullptr;
    }
}

}  // namespace kerlico::anytls_internal
