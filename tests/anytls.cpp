// AnyTLS inbound + landing client end-to-end tests:
//   1. Baseline official wire format client (TLS + sha256 auth + session frames)
//   2. Split auth header, cmdWaste, cmdHeartRequest/Response, v=2 negotiation,
//      multiple concurrent streams on a single session, UoT v1 & v2 non-connect, IPv6
//   3. make_anytls_landing <-> AnyTlsInbound over TLS (TCP, UoT v2 UDP, CA verify,
//      large transfers, wrong password rejection, node -> Outbound landing -> node)
//   4. AnyTLS + ShadowTLS v1, v2, and v3: authenticated E2E TCP/UDP relay AND
//      transparent fallback of unauthenticated TLS clients to the handshake server.

#include "../anytls.hpp"
#include "../shadowtls.hpp"
#include "../wire.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace kerlico;

namespace {

constexpr uint8_t kCmdWaste = 0;
constexpr uint8_t kCmdSyn = 1;
constexpr uint8_t kCmdPsh = 2;
constexpr uint8_t kCmdFin = 3;
constexpr uint8_t kCmdSettings = 4;
constexpr uint8_t kCmdUpdatePaddingScheme = 6;
constexpr uint8_t kCmdSynAck = 7;
constexpr uint8_t kCmdHeartRequest = 8;
constexpr uint8_t kCmdHeartResponse = 9;
constexpr uint8_t kCmdServerSettings = 10;

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

std::optional<uint16_t> free_port_v6() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;
    int yes = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes);
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0) {
        ::close(fd);
        return std::nullopt;
    }
    sockaddr_in6 bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin6_port);
    ::close(fd);
    return port;
}

uint16_t start_echo() {
    for (int attempt = 0; attempt < 10; ++attempt) {
        uint16_t port = free_port();
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 32) < 0) {
            ::close(fd);
            continue;
        }
        std::thread([fd]() {
            for (;;) {
                int client = ::accept(fd, nullptr, nullptr);
                if (client < 0) break;
                std::thread([client]() {
                    uint8_t buffer[16 * 1024];
                    for (;;) {
                        ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                        if (n <= 0) break;
                        size_t done = 0;
                        while (done < static_cast<size_t>(n)) {
                            ssize_t w = ::send(client, buffer + done,
                                               static_cast<size_t>(n) - done, 0);
                            if (w <= 0) break;
                            done += static_cast<size_t>(w);
                        }
                    }
                    ::close(client);
                }).detach();
            }
            ::close(fd);
        }).detach();
        return port;
    }
    assert(false && "failed to bind TCP echo server");
    return 0;
}

uint16_t start_udp_echo(const std::string& prefix = "") {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
    sockaddr_in bound{};
    socklen_t len = sizeof bound;
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin_port);

    std::thread([fd, prefix]() {
        uint8_t buf[65536];
        for (;;) {
            sockaddr_in peer{};
            socklen_t plen = sizeof peer;
            ssize_t n =
                ::recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (n < 0) break;
            std::vector<uint8_t> reply(prefix.begin(), prefix.end());
            reply.insert(reply.end(), buf, buf + n);
            ::sendto(fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
        }
        ::close(fd);
    }).detach();
    return port;
}

// Local TLS 1.2/1.3 decoy handshake server for ShadowTLS tests.
// Any authenticated TLS application traffic reaching it receives "DECOY:" + payload.
struct DecoyTlsServer {
    int listen_fd{-1};
    uint16_t port{0};
    SSL_CTX* ctx{nullptr};
    std::atomic<bool> stopping{false};
    std::atomic<int> fallback_hits{0};
    std::thread thread;

    bool start(const std::string& cert_pem, const std::string& key_pem) {
        ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) return false;
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

        BIO* cbio = ::BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
        X509* x = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
        ::BIO_free(cbio);
        if (!x || SSL_CTX_use_certificate(ctx, x) != 1) {
            if (x) X509_free(x);
            return false;
        }
        X509_free(x);

        BIO* kbio = ::BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
        ::BIO_free(kbio);
        if (!pkey || SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
            if (pkey) EVP_PKEY_free(pkey);
            return false;
        }
        EVP_PKEY_free(pkey);

        listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd < 0) return false;
        int yes = 1;
        ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(listen_fd, 64) < 0) {
            ::close(listen_fd);
            listen_fd = -1;
            return false;
        }
        sockaddr_in bound{};
        socklen_t blen = sizeof bound;
        ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&bound), &blen);
        port = ntohs(bound.sin_port);

        thread = std::thread([this]() {
            while (!stopping.load()) {
                int cfd = ::accept(listen_fd, nullptr, nullptr);
                if (cfd < 0) {
                    if (stopping.load()) break;
                    continue;
                }
                std::thread([this, cfd]() {
                    struct timeval tv{5, 0};
                    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                    ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                    SSL* ssl = SSL_new(ctx);
                    SSL_set_fd(ssl, cfd);
                    if (SSL_accept(ssl) == 1) {
                        uint8_t buf[4096];
                        for (;;) {
                            int n = SSL_read(ssl, buf, sizeof buf);
                            if (n <= 0) break;
                            fallback_hits.fetch_add(1);
                            std::string out = "DECOY:";
                            out.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
                            size_t done = 0;
                            while (done < out.size()) {
                                int w = SSL_write(ssl, out.data() + done,
                                                  static_cast<int>(out.size() - done));
                                if (w <= 0) break;
                                done += static_cast<size_t>(w);
                            }
                        }
                        SSL_shutdown(ssl);
                    }
                    ERR_clear_error();
                    SSL_free(ssl);
                    ::close(cfd);
                }).detach();
            }
        });
        return true;
    }

    ~DecoyTlsServer() {
        stopping.store(true);
        if (listen_fd >= 0) {
            ::shutdown(listen_fd, SHUT_RDWR);
            ::close(listen_fd);
        }
        if (thread.joinable()) thread.join();
        if (ctx) SSL_CTX_free(ctx);
    }
};

std::string read_file_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in), {});
}

std::string load_test_artifact(const char* filename) {
#ifdef KERLICO_BINARY_DIR
    std::string from_bin = read_file_text(std::string(KERLICO_BINARY_DIR) + "/testdata/" + filename);
    if (!from_bin.empty()) return from_bin;
#endif
    return read_file_text(std::string(KERLICO_SOURCE_DIR) + "/build/testdata/" + filename);
}

std::vector<uint8_t> make_pattern(size_t len, uint8_t seed) {
    std::vector<uint8_t> out(len);
    for (size_t i = 0; i < len; ++i) {
        out[i] = static_cast<uint8_t>(i * 31 + seed);
    }
    return out;
}

void stream_write_all(InboundStream& stream, const uint8_t* data, size_t len) {
    size_t done = 0;
    while (done < len) {
        size_t w = stream.write(data + done, len - done);
        assert(w > 0);
        done += w;
    }
}

std::vector<uint8_t> stream_read_exact(InboundStream& stream, size_t wanted) {
    std::vector<uint8_t> out(wanted);
    size_t done = 0;
    while (done < wanted) {
        size_t r = stream.read(out.data() + done, wanted - done);
        assert(r > 0);
        done += r;
    }
    return out;
}

bool ssl_read_exact(SSL* ssl, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        int n = SSL_read(ssl, buffer + done, int(length - done));
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

bool ssl_write_all(SSL* ssl, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        int n = SSL_write(ssl, data + done, int(length - done));
        if (n <= 0) return false;
        done += size_t(n);
    }
    return true;
}

bool send_frame(SSL* ssl, uint8_t command, uint32_t stream_id, const uint8_t* data,
                size_t length) {
    uint8_t header[7] = {command,
                         uint8_t(stream_id >> 24),
                         uint8_t(stream_id >> 16),
                         uint8_t(stream_id >> 8),
                         uint8_t(stream_id),
                         uint8_t(length >> 8),
                         uint8_t(length)};
    if (!ssl_write_all(ssl, header, sizeof header)) return false;
    return length == 0 || ssl_write_all(ssl, data, length);
}

struct Frame {
    uint8_t command;
    uint32_t stream_id;
    uint16_t length;
};

bool read_frame(SSL* ssl, Frame& frame, std::vector<uint8_t>& data) {
    uint8_t header[7];
    if (!ssl_read_exact(ssl, header, sizeof header)) return false;
    frame.command = header[0];
    frame.stream_id = (uint32_t(header[1]) << 24) | (uint32_t(header[2]) << 16) |
                      (uint32_t(header[3]) << 8) | header[4];
    frame.length = (uint16_t(header[5]) << 8) | header[6];
    data.clear();
    if (frame.length > 0) {
        data.resize(frame.length);
        if (!ssl_read_exact(ssl, data.data(), data.size())) return false;
    }
    return true;
}

// Preserved baseline TestClient.
class TestClient {
public:
    explicit TestClient(uint16_t port) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        ::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
        ssl_ = SSL_new(ctx_);
        SSL_set_fd(ssl_, fd_);
        if (SSL_connect(ssl_) != 1) valid_ = false;
    }

    ~TestClient() {
        if (ssl_) SSL_free(ssl_);
        ::close(fd_);
        SSL_CTX_free(ctx_);
    }

    bool valid() const { return valid_; }
    SSL* raw_ssl() { return ssl_; }
    int raw_fd() const { return fd_; }

    bool authenticate(const std::string& password) {
        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(password.data()), password.size(), digest);
        std::vector<uint8_t> auth(digest, digest + sizeof digest);
        auth.push_back(0);
        auth.push_back(0);
        return ssl_write_all(ssl_, auth.data(), auth.size());
    }

    // Opens stream `id` toward `target` and pushes `payload` after the address.
    bool open_stream(uint32_t id, uint16_t target, const std::vector<uint8_t>& payload) {
        const char settings[] = "v=2\nclient=kerlico-test\npadding-md5=0";
        if (!send_frame(ssl_, kCmdSettings, 0, reinterpret_cast<const uint8_t*>(settings),
                        sizeof settings - 1)) {
            return false;
        }
        if (!send_frame(ssl_, kCmdSyn, id, nullptr, 0)) return false;
        std::vector<uint8_t> address = {0x01, 127, 0, 0, 1, uint8_t(target >> 8),
                                        uint8_t(target)};
        address.insert(address.end(), payload.begin(), payload.end());
        return send_frame(ssl_, kCmdPsh, id, address.data(), address.size());
    }

    std::vector<uint8_t> read_reply(uint32_t id, size_t wanted) {
        std::vector<uint8_t> collected;
        struct timeval tv{5, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        while (collected.size() < wanted) {
            Frame frame;
            std::vector<uint8_t> data;
            if (!read_frame(ssl_, frame, data)) return {};
            switch (frame.command) {
                case kCmdServerSettings:
                case kCmdSynAck:
                    continue;
                case kCmdPsh:
                    if (frame.stream_id != id) continue;
                    collected.insert(collected.end(), data.begin(), data.end());
                    continue;
                default:
                    return {};
            }
        }
        return collected;
    }

private:
    SSL_CTX* ctx_{};
    SSL* ssl_{};
    int fd_{-1};
    bool valid_{true};
};

// Standard unauthenticated TLS client to verify ShadowTLS transparent fallback.
std::string run_unauthenticated_tls_probe(uint16_t port, uint16_t max_tls_version,
                                          const std::string& sni, const std::string& message) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, max_tls_version);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        ::close(fd);
        SSL_CTX_free(ctx);
        return {};
    }

    SSL* ssl = SSL_new(ctx);
    if (!sni.empty()) {
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    }
    SSL_set_fd(ssl, fd);
    std::string reply;
    if (SSL_connect(ssl) == 1) {
        if (ssl_write_all(ssl, reinterpret_cast<const uint8_t*>(message.data()),
                          message.size())) {
            const size_t expected = 6 + message.size();  // "DECOY:" + message
            std::vector<uint8_t> buf(expected);
            if (ssl_read_exact(ssl, buf.data(), buf.size())) {
                reply.assign(reinterpret_cast<const char*>(buf.data()), buf.size());
            }
        }
        SSL_shutdown(ssl);
    }
    ERR_clear_error();
    SSL_free(ssl);
    ::close(fd);
    SSL_CTX_free(ctx);
    return reply;
}

void test_wire_compat_multiplex_and_uot(uint16_t tls_port, uint16_t echo_port) {
    uint16_t udp1_port = start_udp_echo("U1:");
    uint16_t udp2_port = start_udp_echo("U2:");

    TestClient client(tls_port);
    assert(client.valid());
    SSL* ssl = client.raw_ssl();
    struct timeval tv{5, 0};
    ::setsockopt(client.raw_fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    // 1. Split auth header across multiple tiny TLS records (sha256 + BE16(30) + 30 pad bytes).
    uint8_t digest[SHA256_DIGEST_LENGTH];
    const std::string pw = "secret";
    SHA256(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(), digest);
    std::vector<uint8_t> auth(digest, digest + 32);
    auth.push_back(0x00);
    auth.push_back(0x1e);  // 30 bytes zero padding
    auth.resize(34 + 30, 0);
    for (size_t i = 0; i < auth.size(); i += 7) {
        size_t chunk = std::min<size_t>(7, auth.size() - i);
        assert(ssl_write_all(ssl, auth.data() + i, chunk));
    }

    // 2. Send cmdSettings with mismatched 32-hex padding-md5 + cmdWaste + cmdHeartRequest(77).
    const std::string settings =
        "v=2\nclient=mihomo/1.19.33\npadding-md5=00000000000000000000000000000000";
    assert(send_frame(ssl, kCmdSettings, 0,
                      reinterpret_cast<const uint8_t*>(settings.data()), settings.size()));
    const uint8_t waste[19] = {};
    assert(send_frame(ssl, kCmdWaste, 0, waste, sizeof waste));
    assert(send_frame(ssl, kCmdHeartRequest, 77, nullptr, 0));

    bool got_server_settings = false;
    bool got_padding_update = false;
    bool got_heart_response = false;
    while (!got_server_settings || !got_padding_update || !got_heart_response) {
        Frame f{};
        std::vector<uint8_t> body;
        assert(read_frame(ssl, f, body));
        if (f.command == kCmdServerSettings) {
            assert(f.stream_id == 0);
            assert(std::string(body.begin(), body.end()) == "v=2");
            got_server_settings = true;
        } else if (f.command == kCmdUpdatePaddingScheme) {
            assert(f.stream_id == 0);
            assert(!body.empty());
            got_padding_update = true;
        } else if (f.command == kCmdHeartResponse) {
            assert(f.stream_id == 77);
            got_heart_response = true;
        }
    }

    // 3. Open 4 concurrent TCP streams (IDs 10, 11, 12, 13) with waste frames interleaved
    //    between SYN and split target-address PSH frames.
    std::mutex ssl_tx_mtx;
    for (uint32_t sid = 10; sid < 14; ++sid) {
        assert(send_frame(ssl, kCmdSyn, sid, nullptr, 0));
        assert(send_frame(ssl, kCmdWaste, 0, waste, 5));
        uint8_t socks_addr[7] = {0x01, 127, 0, 0, 1, uint8_t(echo_port >> 8), uint8_t(echo_port)};
        // Split SOCKS address across two PSH frames to test streaming address parser.
        assert(send_frame(ssl, kCmdPsh, sid, socks_addr, 3));
        assert(send_frame(ssl, kCmdPsh, sid, socks_addr + 3, 4));
    }

    // Also open Stream 20 as mihomo non-connect UoT v2 ("sp.v2.udp-over-tcp.arpa:0", isConnect=0).
    {
        assert(send_frame(ssl, kCmdSyn, 20, nullptr, 0));
        const std::string magic = "sp.v2.udp-over-tcp.arpa";
        std::vector<uint8_t> uot_open;
        uot_open.push_back(0x03);
        uot_open.push_back(static_cast<uint8_t>(magic.size()));
        uot_open.insert(uot_open.end(), magic.begin(), magic.end());
        uot_open.push_back(0);
        uot_open.push_back(0);
        // UoT v2 request: isConnect=0 + SOCKS addr (127.0.0.1:udp1_port)
        uot_open.push_back(0x00);
        uint8_t req_addr[7] = {0x01, 127, 0, 0, 1, uint8_t(udp1_port >> 8), uint8_t(udp1_port)};
        uot_open.insert(uot_open.end(), req_addr, req_addr + 7);
        assert(send_frame(ssl, kCmdPsh, 20, uot_open.data(), uot_open.size()));

        // Send two UoT packets (using uot.AddrParser family: 0x00 = IPv4) to udp1 and udp2.
        auto send_uot_pkt = [&](uint16_t uport, const std::string& msg) {
            std::vector<uint8_t> pkt = {0x00, 127, 0, 0, 1, uint8_t(uport >> 8), uint8_t(uport),
                                        uint8_t(msg.size() >> 8), uint8_t(msg.size())};
            pkt.insert(pkt.end(), msg.begin(), msg.end());
            assert(send_frame(ssl, kCmdPsh, 20, pkt.data(), pkt.size()));
        };
        send_uot_pkt(udp1_port, "alpha");
        send_uot_pkt(udp2_port, "bravo");
    }

    // Push 32 KiB per TCP stream concurrently.
    const size_t kPerStreamBytes = 32 * 1024;
    std::vector<std::thread> writers;
    for (uint32_t sid = 10; sid < 14; ++sid) {
        writers.emplace_back([&, sid]() {
            auto pat = make_pattern(kPerStreamBytes, static_cast<uint8_t>(sid));
            for (size_t off = 0; off < pat.size(); off += 4096) {
                size_t n = std::min<size_t>(4096, pat.size() - off);
                std::lock_guard<std::mutex> lock(ssl_tx_mtx);
                assert(send_frame(ssl, kCmdPsh, sid, pat.data() + off, n));
            }
        });
    }
    for (auto& t : writers) t.join();

    // Collect SYNACKs, TCP echoed bytes for streams 10..13, and 2 UoT replies on stream 20.
    std::map<uint32_t, bool> synacks;
    std::map<uint32_t, std::vector<uint8_t>> rx_tcp;
    std::vector<uint8_t> rx_uot;
    int uot_replies = 0;

    auto all_done = [&]() {
        if (synacks.size() < 5) return false;
        for (uint32_t sid = 10; sid < 14; ++sid) {
            if (rx_tcp[sid].size() < kPerStreamBytes) return false;
        }
        return uot_replies >= 2;
    };

    while (!all_done()) {
        Frame f{};
        std::vector<uint8_t> body;
        assert(read_frame(ssl, f, body));
        if (f.command == kCmdSynAck) {
            assert(body.empty());
            synacks[f.stream_id] = true;
        } else if (f.command == kCmdPsh) {
            if (f.stream_id >= 10 && f.stream_id < 14) {
                auto& dst = rx_tcp[f.stream_id];
                dst.insert(dst.end(), body.begin(), body.end());
            } else if (f.stream_id == 20) {
                rx_uot.insert(rx_uot.end(), body.begin(), body.end());
                // Parse uot.AddrParser IPv4 packets: 0x00 | ip[4] | port[2] | len[2] | payload
                while (rx_uot.size() >= 9) {
                    assert(rx_uot[0] == 0x00);
                    uint16_t src_port =
                        static_cast<uint16_t>((uint16_t(rx_uot[5]) << 8) | rx_uot[6]);
                    uint16_t dlen = static_cast<uint16_t>((uint16_t(rx_uot[7]) << 8) | rx_uot[8]);
                    if (rx_uot.size() < 9 + dlen) break;
                    std::string payload(reinterpret_cast<const char*>(rx_uot.data() + 9), dlen);
                    if (src_port == udp1_port) {
                        assert(payload == "U1:alpha");
                    } else if (src_port == udp2_port) {
                        assert(payload == "U2:bravo");
                    } else {
                        assert(false && "unexpected UoT source port");
                    }
                    rx_uot.erase(rx_uot.begin(), rx_uot.begin() + 9 + dlen);
                    ++uot_replies;
                }
            }
        }
    }

    for (uint32_t sid = 10; sid < 14; ++sid) {
        assert(rx_tcp[sid] == make_pattern(kPerStreamBytes, static_cast<uint8_t>(sid)));
        assert(send_frame(ssl, kCmdFin, sid, nullptr, 0));
    }
    assert(send_frame(ssl, kCmdFin, 20, nullptr, 0));
}

void test_landing_over_tls(uint16_t tls_port, uint16_t echo_port, const std::string& cert_pem,
                           const std::string& key_pem) {
    uint16_t udp_port = start_udp_echo("UDP-OK:");

    // 1. Verified TLS (custom ca_pem, server_name = "localhost", insecure = false).
    AnyTlsLandingConfig cfg;
    cfg.address = "127.0.0.1";
    cfg.port = tls_port;
    cfg.password = "secret";
    cfg.server_name = "localhost";
    cfg.insecure = false;
    cfg.ca_pem = cert_pem;
    cfg.alpn = {"h2", "http/1.1"};

    auto land = make_anytls_landing(cfg);

    // Multiple sequential + concurrent TCP streams (including 200 KiB > stop=8 padded writes).
    {
        std::vector<std::thread> workers;
        for (int idx = 0; idx < 4; ++idx) {
            workers.emplace_back([&, idx]() {
                auto stream =
                    land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
                assert(stream != nullptr);
                // Several small writes exercise packets 2..7 of the padding scheme.
                for (int r = 0; r < 6; ++r) {
                    auto small = make_pattern(64 + r * 17, static_cast<uint8_t>(idx * 10 + r));
                    stream_write_all(*stream, small.data(), small.size());
                    auto got = stream_read_exact(*stream, small.size());
                    assert(got == small);
                }
                // Large 200 KiB write exercises post-padding multi-frame splitting (>65535).
                auto large = make_pattern(200 * 1024, static_cast<uint8_t>(100 + idx));
                std::thread reader([&]() {
                    auto echoed = stream_read_exact(*stream, large.size());
                    assert(echoed == large);
                });
                stream_write_all(*stream, large.data(), large.size());
                reader.join();
            });
        }
        for (auto& w : workers) w.join();
    }

    // 2. UDP-over-TCP v2 connect mode via make_anytls_landing.
    {
        auto udp_stream = land(Destination{"127.0.0.1", udp_port, Transport::Udp});
        assert(udp_stream != nullptr);
        for (size_t sz : {size_t(5), size_t(512), size_t(1400)}) {
            auto dgram = make_pattern(sz, static_cast<uint8_t>(sz & 0xFF));
            assert(udp_stream->write(dgram.data(), dgram.size()) == dgram.size());
            std::vector<uint8_t> buf(4096);
            size_t got = udp_stream->read(buf.data(), buf.size());
            std::vector<uint8_t> expected = {'U', 'D', 'P', '-', 'O', 'K', ':'};
            expected.insert(expected.end(), dgram.begin(), dgram.end());
            assert(got == expected.size());
            buf.resize(got);
            assert(buf == expected);
        }
    }

    // 3. Wrong AnyTLS password & certificate hostname mismatch are rejected cleanly.
    {
        AnyTlsLandingConfig bad_pw = cfg;
        bad_pw.password = "wrong-password";
        auto bad_dial = make_anytls_landing(bad_pw);
        assert(bad_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp}) == nullptr);

        AnyTlsLandingConfig bad_host = cfg;
        bad_host.server_name = "wrong.example.invalid";
        auto bad_tls_dial = make_anytls_landing(bad_host);
        assert(bad_tls_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp}) == nullptr);
    }

    // 4. Full Server routing chain: Front AnyTlsInbound -> Outbound Landing -> Back AnyTlsInbound.
    {
        Stats front_stats;
        Outbound front_outbound;
        front_outbound.add_landing_endpoint(LandingEndpoint{"back-anytls", land});
        front_outbound.add_landing_policy(LandingPolicy{"any-pool", {"back-anytls"}});
        front_outbound.set_default_landing_policy("any-pool");

        NodeRoute route;
        route.default_choice = OutboundChoice::Landing;
        front_outbound.set_node_route("front-any", route);

        uint16_t front_port = free_port();
        AnyTlsInbound front_inbound("front-any", front_outbound, front_stats);
        assert(front_inbound.add_user({"bob@example", "front-pass"}));
        assert(front_inbound.listen("127.0.0.1", front_port, cert_pem, key_pem));

        AnyTlsLandingConfig front_cfg;
        front_cfg.address = "127.0.0.1";
        front_cfg.port = front_port;
        front_cfg.password = "front-pass";
        front_cfg.insecure = true;
        auto front_dial = make_anytls_landing(front_cfg);

        auto chained_tcp = front_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(chained_tcp != nullptr);
        auto payload = make_pattern(48 * 1024, 0x5A);
        stream_write_all(*chained_tcp, payload.data(), payload.size());
        assert(stream_read_exact(*chained_tcp, payload.size()) == payload);

        auto chained_udp = front_dial(Destination{"127.0.0.1", udp_port, Transport::Udp});
        assert(chained_udp != nullptr);
        const std::string umsg = "chained-udp-packet";
        assert(chained_udp->write(reinterpret_cast<const uint8_t*>(umsg.data()), umsg.size()) ==
               umsg.size());
        uint8_t ubuf[256];
        size_t un = chained_udp->read(ubuf, sizeof ubuf);
        assert(std::string(reinterpret_cast<const char*>(ubuf), un) == "UDP-OK:chained-udp-packet");
    }

    // 5. IPv6 listener (`::1` with IPV6_V6ONLY=1) if IPv6 loopback is available on host.
    if (auto v6_port = free_port_v6()) {
        Stats v6_stats;
        Outbound v6_outbound;
        AnyTlsInbound v6_inbound("any-v6", v6_outbound, v6_stats);
        assert(v6_inbound.add_user({"v6@example", "v6-secret"}));
        if (v6_inbound.listen("::1", *v6_port, cert_pem, key_pem)) {
            AnyTlsLandingConfig v6_cfg;
            v6_cfg.address = "::1";
            v6_cfg.port = *v6_port;
            v6_cfg.password = "v6-secret";
            v6_cfg.server_name = "localhost";
            v6_cfg.ca_pem = cert_pem;
            auto v6_dial = make_anytls_landing(v6_cfg);
            auto s = v6_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s != nullptr);
            const std::string msg = "ipv6-anytls-ok";
            stream_write_all(*s, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
            auto got = stream_read_exact(*s, msg.size());
            assert(std::string(got.begin(), got.end()) == msg);
        }
    }
}

void test_shadowtls_all_versions(uint16_t echo_port, const std::string& cert_pem,
                                 const std::string& key_pem) {
    DecoyTlsServer decoy;
    assert(decoy.start(cert_pem, key_pem));
    uint16_t udp_port = start_udp_echo("STLS-UDP:");

    for (uint8_t version : {uint8_t(1), uint8_t(2), uint8_t(3)}) {
        Stats stats;
        Outbound outbound;
        AnyTlsInbound inbound("shadow-node-v" + std::to_string(version), outbound, stats);
        assert(inbound.add_user({"carol@example", "inner-anytls-pass"}));

        ShadowTlsServerConfig scfg;
        scfg.version = version;
        scfg.password = "outer-shadow-pass";
        scfg.passwords = {"outer-alt-pass"};
        scfg.handshake_host = "127.0.0.1";
        scfg.handshake_port = decoy.port;
        scfg.strict_sni = {"localhost"};

        uint16_t shadow_port = free_port();
        assert(inbound.listen_shadowtls("127.0.0.1", shadow_port, scfg));

        // 1. Authenticated make_anytls_landing relays TCP and UDP end-to-end.
        AnyTlsLandingConfig lcfg;
        lcfg.address = "127.0.0.1";
        lcfg.port = shadow_port;
        lcfg.password = "inner-anytls-pass";
        lcfg.insecure = false;
        lcfg.ca_pem = cert_pem;
        lcfg.shadowtls_version = version;
        lcfg.shadowtls_password = (version == 3) ? "outer-alt-pass" : "outer-shadow-pass";
        lcfg.shadowtls_sni = "localhost";

        auto dial = make_anytls_landing(lcfg);

        int hits_before = decoy.fallback_hits.load();
        {
            auto tcp = dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(tcp != nullptr);
            auto block = make_pattern(96 * 1024, static_cast<uint8_t>(0x30 + version));
            std::thread reader([&]() {
                auto echoed = stream_read_exact(*tcp, block.size());
                assert(echoed == block);
            });
            stream_write_all(*tcp, block.data(), block.size());
            reader.join();
        }
        {
            auto udp = dial(Destination{"127.0.0.1", udp_port, Transport::Udp});
            assert(udp != nullptr);
            const std::string dgram = "shadow-v" + std::to_string(version);
            assert(udp->write(reinterpret_cast<const uint8_t*>(dgram.data()), dgram.size()) ==
                   dgram.size());
            uint8_t rbuf[256];
            size_t rn = udp->read(rbuf, sizeof rbuf);
            assert(std::string(reinterpret_cast<const char*>(rbuf), rn) ==
                   "STLS-UDP:" + dgram);
        }
        // Authenticated ShadowTLS traffic must NOT hit the decoy application layer.
        assert(decoy.fallback_hits.load() == hits_before);

        // 2. Unauthenticated TLS 1.3 AND TLS 1.2 clients fall back transparently to decoy server!
        {
            std::string probe13 = run_unauthenticated_tls_probe(
                shadow_port, TLS1_3_VERSION, "localhost", "hello-v" + std::to_string(version));
            assert(probe13 == "DECOY:hello-v" + std::to_string(version));

            std::string probe12 = run_unauthenticated_tls_probe(
                shadow_port, TLS1_2_VERSION, "localhost", "tls12-v" + std::to_string(version));
            assert(probe12 == "DECOY:tls12-v" + std::to_string(version));

            // Non-matching SNI also falls back transparently to decoy server.
            std::string wrong_sni = run_unauthenticated_tls_probe(
                shadow_port, TLS1_3_VERSION, "other.example.com", "sni-fallback");
            assert(wrong_sni == "DECOY:sni-fallback");
        }

        // 3. Wrong ShadowTLS outer password (for v2 and v3) or wrong AnyTLS inner password fails.
        if (version >= 2) {
            AnyTlsLandingConfig bad_outer = lcfg;
            bad_outer.shadowtls_password = "wrong-outer-password";
            auto bad_outer_dial = make_anytls_landing(bad_outer);
            assert(bad_outer_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp}) == nullptr);
        }
        {
            AnyTlsLandingConfig bad_inner = lcfg;
            bad_inner.password = "wrong-inner-password";
            auto bad_inner_dial = make_anytls_landing(bad_inner);
            assert(bad_inner_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp}) == nullptr);
        }
    }
}

}  // namespace

void test_apply_v3_xor_alignments_and_lengths() {
    std::array<uint8_t, 32> mask{};
    for (size_t i = 0; i < mask.size(); ++i) {
        mask[i] = static_cast<uint8_t>(0xA5 ^ (i * 19 + 7));
    }

    std::vector<uint8_t> arena(16 + 17003, 0);
    for (size_t align = 0; align < 16; ++align) {
        for (size_t len = 0; len <= 259; ++len) {
            auto orig = make_pattern(len, static_cast<uint8_t>(align * 13 + len));
            std::memcpy(arena.data() + align, orig.data(), len);
            anytls_internal::apply_v3_xor(arena.data() + align, len, mask);
            for (size_t i = 0; i < len; ++i) {
                uint8_t expected = orig[i] ^ mask[i & 31];
                assert(arena[align + i] == expected);
            }
            // Round-trip XOR restores original bytes.
            anytls_internal::apply_v3_xor(arena.data() + align, len, mask);
            if (len > 0) {
                assert(std::memcmp(arena.data() + align, orig.data(), len) == 0);
            }
        }
    }

    // Also test a 17,003-byte unaligned payload (typical full TLS 1.3 Certificate record).
    const size_t big_len = 17003;
    auto big_orig = make_pattern(big_len, 0x7E);
    std::memcpy(arena.data() + 3, big_orig.data(), big_len);
    anytls_internal::apply_v3_xor(arena.data() + 3, big_len, mask);
    for (size_t i = 0; i < big_len; ++i) {
        assert(arena[3 + i] == (big_orig[i] ^ mask[i & 31]));
    }
}

void test_coalesced_frames_and_ring_backpressure(uint16_t tls_port, uint16_t echo_port) {
    // 1. Verify server `send_psh_data` chunks large payloads to <= 16377 (`kMaxTlsPlain - 7`)
    //    bytes so each CmdPsh frame fits cleanly inside a single 16 KiB TLS record.
    {
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("secret"));
        auto payload = make_pattern(48 * 1024, 0x42);
        assert(client.open_stream(1, echo_port, payload));

        struct timeval tv{5, 0};
        ::setsockopt(client.raw_fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        std::vector<uint8_t> collected;
        while (collected.size() < payload.size()) {
            Frame f{};
            std::vector<uint8_t> data;
            assert(read_frame(client.raw_ssl(), f, data));
            if (f.command == kCmdServerSettings || f.command == kCmdSynAck) continue;
            assert(f.command == kCmdPsh && f.stream_id == 1);
            assert(f.length <= anytls_internal::kMaxCoalescedPshData);
            collected.insert(collected.end(), data.begin(), data.end());
        }
        assert(collected == payload);
    }

    // 2. Exercise `BoundedByteRing` > 1 MiB (`kStreamRxLimit`) backpressure, growth, and
    //    wraparound with prime-sized reads across a 1.5 MiB full-duplex stream.
    {
        AnyTlsLandingConfig cfg;
        cfg.address = "127.0.0.1";
        cfg.port = tls_port;
        cfg.password = "secret";
        cfg.insecure = true;
        auto land = make_anytls_landing(cfg);
        auto stream = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(stream != nullptr);

        const size_t total_len = 1536 * 1024;  // 1.5 MiB > kStreamRxLimit (1 MiB)
        auto big = make_pattern(total_len, 0x9D);
        std::vector<uint8_t> received;
        received.reserve(total_len);

        std::thread writer([&]() {
            // Write in odd chunks to exercise ring wraparound on both server and client streams.
            size_t off = 0;
            while (off < big.size()) {
                size_t step = std::min<size_t>(19997, big.size() - off);
                stream_write_all(*stream, big.data() + off, step);
                off += step;
            }
        });

        // Delay slightly so rx ring buffers fill and hit `kStreamRxLimit` backpressure,
        // then drain using prime-sized buffers to exercise wraparound reads.
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        std::vector<uint8_t> rbuf(7919);
        while (received.size() < total_len) {
            size_t want = std::min(rbuf.size(), total_len - received.size());
            size_t n = stream->read(rbuf.data(), want);
            assert(n > 0);
            received.insert(received.end(), rbuf.data(), rbuf.data() + n);
        }
        writer.join();
        assert(received == big);
    }
}

int main() {
    uint16_t echo_port = start_echo();
    uint16_t tls_port = free_port();

    std::string cert = load_test_artifact("anytls-test.crt");
    std::string key = load_test_artifact("anytls-test.key");
    assert(!cert.empty() && !key.empty());

    Stats stats;
    Outbound outbound;
    AnyTlsInbound inbound("any-node", outbound, stats);
    inbound.add_user({"alice@example", "secret"});
    assert(inbound.listen("127.0.0.1", tls_port, cert, key));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Existing baseline test 1: Correct password relays through the echo.
    {
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("secret"));
        const std::vector<uint8_t> payload = {'a', 'n', 'y', 'p', 'i', 'n', 'g'};
        assert(client.open_stream(1, echo_port, payload));
        auto reply = client.read_reply(1, payload.size());
        assert(reply == payload);
    }

    // Existing baseline test 2: Wrong password closes before session frames arrive.
    {
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("wrong"));
        const std::vector<uint8_t> payload = {'x'};
        assert(client.open_stream(1, echo_port, payload));
        auto reply = client.read_reply(1, 1);
        assert(reply.empty());
    }

    // Official wire compatibility: split auth, waste, heartbeat, v=2, multiplexing, mihomo UoT.
    test_wire_compat_multiplex_and_uot(tls_port, echo_port);

    // AnyTLS + TLS landing dialer (TCP, UoT v2 UDP, CA verification, node->landing->node, IPv6).
    test_landing_over_tls(tls_port, echo_port, cert, key);

    // AnyTLS + ShadowTLS v1, v2, and v3 (authenticated E2E TCP/UDP + unauthenticated TLS fallback).
    test_shadowtls_all_versions(echo_port, cert, key);

    // 64-bit word-at-a-time ShadowTLS v3 XOR across all alignments/lengths + ring backpressure.
    test_apply_v3_xor_alignments_and_lengths();
    test_coalesced_frames_and_ring_backpressure(tls_port, echo_port);

    std::printf("anytls inbound + landing + shadowtls v1/v2/v3 end-to-end tests ok\n");
    return 0;
}
