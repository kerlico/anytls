#include "anytls.hpp"
#include "kerlico/module/module.hpp"
#include "relay_reactor.hpp"
#include "shadowtls.hpp"
#include "wire.hpp"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <future>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>
#if defined(__APPLE__)
#include <libproc.h>
#include <sys/proc_info.h>
#else
#include <dirent.h>
#endif

namespace kerlico::modules {
const ProtocolModule& anytls();
}

namespace kerlico::anytls_internal {
void check_tcp_adoption_states(void (*verify)(InboundStream&, bool));
void check_tcp_half_closed_spill_err_retires();
}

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

    bool authenticate(const std::string& password, const std::vector<uint8_t>& frames = {}) {
        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(password.data()), password.size(), digest);
        std::vector<uint8_t> auth(digest, digest + sizeof digest);
        auth.push_back(0);
        auth.push_back(0);
        auth.insert(auth.end(), frames.begin(), frames.end());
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
                    if (rx_uot.size() < static_cast<size_t>(9 + dlen)) break;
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
            if (len > 0) std::memcpy(arena.data() + align, orig.data(), len);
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

void test_frame_batches_and_views() {
    using namespace anytls_internal;
    class Carrier final : public TransportIo {
    public:
        explicit Carrier(bool batch) : TransportIo(batch) {}
        std::vector<uint8_t> wire;
        std::vector<size_t> writes;
        size_t offset{0};
        size_t read_limit{kMaxTlsPlain};
        size_t reads{0};
        size_t scratch_capacity() const { return tx_scratch_.capacity(); }

        ssize_t read_some(uint8_t* out, size_t cap) override {
            // At most one maximum frame, rounded to the SDK alignment.
            assert(cap && cap <= ((kMaxFrameData + kFrameHeaderSize + 63) & ~size_t(63)));
            size_t n = std::min({cap, read_limit, wire.size() - offset});
            if (n == 0) return 0;
            ++reads;
            std::memcpy(out, wire.data() + offset, n);
            offset += n;
            return static_cast<ssize_t>(n);
        }
        void close() override {}
        void clear_read_timeout() override {}
        void set_read_timeout_ms(int) override {}

    private:
        bool write_locked(const uint8_t* data, size_t len) override {
            writes.push_back(len);
            wire.insert(wire.end(), data, data + len);
            return true;
        }
    };

    // Both paths emit the same bytes, including the short final frame.
    auto block = make_pattern(8 * kMaxCoalescedPshData + 1, 0x9b);
    Carrier growth(true);
    for (size_t records : {3, 4}) {
        assert(growth.send_psh_data(17, block.data(), records * kMaxCoalescedPshData));
        assert(growth.scratch_capacity() == records * kMaxTlsPlain);
    }
    assert(growth.send_frame(CmdWaste, 0, nullptr, kMaxFrameData));
    assert(growth.scratch_capacity() == 65536 + 64);

    Carrier single(false), batch(true);
    assert(single.send_psh_data(17, block.data(), block.size()));
    assert(batch.send_psh_data(17, block.data(), block.size()));
    assert(single.wire == batch.wire);
    assert(single.writes.size() == 9);
    assert((batch.writes == std::vector<size_t>{65536, 65536, 8}));
    FrameReader reader;
    FrameHeader hdr;
    const uint8_t* data;
    size_t consumed = 0;
    while (reader.next(batch, hdr, data)) {
        assert(hdr.command == CmdPsh && hdr.stream_id == 17);
        assert(hdr.length == std::min(kMaxCoalescedPshData, block.size() - consumed));
        assert(!std::memcmp(block.data() + consumed, data, hdr.length));
        consumed += hdr.length;
    }
    assert(consumed == block.size() && batch.reads == 9);

    // Split headers, coalesced controls, a maximum payload spanning refills,
    // then an incomplete final frame that must never reach the consumer.
    for (size_t limit : {size_t(1), size_t(13), kMaxTlsPlain}) {
        Carrier c(false);
        c.read_limit = limit;
        for (uint32_t i = 0; i < 128; ++i) append_frame(c.wire, CmdHeartRequest, i, nullptr, 0);
        append_frame(c.wire, CmdPsh, 0xaabbccdd, block.data(), kMaxFrameData);
        append_frame(c.wire, CmdFin, 12, nullptr, 0);
        append_frame(c.wire, CmdPsh, 4, block.data(), 100);
        c.wire.pop_back();
        FrameReader frames;
        for (uint32_t i = 0; i < 128; ++i) {
            assert(frames.next(c, hdr, data));
            assert(hdr.command == CmdHeartRequest && hdr.stream_id == i && hdr.length == 0);
        }
        if (limit == kMaxTlsPlain) assert(c.reads == 1);
        assert(frames.next(c, hdr, data));
        assert(hdr.stream_id == 0xaabbccdd && hdr.length == kMaxFrameData);
        assert(!std::memcmp(data, block.data(), hdr.length));
        assert(frames.next(c, hdr, data) && hdr.command == CmdFin && hdr.stream_id == 12);
        assert(!frames.next(c, hdr, data));
    }
}

void test_pooled_tail_and_sibling(uint16_t tls_port, uint16_t echo_port) {
    using namespace anytls_internal;
    uint16_t source_port = free_port();
    int listener = bind_tcp_listener("127.0.0.1", source_port);
    assert(listener >= 0);
    AnyTlsLandingConfig cfg;
    cfg.address = "127.0.0.1";
    cfg.port = tls_port;
    cfg.password = "secret";
    cfg.insecure = true;
    auto dial = make_anytls_landing(cfg);
    auto slow = dial({cfg.address, source_port, Transport::Tcp});
    auto fast = dial({cfg.address, echo_port, Transport::Tcp});
    assert(slow && fast);
    int source = ::accept(listener, nullptr, nullptr);
    assert(source >= 0);
    ::close(listener);

    // Leave a burst unread across a native half-close. A sibling must still
    // make progress, and the FIN must not discard the queued tail.
    auto tail = make_pattern(256 * 1024 + 31, 0x72);
    assert(fd_write_all(source, tail.data(), tail.size()));
    assert(::shutdown(source, SHUT_WR) == 0);
    auto ping = make_pattern(23, 0x81);
    stream_write_all(*fast, ping.data(), ping.size());
    assert(stream_read_exact(*fast, ping.size()) == ping);
    assert(stream_read_exact(*slow, tail.size()) == tail);
    uint8_t byte;
    assert(slow->read(&byte, 1) == 0);
    slow->abort();
    slow->abort();
    slow.reset();
    stream_write_all(*fast, ping.data(), ping.size());
    assert(stream_read_exact(*fast, ping.size()) == ping);
    ::close(source);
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

    // 2. Exercise ring growth and wraparound with prime-sized reads on a 1.5 MiB stream.
    {
        AnyTlsLandingConfig cfg;
        cfg.address = "127.0.0.1";
        cfg.port = tls_port;
        cfg.password = "secret";
        cfg.insecure = true;
        auto land = make_anytls_landing(cfg);
        auto stream = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(stream != nullptr);

        const size_t total_len = 1536 * 1024;  // Below the 4 MiB per-stream cap.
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

        // Let the receive queue build up, then drain with prime-sized buffers.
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

void test_protocol_and_shadowtls_regressions(uint16_t tls_port, uint16_t echo_port,
                                             const std::string& cert_pem,
                                             const std::string& key_pem) {
    // 1. PaddingScheme > 65535 parsing and CmdWaste splitting in emit_padded_packet.
    {
        const std::string big_scheme = "stop=3\n0=30-30\n1=70000-70000\n2=80000-80000";
        auto parsed = anytls_internal::PaddingScheme::parse(
            reinterpret_cast<const uint8_t*>(big_scheme.data()), big_scheme.size());
        assert(parsed.has_value());
        auto sz1 = parsed->record_sizes(1);
        assert(sz1.size() == 1 && sz1[0] == 70000);
        auto sz2 = parsed->record_sizes(2);
        assert(sz2.size() == 1 && sz2[0] == 80000);

        class CaptureTransport final : public anytls_internal::TransportIo {
        public:
            ssize_t read_some(uint8_t*, size_t) override { return 0; }
            void close() override {}
            void clear_read_timeout() override {}
            void set_read_timeout_ms(int) override {}
            std::vector<uint8_t> written;

        protected:
            bool write_locked(const uint8_t* data, size_t len) override {
                written.insert(written.end(), data, data + len);
                return true;
            }
        };

        // Case A: non-empty payload padded up to 70000 bytes (requires splitting CmdWaste <= 65535).
        {
            CaptureTransport cap;
            const uint8_t payload[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
            assert(anytls_internal::emit_padded_packet(cap, payload, sizeof payload, {70000}));
            assert(cap.written.size() >= 10 + 7);
            assert(std::memcmp(cap.written.data(), payload, 10) == 0);
            size_t pos = 10;
            int waste_frames = 0;
            while (pos < cap.written.size()) {
                assert(pos + 7 <= cap.written.size());
                assert(cap.written[pos] == anytls_internal::CmdWaste);
                uint16_t flen = static_cast<uint16_t>((uint16_t(cap.written[pos + 5]) << 8) |
                                                      cap.written[pos + 6]);
                assert(flen <= anytls_internal::kMaxFrameData);
                pos += 7 + flen;
                ++waste_frames;
            }
            assert(pos == cap.written.size());
            assert(waste_frames >= 2);
        }

        // Case B: empty remaining payload padded with 80000 bytes of waste.
        {
            CaptureTransport cap;
            assert(anytls_internal::emit_padded_packet(cap, nullptr, 0, {80000}));
            size_t pos = 0;
            size_t total_waste = 0;
            int waste_frames = 0;
            while (pos < cap.written.size()) {
                assert(pos + 7 <= cap.written.size());
                assert(cap.written[pos] == anytls_internal::CmdWaste);
                uint16_t flen = static_cast<uint16_t>((uint16_t(cap.written[pos + 5]) << 8) |
                                                      cap.written[pos + 6]);
                assert(flen <= anytls_internal::kMaxFrameData);
                total_waste += flen;
                pos += 7 + flen;
                ++waste_frames;
            }
            assert(pos == cap.written.size());
            assert(total_waste == 80000);
            assert(waste_frames == 2);
        }
    }

    // 2. Deferred CmdSynAck on report_connect(false): unreachable port returns non-empty error CmdSynAck.
    {
        uint16_t closed_port = free_port();
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("secret"));
        const std::vector<uint8_t> empty_payload;
        assert(client.open_stream(20, closed_port, empty_payload));

        struct timeval tv{5, 0};
        ::setsockopt(client.raw_fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        bool saw_error_synack = false;
        bool saw_fin = false;
        for (int i = 0; i < 16 && (!saw_error_synack || !saw_fin); ++i) {
            Frame f{};
            std::vector<uint8_t> data;
            if (!read_frame(client.raw_ssl(), f, data)) break;
            if (f.command == kCmdSynAck && f.stream_id == 20) {
                assert(f.length > 0);
                saw_error_synack = true;
            } else if (f.command == kCmdFin && f.stream_id == 20) {
                saw_fin = true;
            }
        }
        assert(saw_error_synack);
        assert(saw_fin);

        // make_anytls_landing also fails fast on unreachable destination.
        AnyTlsLandingConfig cfg;
        cfg.address = "127.0.0.1";
        cfg.port = tls_port;
        cfg.password = "secret";
        cfg.insecure = true;
        auto land = make_anytls_landing(cfg);
        assert(land(Destination{"127.0.0.1", closed_port, Transport::Tcp}) == nullptr);
    }

    // 3. Mux head-of-line isolation: one stalled substream exceeding 4 MiB cap
    //    is reset with CmdFin while sibling substreams and CmdHeartRequest keep flowing.
    {
        // Stalled TCP sink: accepts connection and deliberately never reads until closed.
        int sink_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(sink_lfd >= 0);
        int yes = 1;
        ::setsockopt(sink_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        int tiny_rcv = 4096;
        ::setsockopt(sink_lfd, SOL_SOCKET, SO_RCVBUF, &tiny_rcv, sizeof tiny_rcv);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        saddr.sin_port = 0;
        assert(::bind(sink_lfd, reinterpret_cast<sockaddr*>(&saddr), sizeof saddr) == 0);
        assert(::listen(sink_lfd, 8) == 0);
        socklen_t slen = sizeof saddr;
        assert(::getsockname(sink_lfd, reinterpret_cast<sockaddr*>(&saddr), &slen) == 0);
        uint16_t sink_port = ntohs(saddr.sin_port);

        std::atomic<bool> release_sink{false};
        std::thread sink_thread([sink_lfd, &release_sink]() {
            int cfd = ::accept(sink_lfd, nullptr, nullptr);
            while (!release_sink.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            if (cfd >= 0) ::close(cfd);
            ::close(sink_lfd);
        });

        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("secret"));
        SSL* ssl = client.raw_ssl();
        struct timeval tv{5, 0};
        ::setsockopt(client.raw_fd(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(client.raw_fd(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

        const std::string settings = "v=2\nclient=kerlico-hol-test\npadding-md5=0";
        assert(send_frame(ssl, kCmdSettings, 0,
                          reinterpret_cast<const uint8_t*>(settings.data()), settings.size()));

        // Open stalled stream 10.
        assert(send_frame(ssl, kCmdSyn, 10, nullptr, 0));
        std::vector<uint8_t> sink_addr = {0x01, 127, 0, 0, 1, uint8_t(sink_port >> 8),
                                          uint8_t(sink_port)};
        assert(send_frame(ssl, kCmdPsh, 10, sink_addr.data(), sink_addr.size()));

        // Blast 10 MiB on stream 10 (exceeding 4 MiB ring cap + any OS loopback socket buffer).
        std::vector<uint8_t> chunk(32768, 0x5A);
        for (int i = 0; i < 320; ++i) {
            assert(send_frame(ssl, kCmdPsh, 10, chunk.data(), chunk.size()));
        }

        // Open sibling stream 11 to fast echo server AND send heartbeat 99 on the same session!
        assert(send_frame(ssl, kCmdHeartRequest, 99, nullptr, 0));
        assert(send_frame(ssl, kCmdSyn, 11, nullptr, 0));
        const std::string msg = "sibling-not-blocked";
        std::vector<uint8_t> echo_addr = {0x01, 127, 0, 0, 1, uint8_t(echo_port >> 8),
                                          uint8_t(echo_port)};
        echo_addr.insert(echo_addr.end(), msg.begin(), msg.end());
        assert(send_frame(ssl, kCmdPsh, 11, echo_addr.data(), echo_addr.size()));

        bool saw_heart = false;
        bool saw_fin10 = false;
        std::string sibling_got;
        while (!saw_heart || sibling_got.size() < msg.size() || !saw_fin10) {
            Frame f{};
            std::vector<uint8_t> data;
            assert(read_frame(ssl, f, data));
            if (f.command == kCmdHeartResponse && f.stream_id == 99) {
                saw_heart = true;
            } else if (f.command == kCmdFin && f.stream_id == 10) {
                saw_fin10 = true;
            } else if (f.command == kCmdPsh && f.stream_id == 11) {
                sibling_got.append(reinterpret_cast<const char*>(data.data()), data.size());
            }
        }
        assert(saw_heart);
        assert(saw_fin10);
        assert(sibling_got == msg);

        release_sink.store(true, std::memory_order_release);
        sink_thread.join();
    }

    // 4. Pooled make_anytls_landing reuses a single authenticated TCP session across multiple streams.
    {
        int fwd_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fwd_lfd >= 0);
        int yes = 1;
        ::setsockopt(fwd_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in faddr{};
        faddr.sin_family = AF_INET;
        faddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        faddr.sin_port = 0;
        assert(::bind(fwd_lfd, reinterpret_cast<sockaddr*>(&faddr), sizeof faddr) == 0);
        assert(::listen(fwd_lfd, 16) == 0);
        socklen_t flen = sizeof faddr;
        assert(::getsockname(fwd_lfd, reinterpret_cast<sockaddr*>(&faddr), &flen) == 0);
        uint16_t fwd_port = ntohs(faddr.sin_port);

        std::atomic<int> tcp_accepts{0};
        std::atomic<bool> fwd_stop{false};
        std::thread fwd_thread([fwd_lfd, tls_port, &tcp_accepts, &fwd_stop]() {
            while (!fwd_stop.load(std::memory_order_acquire)) {
                int cfd = ::accept(fwd_lfd, nullptr, nullptr);
                if (cfd < 0) break;
                tcp_accepts.fetch_add(1, std::memory_order_relaxed);
                std::thread([cfd, tls_port]() {
                    int sfd = ::socket(AF_INET, SOCK_STREAM, 0);
                    sockaddr_in dst{};
                    dst.sin_family = AF_INET;
                    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    dst.sin_port = htons(tls_port);
                    if (sfd < 0 || ::connect(sfd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) != 0) {
                        if (sfd >= 0) ::close(sfd);
                        ::close(cfd);
                        return;
                    }
                    std::thread down([cfd, sfd]() {
                        uint8_t buf[16 * 1024];
                        for (;;) {
                            ssize_t n = ::recv(sfd, buf, sizeof buf, 0);
                            if (n <= 0) break;
                            if (!anytls_internal::fd_write_all(cfd, buf, static_cast<size_t>(n))) break;
                        }
                        ::shutdown(cfd, SHUT_WR);
                    });
                    uint8_t buf[16 * 1024];
                    for (;;) {
                        ssize_t n = ::recv(cfd, buf, sizeof buf, 0);
                        if (n <= 0) break;
                        if (!anytls_internal::fd_write_all(sfd, buf, static_cast<size_t>(n))) break;
                    }
                    ::shutdown(sfd, SHUT_WR);
                    down.join();
                    ::close(sfd);
                    ::close(cfd);
                }).detach();
            }
        });

        {
            AnyTlsLandingConfig cfg;
            cfg.address = "127.0.0.1";
            cfg.port = fwd_port;
            cfg.password = "secret";
            cfg.insecure = true;
            auto land = make_anytls_landing(cfg);

            // Two concurrent streams + two sequential streams must all share 1 TCP session.
            auto s1 = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            auto s2 = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s1 != nullptr && s2 != nullptr);
            const std::string m1 = "pooled-stream-1";
            const std::string m2 = "pooled-stream-2";
            stream_write_all(*s1, reinterpret_cast<const uint8_t*>(m1.data()), m1.size());
            stream_write_all(*s2, reinterpret_cast<const uint8_t*>(m2.data()), m2.size());
            auto r1 = stream_read_exact(*s1, m1.size());
            auto r2 = stream_read_exact(*s2, m2.size());
            assert(std::string(r1.begin(), r1.end()) == m1);
            assert(std::string(r2.begin(), r2.end()) == m2);
            s1.reset();
            s2.reset();

            auto s3 = land(Destination{"127.0.0.1", echo_port, Transport::Tcp});
            assert(s3 != nullptr);
            const std::string m3 = "pooled-stream-3";
            stream_write_all(*s3, reinterpret_cast<const uint8_t*>(m3.data()), m3.size());
            auto r3 = stream_read_exact(*s3, m3.size());
            assert(std::string(r3.begin(), r3.end()) == m3);
            s3.reset();
        }
        assert(tcp_accepts.load() == 1);

        fwd_stop.store(true, std::memory_order_release);
        ::shutdown(fwd_lfd, SHUT_RDWR);
        ::close(fwd_lfd);
        fwd_thread.join();
    }

    // 5. ShadowTLS v3 record length cap: rec_len <= 16384 (kMaxTlsPlain).
    {
        int sv[2]{-1, -1};
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        std::array<uint8_t, 32> rnd{};
        for (size_t i = 0; i < 32; ++i) rnd[i] = static_cast<uint8_t>(i + 1);
        anytls_internal::HmacSha1 rmac("pw", rnd, static_cast<uint8_t>('S'));
        anytls_internal::HmacSha1 wmac("pw", rnd, static_cast<uint8_t>('C'));
        auto tx = std::make_shared<anytls_internal::ShadowTlsV3Transport>(sv[0], rmac, wmac);

        std::vector<uint8_t> big = make_pattern(40000, 0x33);
        std::thread writer([&]() {
            assert(tx->write_all(big.data(), big.size()));
            tx->close();
        });

        size_t payload_seen = 0;
        int records = 0;
        while (payload_seen < big.size()) {
            uint8_t hdr[5]{};
            assert(anytls_internal::fd_read_exact(sv[1], hdr, 5));
            assert(hdr[0] == 23 && hdr[1] == 0x03 && hdr[2] == 0x03);
            uint16_t rec_len = static_cast<uint16_t>((uint16_t(hdr[3]) << 8) | hdr[4]);
            assert(rec_len <= anytls_internal::kMaxTlsPlain);
            assert(rec_len > 4);
            std::vector<uint8_t> body(rec_len);
            assert(anytls_internal::fd_read_exact(sv[1], body.data(), body.size()));
            payload_seen += (rec_len - 4);
            ++records;
        }
        assert(payload_seen == big.size());
        assert(records >= 3);
        writer.join();
        ::close(sv[1]);
    }

    // 6. ShadowTLS v3 TLS 1.2 downgrade non-XOR fallback:
    //    when decoy only speaks TLS 1.2, ShadowTLS v3 server falls back cleanly without XORing!
    {
        DecoyTlsServer decoy12;
        assert(decoy12.start(cert_pem, key_pem));
        SSL_CTX_set_max_proto_version(decoy12.ctx, TLS1_2_VERSION);

        Stats st;
        Outbound ob;
        AnyTlsInbound inbound("stls-v3-downgrade", ob, st);
        assert(inbound.add_user({"alice@example", "inner-pw"}));
        ShadowTlsServerConfig scfg;
        scfg.version = 3;
        scfg.password = "outer-v3-pw";
        scfg.handshake_host = "127.0.0.1";
        scfg.handshake_port = decoy12.port;
        uint16_t sport = free_port();
        assert(inbound.listen_shadowtls("127.0.0.1", sport, scfg));

        // Craft a real BoringSSL TLS 1.2 client whose ClientHello session_id carries a
        // matching ShadowTLS v3 HMAC tag (simulating a TLS 1.2 downgrade by the decoy).
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        struct timeval tv{5, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(sport);
        assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);

        SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);
        SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
        SSL* ssl = SSL_new(cctx);
        BIO* rbio = ::BIO_new(::BIO_s_mem());
        BIO* wbio = ::BIO_new(::BIO_s_mem());
        SSL_set_bio(ssl, rbio, wbio);

        // Drive first flight (ClientHello) into wbio and inject a 32-byte session_id with v3 tag.
        int rc = SSL_connect(ssl);
        assert(rc <= 0);
        size_t pend = ::BIO_ctrl_pending(wbio);
        assert(pend > 44);
        std::vector<uint8_t> ch_rec(pend);
        assert(::BIO_read(wbio, ch_rec.data(), static_cast<int>(pend)) == static_cast<int>(pend));
        // If BoringSSL TLS 1.2 emitted empty session_id, verify normal TLS 1.2 fallback;
        // if 32-byte session_id is present, tag it with ShadowTLS v3 HMAC so server enters v3 path!
        if (ch_rec.size() > 5 + 39 && ch_rec[0] == 22 && ch_rec[5] == 1 && ch_rec[5 + 38] == 32) {
            std::memset(ch_rec.data() + 5 + 67, 0, 4);
            anytls_internal::HmacSha1 mac("outer-v3-pw");
            mac.update(ch_rec.data() + 5, ch_rec.size() - 5);
            auto tag = mac.tag4();
            std::memcpy(ch_rec.data() + 5 + 67, tag.data(), 4);
        }
        assert(anytls_internal::fd_write_all(fd, ch_rec.data(), ch_rec.size()));

        // Complete TLS 1.2 handshake and verify ApplicationData is NOT XOR-corrupted.
        for (;;) {
            rc = SSL_connect(ssl);
            size_t out_n = ::BIO_ctrl_pending(wbio);
            if (out_n > 0) {
                std::vector<uint8_t> out(out_n);
                assert(::BIO_read(wbio, out.data(), static_cast<int>(out_n)) ==
                       static_cast<int>(out_n));
                assert(anytls_internal::fd_write_all(fd, out.data(), out.size()));
            }
            if (rc == 1) break;
            assert(SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ);
            uint8_t raw[4096];
            ssize_t got = anytls_internal::fd_read_some(fd, raw, sizeof raw);
            assert(got > 0);
            assert(::BIO_write(rbio, raw, static_cast<int>(got)) == static_cast<int>(got));
        }

        const std::string probe = "tls12-downgrade-ok";
        assert(SSL_write(ssl, probe.data(), static_cast<int>(probe.size())) ==
               static_cast<int>(probe.size()));
        {
            size_t out_n = ::BIO_ctrl_pending(wbio);
            std::vector<uint8_t> out(out_n);
            assert(::BIO_read(wbio, out.data(), static_cast<int>(out_n)) ==
                   static_cast<int>(out_n));
            assert(anytls_internal::fd_write_all(fd, out.data(), out.size()));
        }
        std::string expected = "DECOY:" + probe;
        std::string received;
        while (received.size() < expected.size()) {
            uint8_t plain[256];
            int n = SSL_read(ssl, plain, sizeof plain);
            if (n > 0) {
                received.append(reinterpret_cast<const char*>(plain), static_cast<size_t>(n));
                continue;
            }
            assert(SSL_get_error(ssl, n) == SSL_ERROR_WANT_READ);
            uint8_t raw[4096];
            ssize_t got = anytls_internal::fd_read_some(fd, raw, sizeof raw);
            assert(got > 0);
            assert(::BIO_write(rbio, raw, static_cast<int>(got)) == static_cast<int>(got));
        }
        assert(received == expected);
        SSL_free(ssl);
        SSL_CTX_free(cctx);
        ::close(fd);
    }

    // 7. ShadowTLS v3 HelloRetryRequest (HRR) client + server handling.
    {
        // Mock HRR peer verifying connect_shadowtls_client handles HRR and sends ClientHello2
        // with the requested group (P-256 = 0x0017), echoed session_id, and echoed cookie.
        int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(lfd >= 0);
        int yes = 1;
        ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        assert(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
        assert(::listen(lfd, 4) == 0);
        socklen_t alen = sizeof addr;
        assert(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
        uint16_t hrr_port = ntohs(addr.sin_port);

        std::atomic<bool> ch2_verified{false};
        std::thread hrr_srv([lfd, &ch2_verified]() {
            int cfd = ::accept(lfd, nullptr, nullptr);
            if (cfd < 0) {
                ::close(lfd);
                return;
            }
            uint8_t hdr[5]{};
            if (anytls_internal::fd_read_exact(cfd, hdr, 5) && hdr[0] == 22) {
                size_t blen = (size_t(hdr[3]) << 8) | hdr[4];
                std::vector<uint8_t> ch1(blen);
                if (anytls_internal::fd_read_exact(cfd, ch1.data(), ch1.size()) &&
                    ch1.size() >= 71 && ch1[38] == 32) {
                    // Build RFC 8446 HelloRetryRequest asking for P-256 (0x0017) + cookie "hrr-ck".
                    static constexpr uint8_t kHrrRnd[32] = {
                        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                        0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                        0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
                    std::vector<uint8_t> exts = {
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,        // supported_versions: TLS 1.3
                        0x00, 0x33, 0x00, 0x02, 0x00, 0x17,        // key_share: secp256r1
                        0x00, 0x2c, 0x00, 0x08, 0x00, 0x06, 'h', 'r', 'r', '-', 'c', 'k',
                    };
                    std::vector<uint8_t> body;
                    body.push_back(0x03);
                    body.push_back(0x03);
                    body.insert(body.end(), kHrrRnd, kHrrRnd + 32);
                    body.push_back(32);
                    body.insert(body.end(), ch1.begin() + 39, ch1.begin() + 71);
                    body.push_back(0x13);
                    body.push_back(0x01);  // TLS_AES_128_GCM_SHA256
                    body.push_back(0x00);
                    body.push_back(static_cast<uint8_t>(exts.size() >> 8));
                    body.push_back(static_cast<uint8_t>(exts.size() & 0xFF));
                    body.insert(body.end(), exts.begin(), exts.end());

                    std::vector<uint8_t> rec = {22, 0x03, 0x03, 0, 0, 0x02, 0, 0, 0};
                    size_t mlen = body.size();
                    rec[6] = static_cast<uint8_t>((mlen >> 16) & 0xFF);
                    rec[7] = static_cast<uint8_t>((mlen >> 8) & 0xFF);
                    rec[8] = static_cast<uint8_t>(mlen & 0xFF);
                    rec.insert(rec.end(), body.begin(), body.end());
                    size_t rlen = rec.size() - 5;
                    rec[3] = static_cast<uint8_t>((rlen >> 8) & 0xFF);
                    rec[4] = static_cast<uint8_t>(rlen & 0xFF);
                    anytls_internal::fd_write_all(cfd, rec.data(), rec.size());

                    // Read ClientHello2 and verify session_id echo + cookie echo.
                    uint8_t hdr2[5]{};
                    if (anytls_internal::fd_read_exact(cfd, hdr2, 5) && hdr2[0] == 22) {
                        size_t blen2 = (size_t(hdr2[3]) << 8) | hdr2[4];
                        std::vector<uint8_t> ch2(blen2);
                        if (anytls_internal::fd_read_exact(cfd, ch2.data(), ch2.size()) &&
                            ch2.size() >= 71 && ch2[0] == 0x01 && ch2[38] == 32 &&
                            std::memcmp(ch1.data() + 39, ch2.data() + 39, 32) == 0) {
                            const char needle[] = "hrr-ck";
                            auto found = std::search(ch2.begin(), ch2.end(), needle, needle + 6);
                            if (found != ch2.end()) {
                                ch2_verified.store(true, std::memory_order_release);
                            }
                        }
                    }
                }
            }
            ::close(cfd);
            ::close(lfd);
        });

        int cfd = anytls_internal::dial_tcp_host("127.0.0.1", hrr_port, nullptr, 3000);
        assert(cfd >= 0);
        AnyTlsLandingConfig lcfg;
        lcfg.address = "127.0.0.1";
        lcfg.port = hrr_port;
        lcfg.password = "inner-pw";
        lcfg.shadowtls_version = 3;
        lcfg.shadowtls_password = "outer-v3-pw";
        lcfg.shadowtls_sni = "localhost";
        lcfg.insecure = true;
        // Peer closes after verifying ClientHello2, so connect returns nullptr after HRR round-trip.
        auto tr = anytls_internal::connect_shadowtls_client(cfd, lcfg);
        assert(tr == nullptr);
        hrr_srv.join();
        assert(ch2_verified.load());

        // Server-side HRR test: real BoringSSL P-256-only decoy sends HRR to an X25519-only
        // ClientHello1; ShadowTLS v3 server must relay HRR + ClientHello2 and derive the
        // handshake HMAC key from ServerHello2's server_random (NOT kHrrRandom).
        DecoyTlsServer p256_decoy;
        assert(p256_decoy.start(cert_pem, key_pem));
        assert(SSL_CTX_set1_groups_list(p256_decoy.ctx, "P-256") == 1);

        Stats hrr_stats;
        Outbound hrr_out;
        AnyTlsInbound hrr_inbound("stls-v3-hrr", hrr_out, hrr_stats);
        assert(hrr_inbound.add_user({"alice@example", "inner-pw"}));
        ShadowTlsServerConfig hcfg;
        hcfg.version = 3;
        hcfg.password = "hrr-v3-pw";
        hcfg.handshake_host = "127.0.0.1";
        hcfg.handshake_port = p256_decoy.port;
        uint16_t hsport = free_port();
        assert(hrr_inbound.listen_shadowtls("127.0.0.1", hsport, hcfg));

        int sfd = anytls_internal::dial_tcp_host("127.0.0.1", hsport, nullptr, 3000);
        assert(sfd >= 0);

        auto build_ch = [&](bool with_p256, const uint8_t sid[32], bool sign_v3) {
            auto push16 = [](std::vector<uint8_t>& v, uint16_t x) {
                v.push_back(static_cast<uint8_t>(x >> 8));
                v.push_back(static_cast<uint8_t>(x & 0xFF));
            };
            std::vector<uint8_t> exts;
            auto add_ext = [&](uint16_t t, const std::vector<uint8_t>& b) {
                push16(exts, t);
                push16(exts, static_cast<uint16_t>(b.size()));
                exts.insert(exts.end(), b.begin(), b.end());
            };
            add_ext(0x000a, {0x00, 0x04, 0x00, 0x1d, 0x00, 0x17});  // X25519 + P-256
            add_ext(0x000d, {0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x04, 0x01});
            add_ext(0x002b, {0x02, 0x03, 0x04});  // TLS 1.3
            std::vector<uint8_t> ks;
            if (with_p256) {
                // Valid uncompressed generator point G on P-256 (secp256r1)
                static constexpr uint8_t kP256G[65] = {
                    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5,
                    0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4,
                    0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a,
                    0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33,
                    0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5};
                push16(ks, 4 + 65);
                push16(ks, 0x0017);
                push16(ks, 65);
                ks.insert(ks.end(), kP256G, kP256G + 65);
            } else {
                uint8_t xpub[32]{};
                xpub[0] = 9;
                push16(ks, 4 + 32);
                push16(ks, 0x001d);
                push16(ks, 32);
                ks.insert(ks.end(), xpub, xpub + 32);
            }
            add_ext(0x0033, ks);

            std::vector<uint8_t> body;
            push16(body, 0x0303);
            for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(0x10 + i));
            body.push_back(32);
            body.insert(body.end(), sid, sid + 32);
            push16(body, 2);
            push16(body, 0x1301);
            body.push_back(1);
            body.push_back(0);
            push16(body, static_cast<uint16_t>(exts.size()));
            body.insert(body.end(), exts.begin(), exts.end());

            std::vector<uint8_t> hs;
            hs.push_back(0x01);
            hs.push_back(static_cast<uint8_t>((body.size() >> 16) & 0xFF));
            hs.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
            hs.push_back(static_cast<uint8_t>(body.size() & 0xFF));
            hs.insert(hs.end(), body.begin(), body.end());
            if (sign_v3) {
                std::memset(hs.data() + 67, 0, 4);
                anytls_internal::HmacSha1 mac("hrr-v3-pw");
                mac.update(hs.data(), hs.size());
                auto tag = mac.tag4();
                std::memcpy(hs.data() + 67, tag.data(), 4);
            }
            std::vector<uint8_t> rec = {22, 0x03, 0x01, static_cast<uint8_t>(hs.size() >> 8),
                                        static_cast<uint8_t>(hs.size() & 0xFF)};
            rec.insert(rec.end(), hs.begin(), hs.end());
            return rec;
        };

        uint8_t sid[32]{};
        for (int i = 0; i < 28; ++i) sid[i] = static_cast<uint8_t>(0x40 + i);
        auto ch1_rec = build_ch(/*with_p256=*/false, sid, /*sign_v3=*/true);
        std::memcpy(sid, ch1_rec.data() + 5 + 39, 32);
        assert(anytls_internal::fd_write_all(sfd, ch1_rec.data(), ch1_rec.size()));

        auto read_rec = [&](std::vector<uint8_t>& out) -> bool {
            uint8_t h[5]{};
            if (!anytls_internal::fd_read_exact(sfd, h, 5)) return false;
            size_t blen = (size_t(h[3]) << 8) | h[4];
            out.resize(5 + blen);
            std::memcpy(out.data(), h, 5);
            return blen == 0 || anytls_internal::fd_read_exact(sfd, out.data() + 5, blen);
        };

        static constexpr uint8_t kHrrMagic[32] = {
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
            0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
            0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

        std::vector<uint8_t> hrr_rec;
        assert(read_rec(hrr_rec));
        assert(hrr_rec.size() >= 43 && hrr_rec[0] == 22 && hrr_rec[5] == 2);
        assert(std::memcmp(hrr_rec.data() + 11, kHrrMagic, 32) == 0);

        auto ch2_rec = build_ch(/*with_p256=*/true, sid, /*sign_v3=*/false);
        assert(anytls_internal::fd_write_all(sfd, ch2_rec.data(), ch2_rec.size()));

        std::vector<uint8_t> sh2_rec;
        do {
            assert(read_rec(sh2_rec));
        } while (sh2_rec[0] == 20);  // skip optional CCS
        assert(sh2_rec.size() >= 43 && sh2_rec[0] == 22 && sh2_rec[5] == 2);
        std::array<uint8_t, 32> sh2_rnd{};
        std::memcpy(sh2_rnd.data(), sh2_rec.data() + 11, 32);
        assert(std::memcmp(sh2_rnd.data(), kHrrMagic, 32) != 0);

        // Next ApplicationData record must carry a valid ShadowTLS v3 handshake HMAC tag
        // derived from sh2_rnd (NOT kHrrMagic!).
        std::vector<uint8_t> app_rec;
        do {
            assert(read_rec(app_rec));
        } while (app_rec[0] == 20);
        assert(app_rec[0] == 23 && app_rec.size() > 9);
        anytls_internal::HmacSha1 hs_mac("hrr-v3-pw", sh2_rnd, std::nullopt);
        hs_mac.update(app_rec.data() + 9, app_rec.size() - 9);
        auto expected_tag = hs_mac.tag4();
        assert(std::memcmp(expected_tag.data(), app_rec.data() + 5, 4) == 0);
        ::close(sfd);
    }
}

void test_launch_rollback(const std::string& cert, const std::string& key, uint16_t echo_port) {
    Outbound out;
    Stats stats;
    std::atomic<bool> fail{false};
    AnyTlsInbound node("rollback", out, stats);
    node.set_thread_start_hook_for_test([&] {
        if (fail.exchange(false)) {
            throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
        }
    });
    assert(node.add_user({"alice@example", "secret"}));
    const auto port = free_port();
    ShadowTlsServerConfig shadow;
    shadow.version = 1;
    shadow.handshake_host = "127.0.0.1";
    shadow.handshake_port = echo_port;
    fail = true;
    assert(!node.listen_shadowtls("127.0.0.1", port, shadow) && !fail.load());
    fail = true;
    assert(!node.listen("127.0.0.1", port, cert, key) && !fail.load());
    assert(node.listen("127.0.0.1", port, cert, key));

    // The accept loop owns the socket until the connection worker starts.
    fail = true;
    int fd = anytls_internal::dial_tcp_host("127.0.0.1", port, nullptr);
    assert(fd >= 0);
    anytls_internal::set_socket_timeouts(fd, 3000);
    uint8_t byte;
    assert(::recv(fd, &byte, 1, 0) == 0 && !fail.load());
    ::close(fd);

    AnyTlsLandingConfig cfg;
    cfg.address = "127.0.0.1";
    cfg.port = port;
    cfg.password = "secret";
    cfg.ca_pem = cert;
    cfg.server_name = "localhost";
    auto dial = make_anytls_landing(cfg);
    Destination target{cfg.address, echo_port, Transport::Tcp};
    auto sibling = dial(target);
    assert(sibling);
    fail = true;
    assert(!dial(target) && !fail.load());
    auto ping = make_pattern(27, 0x55);
    stream_write_all(*sibling, ping.data(), ping.size());
    assert(stream_read_exact(*sibling, ping.size()) == ping);

    // Retrying the same datagram destination must launch a new target worker.
    int sink = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(sink >= 0);
    anytls_internal::set_socket_timeouts(sink, 3000);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(address);
    assert(::bind(sink, reinterpret_cast<sockaddr*>(&address), len) == 0);
    assert(::getsockname(sink, reinterpret_cast<sockaddr*>(&address), &len) == 0);
    auto udp = dial({cfg.address, ntohs(address.sin_port), Transport::Udp});
    assert(udp);
    fail = true;
    assert(udp->write(ping.data(), ping.size()) == ping.size());
    for (int i = 0; i < 1000 && fail.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    assert(!fail.load());
    ping[0] ^= 0xff;
    assert(udp->write(ping.data(), ping.size()) == ping.size());
    std::vector<uint8_t> packet(ping.size());
    assert(::recv(sink, packet.data(), packet.size(), 0) == static_cast<ssize_t>(ping.size()));
    assert(packet == ping);
    ::close(sink);
}

// Keep incomplete handshakes alive across stop. The listener must join before
// its descriptor can be recycled and no late worker may miss shutdown.
void test_listener_stop(const std::string& cert, const std::string& key) {
    Outbound out;
    Stats stats;
    for (int round = 0; round < 12; ++round) {
        uint16_t port = free_port();
        std::vector<int> peers;
        {
            AnyTlsInbound node("stop", out, stats);
            assert(node.listen("127.0.0.1", port, cert, key));
            for (int i = 0; i < round % 5; ++i) {
                int fd = anytls_internal::dial_tcp_host("127.0.0.1", port, nullptr);
                assert(fd >= 0);
                peers.push_back(fd);
            }
        }
        for (int fd : peers) ::close(fd);
    }
}

namespace contract_tests {
using namespace kerlico::anytls_internal;

int count_open_fds() {
#if defined(__APPLE__)
    proc_fdinfo list[4096];
    int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, list, sizeof(list));
    assert(n > 0 && size_t(n) < sizeof(list) && size_t(n) % sizeof(proc_fdinfo) == 0);
    return n / static_cast<int>(sizeof(proc_fdinfo));
#else
    DIR* fds = opendir("/proc/self/fd");
    assert(fds);
    int count = 0;
    while (auto* entry = readdir(fds)) {
        if (entry->d_name[0] != '.') ++count;
    }
    assert(closedir(fds) == 0);
    return count - 1;
#endif
}

void test_late_tcp_adoption() {
    const int baseline = count_open_fds();
    check_tcp_adoption_states([](InboundStream& stream, bool terminal) {
        int pair[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        const uint8_t payload = 42;
        const bool taken = stream.try_adopt_native_tcp_fd(pair[0], {}, 300, &payload, 1);
        assert(taken == terminal);
        uint8_t byte{};
        if (terminal) {
            assert(::fcntl(pair[0], F_GETFD) == -1 && errno == EBADF);
            assert(::recv(pair[1], &byte, 1, MSG_DONTWAIT) == 0);
        } else {
            assert(::fcntl(pair[0], F_GETFD) >= 0);
            assert(::send(pair[0], &payload, 1, 0) == 1);
            assert(::recv(pair[1], &byte, 1, MSG_DONTWAIT) == 1 && byte == payload);
            ::close(pair[0]);
        }
        ::close(pair[1]);
    });
    assert(count_open_fds() == baseline);
}

void test_shard_owner_retirement() {
    using Reactor = AnyTlsRelayReactor;
    struct Probe final : Reactor::Flow {
        int fd{-1};
        std::promise<bool> retired;
        bool expired(int64_t) const override { return false; }
        int on_event(int events, int64_t, int64_t, AlignedRawBuf&, Reactor::CorkList&) override {
            assert(events & Reactor::kEvRead);
            char byte{};
            assert(::read(fd, &byte, 1) == 1 && byte == 'b');
            return Reactor::kRetire;
        }
        void retire(bool fin) override {
            assert(fd >= 0 && ::close(fd) == 0);
            fd = -1;
            retired.set_value(fin);
        }
    };

    const auto baseline = count_open_fds();
    {
        Reactor::Shard shard;
        auto first = std::make_shared<Probe>();
        auto second = std::make_shared<Probe>();
        auto a = first->retired.get_future();
        auto b = second->retired.get_future();
        int one[2], two[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, one) == 0);
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, two) == 0);
        first->fd = one[0];
        second->fd = two[0];
        const auto stale = shard.add(first.get(), first->fd, first, false);
        shard.add(second.get(), second->fd, second, false);
        shard.close_owner_sync(first.get());
        assert(a.wait_for(std::chrono::seconds(0)) == std::future_status::ready);
        assert(!a.get());
        // Late commands for a retired token must not close its sibling.
        shard.enable_write(stale);
        shard.update_interest(stale, Reactor::kRetire);
        assert(::write(two[1], "b", 1) == 1);
        assert(b.wait_for(std::chrono::seconds(3)) == std::future_status::ready);
        assert(b.get());
        ::close(one[1]);
        ::close(two[1]);
    }
    assert(count_open_fds() == baseline);
}

struct Origin {
    int fd;
    uint16_t port;
    explicit Origin(bool udp = false, int window = 0) {
        fd = ::socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
        assert(fd >= 0);
        if (window) assert(::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &window, sizeof(window)) == 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t n = sizeof(addr);
        assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), n) == 0);
        assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &n) == 0);
        port = ntohs(addr.sin_port);
        if (!udp) assert(::listen(fd, 4) == 0);
        set_socket_timeouts(fd, 5000);
    }
    ~Origin() { ::close(fd); }
    Origin(const Origin&) = delete;
    Origin& operator=(const Origin&) = delete;
    void take_connection() {
        pollfd pfd{fd, POLLIN, 0};
        assert(::poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN));
        int data = ::accept(fd, nullptr, nullptr);
        assert(data >= 0);
        ::close(fd);
        fd = data;
        set_socket_timeouts(fd, 5000);
    }
    void receive(const std::vector<uint8_t>& expected) const {
        std::vector<uint8_t> bytes(expected.size());
        assert(fd_read_exact(fd, bytes.data(), bytes.size()));
        assert(bytes == expected);
    }
};

struct LiveNode {
    Outbound outbound;
    Stats stats;
    uint16_t port;
    std::unique_ptr<AnyTlsInbound> server;
    LiveNode(const std::string& cert, const std::string& key, bool sniff) : port(free_port()) {
        NodeRoute route;
        route.default_choice = OutboundChoice::NativeV4;
        route.sniff = sniff;
        if (sniff) {
            route.rules.push_back(
                Rule{{"full:contract.invalid"}, OutboundChoice::NativeV4, std::nullopt});
        }
        outbound.set_node_route("contract", std::move(route));
        server = std::make_unique<AnyTlsInbound>("contract", outbound, stats);
        assert(server->add_user({"alice@example", "secret"}));
        assert(server->listen("127.0.0.1", port, cert, key));
    }
    void stop(int expected) {
        ::alarm(10);
        server.reset();
        const int actual = count_open_fds();
        ::alarm(0);
        if (actual != expected) {
            std::fprintf(stderr, "immediate post-stop FD count %d, expected %d\n", actual,
                         expected);
        }
        assert(actual == expected);
    }
    void check_stats(uint64_t up, uint64_t down) const {
        for (std::string name :
             {"user>>>alice@example", "inbound>>>contract", "outbound>>>native-v4"}) {
            assert(stats.get(name + ">>>traffic>>>uplink") == up);
            assert(stats.get(name + ">>>traffic>>>downlink") == down);
        }
    }
};

void require_frame(SSL* peer, uint8_t command, uint32_t id,
                   const std::vector<uint8_t>& expected = {}) {
    Frame frame{};
    std::vector<uint8_t> bytes;
    assert(read_frame(peer, frame, bytes));
    assert(frame.command == command && frame.stream_id == id && bytes == expected);
}

void authenticate_peer(TestClient& client) {
    assert(client.valid());
    set_socket_timeouts(client.raw_fd(), 5000);
    const std::vector<uint8_t> settings{'v', '=', '2'};
    std::vector<uint8_t> frames;
    append_frame(frames, kCmdSettings, 0, settings.data(), settings.size());
    assert(client.authenticate("secret", frames));
    require_frame(client.raw_ssl(), kCmdServerSettings, 0, settings);
}

void open_target(SSL* peer, uint32_t id, Origin& target,
                 const std::vector<uint8_t>& first = {}, bool udp = false) {
    std::vector<uint8_t> request;
    if (udp) {
        assert(encode_target_addr(std::string(kUotV2Host), 0, AddrFamily::Socks, request));
        request.push_back(1);
    }
    assert(encode_target_addr("127.0.0.1", target.port, AddrFamily::Socks, request));
    request.insert(request.end(), first.begin(), first.end());
    assert(request.size() <= kMaxFrameData);
    assert(send_frame(peer, kCmdSyn, id, nullptr, 0));
    assert(send_frame(peer, kCmdPsh, id, request.data(), request.size()));
    require_frame(peer, kCmdSynAck, id);
    if (!udp) target.take_connection();
}

void test_pending_fin_and_sibling(const std::string& cert, const std::string& key) {
    Origin slow(false, 16384), fast;
    const int peers = count_open_fds();
    LiveNode node(cert, key, true);
    TestClient client(node.port);
    authenticate_peer(client);
    SSL* peer = client.raw_ssl();
    auto bytes = make_pattern(3 * 1024 * 1024 + 31, 0x52);
    for (size_t i = 0; i + sizeof(i) <= bytes.size(); i += 4096) {
        std::memcpy(bytes.data() + i, &i, sizeof(i));
    }
    constexpr size_t prefix = 8193;
    open_target(peer, 21, slow, std::vector<uint8_t>(bytes.begin(), bytes.begin() + prefix));
    auto ping = make_pattern(57, 0x83);
    open_target(peer, 22, fast, ping);
    fast.receive(ping);
    for (size_t offset = prefix; offset < bytes.size();) {
        size_t take = std::min<size_t>(32768, bytes.size() - offset);
        assert(send_frame(peer, kCmdPsh, 21, bytes.data() + offset, take));
        offset += take;
    }
    assert(send_frame(peer, kCmdFin, 21, nullptr, 0));
    assert(send_frame(peer, kCmdHeartRequest, 91, nullptr, 0));
    require_frame(peer, kCmdHeartResponse, 91);
    assert(send_frame(peer, kCmdPsh, 22, ping.data(), ping.size()));
    fast.receive(ping);
    assert(fd_write_all(fast.fd, ping.data(), ping.size()));
    assert(client.read_reply(22, ping.size()) == ping);
    slow.receive(bytes);
    uint8_t extra;
    assert(::recv(slow.fd, &extra, 1, 0) == 0);
    assert(::shutdown(fast.fd, SHUT_WR) == 0);
    require_frame(peer, kCmdFin, 22);
    node.stop(peers + 1);
    node.check_stats(bytes.size() + 2 * ping.size(), ping.size());
}

void test_stop_with_udp_and_tcp(const std::string& cert, const std::string& key) {
    Origin first(true), second(true), target;
    const int peers = count_open_fds();
    LiveNode node(cert, key, false);
    TestClient client(node.port);
    authenticate_peer(client);
    auto* peer = client.raw_ssl();
    auto ping = make_pattern(37, 0x25);
    open_target(peer, 31, target, ping);
    target.receive(ping);
    uint64_t amount = 0;
    uint32_t id = 32;
    for (Origin* leg : {&first, &second}) {
        auto packet = make_pattern(1000 + id, static_cast<uint8_t>(id));
        std::vector<uint8_t> frame{uint8_t(packet.size() >> 8), uint8_t(packet.size())};
        frame.insert(frame.end(), packet.begin(), packet.end());
        open_target(peer, id, *leg, frame, true);
        sockaddr_in src{};
        socklen_t length = sizeof(src);
        auto* addr = reinterpret_cast<sockaddr*>(&src);
        std::array<uint8_t, 2048> got;
        auto n = ::recvfrom(leg->fd, got.data(), got.size(), 0, addr, &length);
        assert(n == static_cast<ssize_t>(packet.size()));
        assert(std::equal(packet.begin(), packet.end(), got.begin()));
        assert(::sendto(leg->fd, got.data(), static_cast<size_t>(n), 0, addr, length) == n);
        assert(client.read_reply(id, frame.size()) == frame);
        amount += packet.size();
        ++id;
    }
    node.stop(peers + 1);
    node.check_stats(amount + ping.size(), amount);
}

void test_stop_on_blocked_carrier(const std::string& cert, const std::string& key) {
    Origin target;
    const int peers = count_open_fds();
    LiveNode node(cert, key, false);
    TestClient client(node.port);
    authenticate_peer(client);
    int small = 8192;
    assert(::setsockopt(client.raw_fd(), SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
    assert(::setsockopt(target.fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    const int target_flags = ::fcntl(target.fd, F_GETFL, 0);
    assert(target_flags >= 0 && ::fcntl(target.fd, F_SETFL, target_flags | O_NONBLOCK) == 0);
    open_target(client.raw_ssl(), 41, target);
    auto block = make_pattern(32768, 0x67);
    size_t sent = 0;
    bool blocked = false;
    while (sent < 16u * 1024 * 1024) {
        auto n = ::send(target.fd, block.data(), block.size(), MSG_DONTWAIT);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        assert(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        pollfd pfd{target.fd, POLLOUT, 0};
        int rc = ::poll(&pfd, 1, 100);
        if (rc == 0) {
            blocked = true;
            break;
        }
        assert(rc == 1 && (pfd.revents & POLLOUT));
    }
    assert(blocked && sent > 0);
    node.stop(peers + 1);
}

struct PeerMessages {
    unsigned replies{};
    unsigned tickets{};
    static void observe(int writing, int, int type, const void* buf, size_t n, SSL*, void* arg) {
        if (type != SSL3_RT_HANDSHAKE || n < 4) return;
        auto* messages = static_cast<PeerMessages*>(arg);
        const auto* data = static_cast<const uint8_t*>(buf);
        if (data[0] == SSL3_MT_NEW_SESSION_TICKET) ++messages->tickets;
        if (!writing && data[0] == SSL3_MT_KEY_UPDATE) {
            assert(n == 5 && data[1] == 0 && data[2] == 0 && data[3] == 1);
            assert(data[4] == SSL_KEY_UPDATE_NOT_REQUESTED);
            ++messages->replies;
        }
    }
};

bssl::UniquePtr<SSL_CTX> tls_contract_ctx(uint16_t version, bool server,
                                          const std::string& cert, const std::string& key) {
    bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
    assert(ctx && SSL_CTX_set_min_proto_version(ctx.get(), version));
    assert(SSL_CTX_set_max_proto_version(ctx.get(), version));
    bssl::UniquePtr<BIO> c(BIO_new_mem_buf(cert.data(), static_cast<int>(cert.size())));
    bssl::UniquePtr<X509> x(PEM_read_bio_X509(c.get(), nullptr, nullptr, nullptr));
    assert(x);
    if (server) {
        bssl::UniquePtr<BIO> k(BIO_new_mem_buf(key.data(), static_cast<int>(key.size())));
        bssl::UniquePtr<EVP_PKEY> pk(PEM_read_bio_PrivateKey(k.get(), nullptr, nullptr, nullptr));
        assert(pk && SSL_CTX_use_PrivateKey(ctx.get(), pk.get()));
        assert(SSL_CTX_use_certificate(ctx.get(), x.get()));
        assert(SSL_CTX_check_private_key(ctx.get()));
        if (version == TLS1_3_VERSION) assert(SSL_CTX_set_num_tickets(ctx.get(), 2));
    } else {
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx.get()), x.get()));
    }
    return ctx;
}

void test_tls_control_peer(const std::string& cert, const std::string& key, uint16_t version,
                           bool transport_is_server, bool fatal) {
    auto port = free_port();
    int listener = bind_tcp_listener("127.0.0.1", port);
    assert(listener >= 0);
    int client = dial_tcp_host("127.0.0.1", port, nullptr, 5000);
    assert(client >= 0);
    int server = ::accept(listener, nullptr, nullptr);
    assert(server >= 0);
    ::close(listener);
    int peer_fd = transport_is_server ? client : server;
    int transport_fd = transport_is_server ? server : client;
    set_socket_timeouts(peer_fd, 5000);
    auto peer_ctx = tls_contract_ctx(version, !transport_is_server, cert, key);
    PeerMessages messages;
    bssl::UniquePtr<SSL> peer(SSL_new(peer_ctx.get()));
    assert(peer && SSL_set_fd(peer.get(), peer_fd));
    SSL_set_msg_callback_arg(peer.get(), &messages);
    SSL_set_msg_callback(peer.get(), PeerMessages::observe);
    if (transport_is_server) {
        assert(SSL_set_tlsext_host_name(peer.get(), "localhost"));
        assert(X509_VERIFY_PARAM_set1_host(SSL_get0_param(peer.get()), "localhost", 9));
    }
    constexpr std::array<size_t, 5> lengths{17, 16385, 65536 + 29, 16383, 47};
    std::thread endpoint([&] {
        std::shared_ptr<TlsTransport> transport;
        if (transport_is_server) {
            auto ctx = tls_contract_ctx(version, true, cert, key);
            transport = TlsTransport::accept_server(transport_fd, ctx.get());
        } else {
            AnyTlsLandingConfig cfg;
            cfg.address = "127.0.0.1";
            cfg.port = port;
            cfg.server_name = "localhost";
            cfg.ca_pem = cert;
            transport = TlsTransport::connect_client(transport_fd, cfg);
        }
        assert(transport);
        transport->set_read_timeout_ms(5000);
        for (size_t i = 0; i < lengths.size(); ++i) {
            std::vector<uint8_t> request(lengths[i]);
            for (size_t off = 0; off < request.size();) {
                size_t take = std::min<size_t>(request.size() - off, 997);
                auto n = transport->read_some(request.data() + off, take);
                assert(n > 0 && size_t(n) <= take);
                off += size_t(n);
            }
            assert(request == make_pattern(lengths[i], uint8_t(i + 27)));
            assert(transport->write_all(request.data(), request.size()));
        }
        uint8_t byte;
        auto n = transport->read_some(&byte, 1);
        assert(fatal ? n < 0 : n == 0);
    });
    assert((transport_is_server ? SSL_connect(peer.get()) : SSL_accept(peer.get())) == 1);
    assert(SSL_version(peer.get()) == version);
    unsigned expected_replies = 0;
    for (size_t i = 0; i < lengths.size(); ++i) {
        if (version == TLS1_3_VERSION && i >= 1 && i <= 3) {
            const int type = i == 1 ? SSL_KEY_UPDATE_NOT_REQUESTED : SSL_KEY_UPDATE_REQUESTED;
            assert(SSL_key_update(peer.get(), type) == 1);
            if (type == SSL_KEY_UPDATE_REQUESTED) ++expected_replies;
            if (i == 3) assert(SSL_write(peer.get(), nullptr, 0) == 0);
        }
        auto sent = make_pattern(lengths[i], uint8_t(i + 27));
        assert(ssl_write_all(peer.get(), sent.data(), sent.size()));
        std::vector<uint8_t> received(sent.size());
        assert(ssl_read_exact(peer.get(), received.data(), received.size()));
        assert(received == sent && messages.replies == expected_replies);
    }
    if (version == TLS1_3_VERSION) assert(messages.tickets == 2);
    if (fatal) {
        assert(SSL_send_fatal_alert(peer.get(), SSL_AD_INTERNAL_ERROR) == 1);
    } else {
        assert(SSL_shutdown(peer.get()) >= 0);
    }
    endpoint.join();
    peer.reset();
    ::close(peer_fd);
}

void run_all(const std::string& cert, const std::string& key) {
    const int start = count_open_fds();
    test_listener_stop(cert, key);
    assert(count_open_fds() == start);
    test_pending_fin_and_sibling(cert, key);
    assert(count_open_fds() == start);
    for (int i = 0; i < 8; ++i) {
        test_stop_with_udp_and_tcp(cert, key);
        assert(count_open_fds() == start);
    }
    test_stop_on_blocked_carrier(cert, key);
    assert(count_open_fds() == start);
    for (bool server : {true, false}) {
        test_tls_control_peer(cert, key, TLS1_2_VERSION, server, false);
        test_tls_control_peer(cert, key, TLS1_3_VERSION, server, false);
        test_tls_control_peer(cert, key, TLS1_3_VERSION, server, true);
    }
    assert(count_open_fds() == start);

    // Duplicate CmdSyn on an adopted native TCP stream after client half-close (CmdFin)
    // while downlink is still open must be rejected and release all descriptors once the
    // sole live AnyTlsInbound drops its AnyTlsRelayReactor reference.
    {
        Origin held_target;
        const int baseline_fds = count_open_fds();
        LiveNode node(cert, key, false);
        {
            TestClient cli(node.port);
            authenticate_peer(cli);
            SSL* s = cli.raw_ssl();
            open_target(s, 9, held_target);
            assert(send_frame(s, kCmdFin, 9, nullptr, 0));
            assert(send_frame(s, kCmdSyn, 9, nullptr, 0));
            Frame alert_frame{};
            std::vector<uint8_t> alert_body;
            assert(read_frame(s, alert_frame, alert_body));
            assert(alert_frame.command == CmdAlert && !alert_body.empty());
            uint8_t eof_byte = 0;
            assert(SSL_read(s, &eof_byte, 1) == 0);
            uint8_t target_eof = 0;
            assert(::recv(held_target.fd, &target_eof, 1, 0) == 0);
        }
        node.stop(baseline_fds);
    }
    assert(count_open_fds() == start);
}
}  // namespace contract_tests

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    std::string cert = load_test_artifact("test-cert.crt");
    std::string key = load_test_artifact("test-cert.key");
    assert(!cert.empty() && !key.empty());

    contract_tests::test_late_tcp_adoption();
    contract_tests::test_shard_owner_retirement();
    contract_tests::run_all(cert, key);

    uint16_t echo_port = start_echo();
    uint16_t tls_port = free_port();

    test_launch_rollback(cert, key, echo_port);

    Stats stats;
    Outbound outbound;
    AnyTlsInbound inbound("any-node", outbound, stats);
    inbound.add_user({"alice@example", "secret"});
    assert(inbound.listen("127.0.0.1", tls_port, cert, key));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Send the same complete request with each password. The server can close
    // as soon as it sees invalid auth, so no later write can be required.
    {
        const std::vector<uint8_t> payload = {'a', 'n', 'y', 'p', 'i', 'n', 'g'};
        std::vector<uint8_t> request = {1, 127, 0, 0, 1, uint8_t(echo_port >> 8),
                                        uint8_t(echo_port)};
        request.insert(request.end(), payload.begin(), payload.end());
        std::vector<uint8_t> frames;
        const uint8_t settings[] = {'v', '=', '2'};
        anytls_internal::append_frame(frames, kCmdSettings, 0, settings, sizeof settings);
        anytls_internal::append_frame(frames, kCmdSyn, 1, nullptr, 0);
        anytls_internal::append_frame(frames, kCmdPsh, 1, request.data(), request.size());

        TestClient valid(tls_port);
        assert(valid.valid());
        assert(valid.authenticate("secret", frames));
        assert(valid.read_reply(1, payload.size()) == payload);
        const char* uplink = "inbound>>>any-node>>>traffic>>>uplink";
        assert(stats.get(uplink) == payload.size());

        TestClient invalid(tls_port);
        assert(invalid.valid());
        assert(invalid.authenticate("wrong", frames));
        timeval timeout{5, 0};
        assert(::setsockopt(invalid.raw_fd(), SOL_SOCKET, SO_RCVTIMEO, &timeout,
                            sizeof timeout) == 0);
        // Require EOF. A timeout or a failed read returns a negative value.
        uint8_t byte;
        assert(SSL_read(invalid.raw_ssl(), &byte, 1) == 0);
        assert(stats.get(uplink) == payload.size());
    }

    // Official wire compatibility: split auth, waste, heartbeat, v=2, multiplexing, mihomo UoT.
    test_wire_compat_multiplex_and_uot(tls_port, echo_port);

    // AnyTLS + TLS landing dialer (TCP, UoT v2 UDP, CA verification, node->landing->node, IPv6).
    test_landing_over_tls(tls_port, echo_port, cert, key);

    // AnyTLS + ShadowTLS v1, v2, and v3 (authenticated E2E TCP/UDP + unauthenticated TLS fallback).
    test_shadowtls_all_versions(echo_port, cert, key);

    // 64-bit word-at-a-time ShadowTLS v3 XOR across all alignments/lengths + ring backpressure.
    test_apply_v3_xor_alignments_and_lengths();
    test_frame_batches_and_views();
    test_pooled_tail_and_sibling(tls_port, echo_port);
    test_coalesced_frames_and_ring_backpressure(tls_port, echo_port);

    test_protocol_and_shadowtls_regressions(tls_port, echo_port, cert, key);

    // Regression: TCP half-close (close_write / CmdFin) through a non-adopted
    // landing must still deliver the entire downlink response.
    {
        struct HalfCloseLandingStream final : public InboundStream {
            std::string req;
            size_t read_off{0};
            bool write_closed{false};
            std::mutex mu;
            std::condition_variable cv;
            size_t write(const uint8_t* data, size_t len) override {
                std::lock_guard<std::mutex> lock(mu);
                req.append(reinterpret_cast<const char*>(data), len);
                return len;
            }
            void close_write() override {
                {
                    std::lock_guard<std::mutex> lock(mu);
                    write_closed = true;
                }
                cv.notify_all();
            }
            size_t read(uint8_t* buf, size_t cap) override {
                std::unique_lock<std::mutex> lock(mu);
                cv.wait(lock, [&] { return write_closed; });
                if (read_off >= req.size()) return 0;
                size_t n = std::min(cap, req.size() - read_off);
                std::memcpy(buf, req.data() + read_off, n);
                read_off += n;
                return n;
            }
        };

        Stats lstats;
        Outbound lout;
        lout.add_landing_endpoint(
            {"halfclose", [](const Destination&) -> std::shared_ptr<InboundStream> {
                 return std::make_shared<HalfCloseLandingStream>();
             }});
        lout.add_landing_policy({"halfclose", {"halfclose"}});
        NodeRoute lroute;
        lroute.default_choice = OutboundChoice::Landing;
        lroute.landing_policy = "halfclose";
        lout.set_node_route("hc-node", lroute);

        AnyTlsInbound hc_inbound("hc-node", lout, lstats);
        assert(hc_inbound.add_user({"alice", "secret"}));
        uint16_t hc_port = free_port();
        assert(hc_inbound.listen("127.0.0.1", hc_port, cert, key));

        AnyTlsLandingConfig cfg;
        cfg.address = "127.0.0.1";
        cfg.port = hc_port;
        cfg.password = "secret";
        cfg.server_name = "localhost";
        cfg.ca_pem = cert;
        auto dial = make_anytls_landing(cfg);
        auto stream = dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(stream);
        auto payload = make_pattern(32768, 0x5A);
        stream_write_all(*stream, payload.data(), payload.size());
        stream->close_write();
        stream->close_write();
        assert(stream->write(payload.data(), 1) == 0);
        auto reply = stream_read_exact(*stream, payload.size());
        assert(reply == payload);
        stream.reset();
    }

    // =========================================================================
    // Hardening regressions:
    //   1. Duplicate CmdSyn rejection (clean teardown, zero hang, exact FD recovery)
    //      and per-session stream concurrency cap (256 streams).
    //   2. Oversized / amplified CmdUpdatePaddingScheme rejection.
    //   3. Server-first close_write() preserving uplink read(), plus abort().
    //   4. ShadowTLS v2/v3 steady-state pure-downlink continuity, ShadowTLS v3
    //      ClientHello replay cache, and ShadowTLS v2 h2 ALPN handling.
    // =========================================================================

    // 1. Duplicate CmdSyn on a non-adopted blocking stream tears down cleanly without deadlock.
    {
        const int fds_before = contract_tests::count_open_fds();
        std::mutex bmu;
        std::condition_variable bcv;
        bool reader_entered = false;

        struct BlockingLandingStream final : public InboundStream {
            std::mutex& mu;
            std::condition_variable& cv;
            bool& entered;
            bool closed{false};
            BlockingLandingStream(std::mutex& m, std::condition_variable& c, bool& e)
                : mu(m), cv(c), entered(e) {}
            size_t write(const uint8_t*, size_t len) override { return len; }
            void close_write() override {
                {
                    std::lock_guard<std::mutex> lock(mu);
                    closed = true;
                }
                cv.notify_all();
            }
            void abort() override { close_write(); }
            size_t read(uint8_t*, size_t) override {
                std::unique_lock<std::mutex> lock(mu);
                entered = true;
                cv.notify_all();
                cv.wait(lock, [&] { return closed; });
                return 0;
            }
        };

        Stats dstats;
        Outbound dout;
        dout.add_landing_endpoint(
            {"blocking", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 return std::make_shared<BlockingLandingStream>(bmu, bcv, reader_entered);
             }});
        dout.add_landing_policy({"blocking", {"blocking"}});
        NodeRoute droute;
        droute.default_choice = OutboundChoice::Landing;
        droute.landing_policy = "blocking";
        dout.set_node_route("dup-syn-node", droute);

        auto dup_inbound = std::make_unique<AnyTlsInbound>("dup-syn-node", dout, dstats);
        assert(dup_inbound->add_user({"alice", "secret"}));
        uint16_t dport = free_port();
        assert(dup_inbound->listen("127.0.0.1", dport, cert, key));

        {
            TestClient cli(dport);
            contract_tests::authenticate_peer(cli);
            SSL* s = cli.raw_ssl();
            std::vector<uint8_t> target_addr = {0x01, 127, 0, 0, 1,
                                                uint8_t(echo_port >> 8), uint8_t(echo_port)};
            assert(send_frame(s, kCmdSyn, 7, nullptr, 0));
            assert(send_frame(s, kCmdPsh, 7, target_addr.data(), target_addr.size()));
            contract_tests::require_frame(s, kCmdSynAck, 7);

            {
                std::unique_lock<std::mutex> lock(bmu);
                assert(bcv.wait_for(lock, std::chrono::seconds(5),
                                    [&] { return reader_entered; }));
            }

            // Duplicate CmdSyn(sid=7) must be rejected as a protocol error and tear down cleanly.
            assert(send_frame(s, kCmdSyn, 7, nullptr, 0));
            Frame alert_frame{};
            std::vector<uint8_t> alert_body;
            assert(read_frame(s, alert_frame, alert_body));
            assert(alert_frame.command == anytls_internal::CmdAlert && !alert_body.empty());
            uint8_t eof_byte = 0;
            assert(SSL_read(s, &eof_byte, 1) == 0);
        }

        ::alarm(5);
        dup_inbound.reset();
        ::alarm(0);
        assert(contract_tests::count_open_fds() == fds_before);
    }

    // 2. Per-session CmdSyn concurrency cap (256 active streams): stream 257 is rejected
    //    with error CmdSynAck + CmdFin while active sibling streams remain usable.
    {
        TestClient cli(tls_port);
        contract_tests::authenticate_peer(cli);
        SSL* s = cli.raw_ssl();
        for (uint32_t sid = 1; sid <= 256; ++sid) {
            assert(send_frame(s, kCmdSyn, sid, nullptr, 0));
        }
        assert(send_frame(s, kCmdSyn, 257, nullptr, 0));
        Frame f1{}, f2{};
        std::vector<uint8_t> b1, b2;
        assert(read_frame(s, f1, b1));
        assert(f1.command == kCmdSynAck && f1.stream_id == 257 && !b1.empty());
        assert(read_frame(s, f2, b2));
        assert(f2.command == kCmdFin && f2.stream_id == 257 && b2.empty());

        // Stream 1 still connects and echoes normally.
        const std::string probe = "stream-cap-sibling-ok";
        std::vector<uint8_t> req = {0x01, 127, 0, 0, 1,
                                    uint8_t(echo_port >> 8), uint8_t(echo_port)};
        req.insert(req.end(), probe.begin(), probe.end());
        assert(send_frame(s, kCmdPsh, 1, req.data(), req.size()));
        auto got = cli.read_reply(1, probe.size());
        assert(std::string(got.begin(), got.end()) == probe);

        // Non-connect UoT stream leg concurrency cap (128 destination legs):
        // flooding >128 distinct UDP ports drops excess new legs while keeping leg #1 and session healthy.
        uint16_t uport = start_udp_echo("CAP-UDP:");
        assert(send_frame(s, kCmdFin, 2, nullptr, 0));
        assert(send_frame(s, kCmdSyn, 300, nullptr, 0));
        const std::string magic = "sp.v2.udp-over-tcp.arpa";
        std::vector<uint8_t> uot_open = {0x03, static_cast<uint8_t>(magic.size())};
        uot_open.insert(uot_open.end(), magic.begin(), magic.end());
        uot_open.insert(uot_open.end(), {0, 0, 0x00, 0x01, 127, 0, 0, 1,
                                         uint8_t(uport >> 8), uint8_t(uport)});
        assert(send_frame(s, kCmdPsh, 300, uot_open.data(), uot_open.size()));

        auto send_uot_dgram = [&](uint16_t dst_p, const std::string& msg) {
            std::vector<uint8_t> pkt = {0x00, 127, 0, 0, 1, uint8_t(dst_p >> 8), uint8_t(dst_p),
                                        uint8_t(msg.size() >> 8), uint8_t(msg.size())};
            pkt.insert(pkt.end(), msg.begin(), msg.end());
            assert(send_frame(s, kCmdPsh, 300, pkt.data(), pkt.size()));
        };
        send_uot_dgram(uport, "first");
        for (uint16_t extra_p = 40000; extra_p < 40160; ++extra_p) {
            if (extra_p == uport) continue;
            send_uot_dgram(extra_p, "x");
        }
        send_uot_dgram(uport, "second");
        assert(send_frame(s, kCmdHeartRequest, 301, nullptr, 0));

        bool got_heart_301 = false;
        bool got_second_udp = false;
        std::vector<uint8_t> uot_rx;
        while (!got_heart_301 || !got_second_udp) {
            Frame uf{};
            std::vector<uint8_t> ubody;
            assert(read_frame(s, uf, ubody));
            if (uf.command == kCmdHeartResponse && uf.stream_id == 301) {
                got_heart_301 = true;
            } else if (uf.command == kCmdPsh && uf.stream_id == 300) {
                uot_rx.insert(uot_rx.end(), ubody.begin(), ubody.end());
                while (uot_rx.size() >= 9) {
                    uint16_t dlen =
                        static_cast<uint16_t>((uint16_t(uot_rx[7]) << 8) | uot_rx[8]);
                    if (uot_rx.size() < static_cast<size_t>(9 + dlen)) break;
                    std::string pl(reinterpret_cast<const char*>(uot_rx.data() + 9), dlen);
                    if (pl == "CAP-UDP:second") got_second_udp = true;
                    uot_rx.erase(uot_rx.begin(), uot_rx.begin() + 9 + dlen);
                }
            }
        }
    }

    // 3. Oversized and memory-amplified CmdUpdatePaddingScheme rejection.
    {
        using namespace anytls_internal;
        PaddingSchemeCell cell;
        assert(cell.load()->md5 == kDefaultPaddingMd5);

        auto reject_scheme = [&](const std::string& text) {
            assert(!PaddingScheme::parse(reinterpret_cast<const uint8_t*>(text.data()),
                                         text.size())
                        .has_value());
            assert(!cell.update(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
            assert(cell.load()->md5 == kDefaultPaddingMd5);
        };

        reject_scheme("");
        reject_scheme("stop=-1\n0=30-30");
        reject_scheme("stop=65\n0=30-30");
        reject_scheme("stop=4\n0=c,30-30");
        reject_scheme("stop=4\n1=100-200,malformed");

        // Oversized payload (> 4096 bytes).
        std::string huge_payload = "stop=4\n0=30-30\n#=";
        huge_payload.append(5000, 'a');
        reject_scheme(huge_payload);

        // Excessive line count (> 64 lines).
        std::string many_lines = "stop=8\n0=30-30";
        for (int i = 0; i < 70; ++i) {
            many_lines += "\nmeta" + std::to_string(i) + "=1";
        }
        reject_scheme(many_lines);

        // Excessive intervals per packet (> 16 items).
        std::string many_intervals = "stop=3\n0=30-30\n1=10-20";
        for (int i = 0; i < 16; ++i) {
            many_intervals += ",10-20";
        }
        reject_scheme(many_intervals);

        // Per-packet padding > 256 KiB.
        reject_scheme("stop=3\n0=30-30\n1=200000-200000,100000-100000");

        // Cumulative scheme padding > 1 MiB across packets.
        reject_scheme(
            "stop=6\n0=30-30\n1=250000-250000\n2=250000-250000\n"
            "3=250000-250000\n4=250000-250000\n5=250000-250000");

        // End-to-end wire rejection: malicious server sending an oversized CmdUpdatePaddingScheme.
        uint16_t mal_port = free_port();
        int mal_lfd = bind_tcp_listener("127.0.0.1", mal_port);
        assert(mal_lfd >= 0);
        auto srv_ctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, true, cert, key);

        std::thread mal_srv([&]() {
            int cfd = ::accept(mal_lfd, nullptr, nullptr);
            ::close(mal_lfd);
            if (cfd < 0) return;
            set_socket_timeouts(cfd, 5000);
            auto tr = TlsTransport::accept_server(cfd, srv_ctx.get());
            if (!tr) {
                ::close(cfd);
                return;
            }
            uint8_t auth_hdr[34]{};
            if (tr->read_exact_deadline(
                    auth_hdr, sizeof auth_hdr,
                    std::chrono::steady_clock::now() + std::chrono::seconds(5))) {
                uint16_t pad_len =
                    static_cast<uint16_t>((uint16_t(auth_hdr[32]) << 8) | auth_hdr[33]);
                std::vector<uint8_t> pad(pad_len);
                if (pad_len == 0 ||
                    tr->read_exact_deadline(
                        pad.data(), pad.size(),
                        std::chrono::steady_clock::now() + std::chrono::seconds(5))) {
                    std::string bad_scheme = "stop=4\n0=30-30\npad=";
                    bad_scheme.append(5000, 'x');
                    tr->send_frame(CmdUpdatePaddingScheme, 0,
                                   reinterpret_cast<const uint8_t*>(bad_scheme.data()),
                                   bad_scheme.size());
                    static constexpr char kSrv[] = "v=2";
                    tr->send_frame(CmdServerSettings, 0, reinterpret_cast<const uint8_t*>(kSrv),
                                   sizeof(kSrv) - 1);
                    tr->send_frame(CmdSynAck, 1, nullptr, 0);
                    uint8_t drain[64];
                    (void)tr->read_some(drain, sizeof drain);
                }
            }
            tr->close();
        });

        AnyTlsLandingConfig lcfg;
        lcfg.address = "127.0.0.1";
        lcfg.port = mal_port;
        lcfg.password = "secret";
        lcfg.server_name = "localhost";
        lcfg.ca_pem = cert;
        auto mal_dial = make_anytls_landing(lcfg);
        assert(mal_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp}) == nullptr);
        mal_srv.join();
    }

    // 4. Server-first close_write() preserves uplink read(), while abort() wakes read().
    {
        const std::string kGreeting = "SERVER-DOWNLINK-GREETING-BEFORE-FIN";
        const std::string kLateUplink = "CLIENT-UPLINK-AFTER-SERVER-HALF-CLOSE";

        std::mutex hmu;
        std::condition_variable hcv;
        std::string uplink_got;
        bool uplink_closed = false;

        struct ServerFirstHalfCloseStream final : public InboundStream {
            const std::string& greeting;
            std::mutex& mu;
            std::condition_variable& cv;
            std::string& got;
            bool& closed;
            bool sent_greeting{false};

            ServerFirstHalfCloseStream(const std::string& g, std::mutex& m,
                                       std::condition_variable& c, std::string& u, bool& cl)
                : greeting(g), mu(m), cv(c), got(u), closed(cl) {}

            size_t read(uint8_t* buf, size_t cap) override {
                if (!sent_greeting) {
                    sent_greeting = true;
                    size_t n = std::min(cap, greeting.size());
                    std::memcpy(buf, greeting.data(), n);
                    return n;
                }
                // Returning 0 triggers Outbound::dial_landing -> AnyTlsTcpStream::close_write()
                // while the client has not written any uplink bytes yet.
                return 0;
            }
            size_t write(const uint8_t* data, size_t len) override {
                {
                    std::lock_guard<std::mutex> lock(mu);
                    got.append(reinterpret_cast<const char*>(data), len);
                }
                cv.notify_all();
                return len;
            }
            void close_write() override {
                {
                    std::lock_guard<std::mutex> lock(mu);
                    closed = true;
                }
                cv.notify_all();
            }
        };

        struct ServerAbortStream final : public InboundStream {
            size_t read(uint8_t*, size_t) override {
                std::this_thread::sleep_for(std::chrono::milliseconds(30));
                throw OpenError(OpenError::Kind::Transport);
            }
            size_t write(const uint8_t*, size_t len) override { return len; }
        };

        Stats sstats;
        Outbound sout;
        sout.add_landing_endpoint(
            {"srv-hc", [&](const Destination& dst) -> std::shared_ptr<InboundStream> {
                 if (dst.port == 1) {
                     return std::make_shared<ServerAbortStream>();
                 }
                 return std::make_shared<ServerFirstHalfCloseStream>(kGreeting, hmu, hcv,
                                                                     uplink_got, uplink_closed);
             }});
        sout.add_landing_policy({"srv-hc", {"srv-hc"}});
        NodeRoute sroute;
        sroute.default_choice = OutboundChoice::Landing;
        sroute.landing_policy = "srv-hc";
        sout.set_node_route("srv-hc-node", sroute);

        auto sinbound = std::make_unique<AnyTlsInbound>("srv-hc-node", sout, sstats);
        assert(sinbound->add_user({"alice", "secret"}));
        uint16_t sport = free_port();
        assert(sinbound->listen("127.0.0.1", sport, cert, key));

        AnyTlsLandingConfig cfg;
        cfg.address = "127.0.0.1";
        cfg.port = sport;
        cfg.password = "secret";
        cfg.server_name = "localhost";
        cfg.ca_pem = cert;
        auto dial = make_anytls_landing(cfg);

        // Server half-closes downlink first; client sees greeting + EOF, THEN sends uplink.
        auto stream = dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(stream);
        auto down_bytes = stream_read_exact(*stream, kGreeting.size());
        assert(std::string(down_bytes.begin(), down_bytes.end()) == kGreeting);
        uint8_t eof_b = 0;
        assert(stream->read(&eof_b, 1) == 0);

        stream_write_all(*stream, reinterpret_cast<const uint8_t*>(kLateUplink.data()),
                         kLateUplink.size());
        stream->close_write();
        {
            std::unique_lock<std::mutex> lock(hmu);
            assert(hcv.wait_for(lock, std::chrono::seconds(5), [&] {
                return uplink_got == kLateUplink && uplink_closed;
            }));
        }
        stream.reset();

        // Server abort() wakes blocked AnyTlsTcpStream::read() and emits CmdFin to client.
        auto aborted_stream = dial(Destination{"127.0.0.1", 1, Transport::Tcp});
        assert(aborted_stream);
        assert(aborted_stream->read(&eof_b, 1) == 0);
        aborted_stream.reset();

        ::alarm(5);
        sinbound.reset();
        ::alarm(0);
    }

    // 5. ShadowTLS v2 and v3 steady-state pure-downlink continuity across multiple
    //    SO_RCVTIMEO slices without client uplink bytes, followed by true idle expiry.
    for (int ver : {2, 3}) {
        using namespace anytls_internal;
        int sv[2]{-1, -1};
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

        std::shared_ptr<TransportIo> srv_tx;
        std::shared_ptr<TransportIo> cli_tx;
        if (ver == 2) {
            std::array<uint8_t, 8> proof = {1, 2, 3, 4, 5, 6, 7, 8};
            srv_tx = std::make_shared<ShadowTlsV2Transport>(sv[0]);
            cli_tx = std::make_shared<ShadowTlsV2Transport>(sv[1], std::vector<uint8_t>{}, proof);
        } else {
            std::array<uint8_t, 32> rnd{};
            for (size_t i = 0; i < 32; ++i) rnd[i] = static_cast<uint8_t>(0x21 + i);
            srv_tx = std::make_shared<ShadowTlsV3Transport>(
                sv[0], HmacSha1("pw", rnd, uint8_t('C')), HmacSha1("pw", rnd, uint8_t('S')));
            cli_tx = std::make_shared<ShadowTlsV3Transport>(
                sv[1], HmacSha1("pw", rnd, uint8_t('S')), HmacSha1("pw", rnd, uint8_t('C')));
        }

        // 70ms SO_RCVTIMEO slice, 550ms total bidirectional idle timeout.
        srv_tx->set_steady_idle_timeouts_for_test(/*rcv_slice_ms=*/70, /*idle_ms=*/550);
        cli_tx->set_steady_idle_timeouts_for_test(/*rcv_slice_ms=*/70, /*idle_ms=*/550);

        std::atomic<bool> got_heart{false};
        std::atomic<bool> reader_failed{false};
        std::thread srv_reader([&]() {
            FrameReader fr;
            FrameHeader hdr{};
            const uint8_t* payload = nullptr;
            if (!fr.next(*srv_tx, hdr, payload)) {
                reader_failed.store(true, std::memory_order_release);
                return;
            }
            if (hdr.command == CmdHeartRequest && hdr.stream_id == 88) {
                got_heart.store(true, std::memory_order_release);
            } else {
                reader_failed.store(true, std::memory_order_release);
            }
        });

        const auto chunk = make_pattern(8192, static_cast<uint8_t>(0x40 + ver));
        size_t total_down = 0;
        std::thread cli_down_reader([&]() {
            FrameReader fr;
            FrameHeader hdr{};
            const uint8_t* payload = nullptr;
            while (total_down < 6 * chunk.size()) {
                assert(fr.next(*cli_tx, hdr, payload));
                assert(hdr.command == CmdPsh && hdr.stream_id == 1);
                total_down += hdr.length;
            }
        });

        // Stream pure downlink across ~360ms (> 5x the 70ms SO_RCVTIMEO slice) with zero uplink!
        for (int step = 0; step < 6; ++step) {
            std::this_thread::sleep_for(std::chrono::milliseconds(60));
            assert(!reader_failed.load(std::memory_order_acquire));
            assert(srv_tx->send_psh_data(1, chunk.data(), chunk.size()));
        }
        cli_down_reader.join();
        assert(total_down == 6 * chunk.size());

        // Now send an uplink frame (note: in v2, client's first write carries the 8B proof, so
        // send 8B proof-consumed raw write or test post-proof steady state — for v2, server's
        // ShadowTlsV2Transport reads ApplicationData records directly without stripping proof).
        if (ver == 2) {
            // Post-handshake ShadowTlsV2Transport on client without first_write_proof_
            // frames pure AnyTLS frames directly.
            ShadowTlsV2Transport plain_v2_writer(-1);
            (void)plain_v2_writer;
            auto h = encode_frame_header(CmdHeartRequest, 88, 0);
            uint8_t rec[5 + kFrameHeaderSize] = {23, 0x03, 0x03, 0x00,
                                                 uint8_t(kFrameHeaderSize)};
            std::memcpy(rec + 5, h.data(), kFrameHeaderSize);
            assert(fd_write_all(sv[1], rec, sizeof rec));
        } else {
            assert(cli_tx->send_frame(CmdHeartRequest, 88, nullptr, 0));
        }
        srv_reader.join();
        assert(got_heart.load() && !reader_failed.load());

        // When BOTH uplink and downlink stay idle past 550ms, read_some cleanly times out.
        uint8_t idle_b = 0;
        assert(srv_tx->read_some(&idle_b, 1) < 0);

        srv_tx->close();
        cli_tx->close();
    }

    // 4b. ShadowTLS v3 ClientHello replay cache: unit window/eviction + E2E replay fallback.
    {
        using namespace anytls_internal;
        auto make_v3_ch_record = [](const std::string& pw, uint8_t seed) {
            std::vector<uint8_t> body;
            body.push_back(0x03);
            body.push_back(0x03);
            for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(seed + i));
            body.push_back(32);
            for (int i = 0; i < 28; ++i) body.push_back(static_cast<uint8_t>((seed ^ 0x5A) + i));
            for (int i = 0; i < 4; ++i) body.push_back(0);
            // Cipher suites: TLS_AES_128_GCM_SHA256
            body.insert(body.end(), {0x00, 0x02, 0x13, 0x01, 0x01, 0x00});
            // Minimal TLS 1.3 extensions: supported_groups (x25519), sig_algs, supported_versions, key_share
            uint8_t xpub[32]{};
            xpub[0] = 9;
            std::vector<uint8_t> exts = {
                0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d,
                0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07,
                0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04,
                0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
            };
            exts.insert(exts.end(), xpub, xpub + 32);
            body.push_back(static_cast<uint8_t>(exts.size() >> 8));
            body.push_back(static_cast<uint8_t>(exts.size() & 0xFF));
            body.insert(body.end(), exts.begin(), exts.end());

            std::vector<uint8_t> hs = {0x01, static_cast<uint8_t>((body.size() >> 16) & 0xFF),
                                       static_cast<uint8_t>((body.size() >> 8) & 0xFF),
                                       static_cast<uint8_t>(body.size() & 0xFF)};
            hs.insert(hs.end(), body.begin(), body.end());
            HmacSha1 mac(pw);
            mac.update(hs.data(), hs.size());
            auto tag = mac.tag4();
            std::memcpy(hs.data() + 67, tag.data(), 4);

            std::vector<uint8_t> rec = {22, 0x03, 0x01, static_cast<uint8_t>(hs.size() >> 8),
                                        static_cast<uint8_t>(hs.size() & 0xFF)};
            rec.insert(rec.end(), hs.begin(), hs.end());
            return rec;
        };

        ShadowTlsReplayCache cache(/*max_entries=*/3, /*window_ms=*/1000);
        auto c1 = make_v3_ch_record("pw", 1);
        auto c2 = make_v3_ch_record("pw", 2);
        auto c3 = make_v3_ch_record("pw", 3);
        auto c4 = make_v3_ch_record("pw", 4);
        assert(cache.check_and_insert_client_hello(c1, 100));
        assert(!cache.check_and_insert_client_hello(c1, 200));
        // Sliding window expiry at 100 + 1000 = 1100.
        assert(cache.check_and_insert_client_hello(c1, 1100));
        // Bounded capacity eviction (max_entries = 3).
        assert(cache.check_and_insert_client_hello(c2, 1200));
        assert(cache.check_and_insert_client_hello(c3, 1200));
        assert(cache.check_and_insert_client_hello(c4, 1200));
        assert(!cache.check_and_insert_client_hello(c2, 1250));
        assert(cache.check_and_insert_client_hello(c1, 1250));

        // E2E ShadowTLS v3 server replay defense: 1st send gets v3-tagged encrypted handshake;
        // replaying the identical ClientHello falls back transparently to decoy without v3 tags.
        DecoyTlsServer decoy;
        assert(decoy.start(cert, key));
        Stats rstats;
        Outbound rout;
        AnyTlsInbound rinbound("stls-v3-replay", rout, rstats);
        assert(rinbound.add_user({"alice", "inner"}));
        ShadowTlsServerConfig rcfg;
        rcfg.version = 3;
        rcfg.password = "v3-replay-pw";
        rcfg.handshake_host = "127.0.0.1";
        rcfg.handshake_port = decoy.port;
        uint16_t rport = free_port();
        assert(rinbound.listen_shadowtls("127.0.0.1", rport, rcfg));

        auto probe_v3_tag = [&](const std::vector<uint8_t>& ch_rec) -> bool {
            int fd = dial_tcp_host("127.0.0.1", rport, nullptr, 3000);
            assert(fd >= 0);
            set_socket_timeouts(fd, 3000);
            assert(fd_write_all(fd, ch_rec.data(), ch_rec.size()));

            auto read_rec = [&](std::vector<uint8_t>& out) {
                uint8_t h[5]{};
                assert(fd_read_exact(fd, h, 5));
                size_t blen = (size_t(h[3]) << 8) | h[4];
                out.resize(5 + blen);
                std::memcpy(out.data(), h, 5);
                if (blen > 0) assert(fd_read_exact(fd, out.data() + 5, blen));
            };

            std::vector<uint8_t> sh_rec;
            read_rec(sh_rec);
            assert(sh_rec.size() >= 43 && sh_rec[0] == 22 && sh_rec[5] == 2);
            std::array<uint8_t, 32> srnd{};
            std::memcpy(srnd.data(), sh_rec.data() + 11, 32);

            std::vector<uint8_t> app_rec;
            do {
                read_rec(app_rec);
            } while (app_rec[0] == 20);
            ::close(fd);
            assert(app_rec[0] == 23 && app_rec.size() > 9);

            HmacSha1 hs_mac("v3-replay-pw", srnd, std::nullopt);
            hs_mac.update(app_rec.data() + 9, app_rec.size() - 9);
            auto expected = hs_mac.tag4();
            return std::memcmp(expected.data(), app_rec.data() + 5, 4) == 0;
        };

        auto captured_ch = make_v3_ch_record("v3-replay-pw", 0x77);
        assert(probe_v3_tag(captured_ch));   // Initial handshake: authenticated v3
        assert(!probe_v3_tag(captured_ch));  // Replay: transparently relayed to decoy
    }

    // 4c. ShadowTLS v2 h2 ALPN handling against an HTTP/2-capable TLS 1.3 decoy server
    //     that immediately emits NewSessionTickets and an HTTP/2 SETTINGS preface on h2.
    {
        struct H2DecoyServer {
            DecoyTlsServer inner;
            static int select_alpn(SSL*, const uint8_t** out, uint8_t* out_len,
                                   const uint8_t* in, unsigned in_len, void*) {
                // Prefer "h2" whenever offered by the client; otherwise "http/1.1".
                unsigned pos = 0;
                const uint8_t* http11 = nullptr;
                while (pos < in_len) {
                    uint8_t plen = in[pos++];
                    if (pos + plen > in_len) break;
                    if (plen == 2 && std::memcmp(in + pos, "h2", 2) == 0) {
                        *out = in + pos;
                        *out_len = 2;
                        return SSL_TLSEXT_ERR_OK;
                    }
                    if (plen == 8 && std::memcmp(in + pos, "http/1.1", 8) == 0) {
                        http11 = in + pos;
                    }
                    pos += plen;
                }
                if (http11) {
                    *out = http11;
                    *out_len = 8;
                    return SSL_TLSEXT_ERR_OK;
                }
                return SSL_TLSEXT_ERR_NOACK;
            }
        };

        int h2_lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(h2_lfd >= 0);
        int yes = 1;
        ::setsockopt(h2_lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in h2_addr{};
        h2_addr.sin_family = AF_INET;
        h2_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t h2_len = sizeof h2_addr;
        assert(::bind(h2_lfd, reinterpret_cast<sockaddr*>(&h2_addr), h2_len) == 0);
        assert(::listen(h2_lfd, 32) == 0);
        assert(::getsockname(h2_lfd, reinterpret_cast<sockaddr*>(&h2_addr), &h2_len) == 0);
        uint16_t h2_decoy_port = ntohs(h2_addr.sin_port);

        auto h2_ctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, true, cert, key);
        SSL_CTX_set_alpn_select_cb(h2_ctx.get(), H2DecoyServer::select_alpn, nullptr);

        std::atomic<bool> h2_stop{false};
        std::thread h2_srv([&]() {
            while (!h2_stop.load(std::memory_order_acquire)) {
                int cfd = ::accept(h2_lfd, nullptr, nullptr);
                if (cfd < 0) break;
                std::thread([cfd, ctx = h2_ctx.get()]() {
                    struct timeval tv{5, 0};
                    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                    ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                    SSL* ssl = SSL_new(ctx);
                    SSL_set_fd(ssl, cfd);
                    if (SSL_accept(ssl) == 1) {
                        const uint8_t* alpn_ptr = nullptr;
                        unsigned alpn_len = 0;
                        SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
                        if (alpn_len == 2 && std::memcmp(alpn_ptr, "h2", 2) == 0) {
                            // Immediately emit a 9-byte HTTP/2 empty SETTINGS frame preface!
                            static constexpr uint8_t kH2Settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
                            (void)SSL_write(ssl, kH2Settings, sizeof kH2Settings);
                        }
                        uint8_t buf[1024];
                        int n = SSL_read(ssl, buf, sizeof buf);
                        if (n > 0) {
                            std::string out = "H2DECOY:";
                            out.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
                            (void)SSL_write(ssl, out.data(), static_cast<int>(out.size()));
                        }
                        SSL_shutdown(ssl);
                    }
                    ERR_clear_error();
                    SSL_free(ssl);
                    ::close(cfd);
                }).detach();
            }
        });

        Stats v2_stats;
        Outbound v2_out;
        AnyTlsInbound v2_inbound("stls-v2-h2", v2_out, v2_stats);
        assert(v2_inbound.add_user({"alice", "inner-v2"}));
        ShadowTlsServerConfig v2_scfg;
        v2_scfg.version = 2;
        v2_scfg.password = "outer-v2";
        v2_scfg.handshake_host = "127.0.0.1";
        v2_scfg.handshake_port = h2_decoy_port;
        uint16_t v2_port = free_port();
        assert(v2_inbound.listen_shadowtls("127.0.0.1", v2_port, v2_scfg));

        // Authenticated ShadowTLS v2 landing configured with alpn={"h2", "http/1.1"}
        // strips "h2" and relays without receiving unsolicited HTTP/2 SETTINGS bytes.
        AnyTlsLandingConfig v2_lcfg;
        v2_lcfg.address = "127.0.0.1";
        v2_lcfg.port = v2_port;
        v2_lcfg.password = "inner-v2";
        v2_lcfg.ca_pem = cert;
        v2_lcfg.shadowtls_version = 2;
        v2_lcfg.shadowtls_password = "outer-v2";
        v2_lcfg.shadowtls_sni = "localhost";
        v2_lcfg.alpn = {"h2", "http/1.1"};
        auto v2_dial = make_anytls_landing(v2_lcfg);
        auto v2_stream = v2_dial(Destination{"127.0.0.1", echo_port, Transport::Tcp});
        assert(v2_stream != nullptr);
        auto v2_payload = make_pattern(65536, 0x6C);
        stream_write_all(*v2_stream, v2_payload.data(), v2_payload.size());
        assert(stream_read_exact(*v2_stream, v2_payload.size()) == v2_payload);
        v2_stream.reset();

        // External ShadowTLS v2 client that explicitly retains "h2" in ClientHello ALPN:
        // server-side ClientFinished hold prevents H2DecoyServer from injecting SETTINGS/tickets.
        {
            using namespace anytls_internal;
            SSL_CTX* ext_ctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_min_proto_version(ext_ctx, TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(ext_ctx, TLS1_3_VERSION);
            SSL_CTX_set_verify(ext_ctx, SSL_VERIFY_NONE, nullptr);
            static constexpr uint8_t kAlpnH2[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
            assert(SSL_CTX_set_alpn_protos(ext_ctx, kAlpnH2, sizeof kAlpnH2) == 0);

            int efd = dial_tcp_host("127.0.0.1", v2_port, nullptr, 3000);
            assert(efd >= 0);
            set_socket_timeouts(efd, 5000);

            SSL* essl = SSL_new(ext_ctx);
            SSL_set_tlsext_host_name(essl, "localhost");
            BIO* rbio = ::BIO_new(::BIO_s_mem());
            BIO* wbio = ::BIO_new(::BIO_s_mem());
            SSL_set_bio(essl, rbio, wbio);

            HmacSha1 v2_mac("outer-v2");
            std::vector<uint8_t> final_client_flight;
            for (;;) {
                int rc = SSL_connect(essl);
                size_t pend = ::BIO_ctrl_pending(wbio);
                if (pend > 0) {
                    std::vector<uint8_t> out(pend);
                    assert(::BIO_read(wbio, out.data(), static_cast<int>(pend)) ==
                           static_cast<int>(pend));
                    if (rc == 1) {
                        // Coalesce ClientFinished with the ShadowTLS v2 proof + AnyTLS auth!
                        final_client_flight = std::move(out);
                    } else {
                        assert(fd_write_all(efd, out.data(), out.size()));
                    }
                }
                if (rc == 1) break;
                assert(SSL_get_error(essl, rc) == SSL_ERROR_WANT_READ);
                uint8_t rh[5]{};
                assert(fd_read_exact(efd, rh, 5));
                size_t rlen = (size_t(rh[3]) << 8) | rh[4];
                std::vector<uint8_t> rec(5 + rlen);
                std::memcpy(rec.data(), rh, 5);
                if (rlen > 0) assert(fd_read_exact(efd, rec.data() + 5, rlen));
                v2_mac.update(rec.data(), rec.size());
                assert(::BIO_write(rbio, rec.data(), static_cast<int>(rec.size())) ==
                       static_cast<int>(rec.size()));
            }
            const uint8_t* negotiated = nullptr;
            unsigned negotiated_len = 0;
            SSL_get0_alpn_selected(essl, &negotiated, &negotiated_len);
            assert(negotiated_len == 2 && std::memcmp(negotiated, "h2", 2) == 0);
            SSL_free(essl);
            SSL_CTX_free(ext_ctx);

            auto proof = v2_mac.tag8();
            auto pw_hash = sha256_bytes("inner-v2", 8);
            std::vector<uint8_t> inner_bytes(pw_hash.begin(), pw_hash.end());
            inner_bytes.push_back(0);
            inner_bytes.push_back(0);
            static constexpr char kSet[] = "v=2";
            append_frame(inner_bytes, CmdSettings, 0, reinterpret_cast<const uint8_t*>(kSet), 3);
            append_frame(inner_bytes, CmdHeartRequest, 55, nullptr, 0);

            ShadowTlsV2Transport ext_tr(efd, {}, proof);
            assert(fd_write_all(efd, final_client_flight.data(), final_client_flight.size()));
            assert(ext_tr.write_all(inner_bytes.data(), inner_bytes.size()));

            FrameReader fr;
            FrameHeader fh{};
            const uint8_t* fp = nullptr;
            bool saw_srv_settings = false;
            bool saw_heart_55 = false;
            while (!saw_srv_settings || !saw_heart_55) {
                assert(fr.next(ext_tr, fh, fp));
                if (fh.command == CmdServerSettings) saw_srv_settings = true;
                if (fh.command == CmdHeartResponse && fh.stream_id == 55) saw_heart_55 = true;
            }
            ext_tr.close();
        }

        // Unauthenticated h2 TLS 1.3 client falls back transparently, negotiates "h2",
        // and receives both the HTTP/2 SETTINGS preface and decoy reply.
        {
            SSL_CTX* uctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_verify(uctx, SSL_VERIFY_NONE, nullptr);
            static constexpr uint8_t kAlpnH2[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
            assert(SSL_CTX_set_alpn_protos(uctx, kAlpnH2, sizeof kAlpnH2) == 0);
            int ufd = anytls_internal::dial_tcp_host("127.0.0.1", v2_port, nullptr, 3000);
            assert(ufd >= 0);
            anytls_internal::set_socket_timeouts(ufd, 5000);
            SSL* ussl = SSL_new(uctx);
            SSL_set_tlsext_host_name(ussl, "localhost");
            SSL_set_fd(ussl, ufd);
            assert(SSL_connect(ussl) == 1);
            const uint8_t* sel = nullptr;
            unsigned sel_len = 0;
            SSL_get0_alpn_selected(ussl, &sel, &sel_len);
            assert(sel_len == 2 && std::memcmp(sel, "h2", 2) == 0);
            uint8_t preface[9]{};
            assert(ssl_read_exact(ussl, preface, sizeof preface));
            static constexpr uint8_t kExpectedPreface[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0};
            assert(std::memcmp(preface, kExpectedPreface, 9) == 0);
            const std::string ping = "fallback-h2";
            assert(ssl_write_all(ussl, reinterpret_cast<const uint8_t*>(ping.data()), ping.size()));
            std::vector<uint8_t> rep(8 + ping.size());
            assert(ssl_read_exact(ussl, rep.data(), rep.size()));
            assert(std::string(rep.begin(), rep.end()) == "H2DECOY:" + ping);
            SSL_shutdown(ussl);
            SSL_free(ussl);
            ::close(ufd);
            SSL_CTX_free(uctx);
        }

        h2_stop.store(true, std::memory_order_release);
        ::shutdown(h2_lfd, SHUT_RDWR);
        ::close(h2_lfd);
        h2_srv.join();
    }

    // Reactor error event after downlink EOF with non-empty uplink_spill_ retires immediately
    // (regression for Linux epoll EPOLLERR|EPOLLHUP without EPOLLOUT).
    anytls_internal::check_tcp_half_closed_spill_err_retires();

    // CRLF (\r\n) line endings in parse_string_map, PaddingScheme::parse, and CmdSettings.
    {
        using namespace anytls_internal;
        const std::string crlf_scheme = "stop=3\r\n0=24-24\r\n1=100-120\r\n2=200-200\r\n";
        auto parsed = PaddingScheme::parse(
            reinterpret_cast<const uint8_t*>(crlf_scheme.data()), crlf_scheme.size());
        assert(parsed.has_value());
        assert(parsed->stop == 3);
        assert(parsed->record_sizes(0) == std::vector<int64_t>{24});
        assert(parsed->record_sizes(2) == std::vector<int64_t>{200});

        TestClient cli(tls_port);
        assert(cli.valid());
        assert(cli.authenticate("secret"));
        const std::string crlf_settings =
            "v=2\r\nclient=crlf-peer\r\npadding-md5=" + std::string(kDefaultPaddingMd5) + "\r\n";
        assert(send_frame(cli.raw_ssl(), kCmdSettings, 0,
                          reinterpret_cast<const uint8_t*>(crlf_settings.data()),
                          crlf_settings.size()));
        contract_tests::require_frame(cli.raw_ssl(), kCmdServerSettings, 0, {'v', '=', '2'});

        // Immediate reuse of a failed stream ID right after error CmdSynAck + CmdFin.
        const uint16_t closed_port = free_port();
        for (int attempt = 0; attempt < 8; ++attempt) {
            assert(send_frame(cli.raw_ssl(), kCmdSyn, 55, nullptr, 0));
            const uint8_t bad_addr[7] = {0x01, 127, 0, 0, 1,
                                         uint8_t(closed_port >> 8), uint8_t(closed_port)};
            assert(send_frame(cli.raw_ssl(), kCmdPsh, 55, bad_addr, sizeof bad_addr));
            Frame synack_f{}, fin_f{};
            std::vector<uint8_t> synack_b, fin_b;
            assert(read_frame(cli.raw_ssl(), synack_f, synack_b));
            assert(synack_f.command == kCmdSynAck && synack_f.stream_id == 55 && !synack_b.empty());
            assert(read_frame(cli.raw_ssl(), fin_f, fin_b));
            assert(fin_f.command == kCmdFin && fin_f.stream_id == 55 && fin_b.empty());
        }
        assert(send_frame(cli.raw_ssl(), kCmdSyn, 55, nullptr, 0));
        const std::string ok_msg = "reused-after-dial-failure";
        std::vector<uint8_t> ok_req = {0x01, 127, 0, 0, 1,
                                       uint8_t(echo_port >> 8), uint8_t(echo_port)};
        ok_req.insert(ok_req.end(), ok_msg.begin(), ok_msg.end());
        assert(send_frame(cli.raw_ssl(), kCmdPsh, 55, ok_req.data(), ok_req.size()));
        assert(cli.read_reply(55, ok_msg.size()) ==
               std::vector<uint8_t>(ok_msg.begin(), ok_msg.end()));
    }

    // Empty 0-byte UoT v2 datagram received by landing UDP stream is skipped without premature EOF.
    {
        using namespace anytls_internal;
        uint16_t uport = free_port();
        int ulfd = bind_tcp_listener("127.0.0.1", uport);
        assert(ulfd >= 0);
        auto uctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, true, cert, key);

        std::thread mock_uot_srv([&]() {
            int cfd = ::accept(ulfd, nullptr, nullptr);
            ::close(ulfd);
            if (cfd < 0) return;
            set_socket_timeouts(cfd, 5000);
            auto tr = TlsTransport::accept_server(cfd, uctx.get());
            if (!tr) {
                ::close(cfd);
                return;
            }
            const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            uint8_t auth_hdr[34]{};
            assert(tr->read_exact_deadline(auth_hdr, sizeof auth_hdr, dl));
            uint16_t plen = static_cast<uint16_t>((uint16_t(auth_hdr[32]) << 8) | auth_hdr[33]);
            std::vector<uint8_t> pad(plen);
            if (plen > 0) assert(tr->read_exact_deadline(pad.data(), pad.size(), dl));

            FrameReader fr;
            FrameHeader fh{};
            const uint8_t* fp = nullptr;
            uint32_t udp_sid = 0;
            while (udp_sid == 0 && fr.next(*tr, fh, fp)) {
                if (fh.command == CmdSettings) {
                    static constexpr char kSrv[] = "v=2";
                    assert(tr->send_frame(CmdServerSettings, 0,
                                          reinterpret_cast<const uint8_t*>(kSrv), 3));
                } else if (fh.command == CmdSyn) {
                    udp_sid = fh.stream_id;
                    assert(tr->send_frame(CmdSynAck, udp_sid, nullptr, 0));
                }
            }
            // Emit a 0-byte UoT v2 datagram followed by a 5-byte "hello" datagram.
            const uint8_t uot_stream[] = {0x00, 0x00, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'};
            assert(tr->send_psh_data(udp_sid, uot_stream, sizeof uot_stream));
            assert(tr->send_frame(CmdFin, udp_sid, nullptr, 0));
            uint8_t drain[64];
            (void)tr->read_some(drain, sizeof drain);
            tr->close();
        });

        AnyTlsLandingConfig ucfg;
        ucfg.address = "127.0.0.1";
        ucfg.port = uport;
        ucfg.password = "secret";
        ucfg.server_name = "localhost";
        ucfg.ca_pem = cert;
        auto udial = make_anytls_landing(ucfg);
        auto ustream = udial(Destination{"127.0.0.1", 5353, Transport::Udp});
        assert(ustream != nullptr);
        assert(ustream->write(nullptr, 0) == 0);
        uint8_t out[16]{};
        size_t got = ustream->read(out, sizeof out);
        assert(got == 5 && std::memcmp(out, "hello", 5) == 0);
        assert(ustream->read(out, sizeof out) == 0);
        ustream.reset();
        mock_uot_srv.join();
    }

    // Direct TLS 1.3 record invariants:
    //   1. RFC 8446 §5.1 rejection of ApplicationData interleaved mid-fragmented Handshake.
    //   2. Consecutive empty-record flood rejection across TlsTransport, ShadowTlsV2Transport,
    //      and ShadowTlsV3Transport.
    {
        using namespace anytls_internal;
        // 1. Fragmented NewSessionTicket interrupted by ApplicationData must fail (-1).
        {
            uint16_t tport = free_port();
            int tlfd = bind_tcp_listener("127.0.0.1", tport);
            assert(tlfd >= 0);
            int cfd = dial_tcp_host("127.0.0.1", tport, nullptr, 5000);
            assert(cfd >= 0);
            int sfd = ::accept(tlfd, nullptr, nullptr);
            assert(sfd >= 0);
            ::close(tlfd);

            auto sctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, true, cert, key);
            SSL_CTX_set_num_tickets(sctx.get(), 0);
            std::shared_ptr<TlsTransport> cli_tr;
            std::thread cli_th([&]() {
                AnyTlsLandingConfig lcfg;
                lcfg.address = "127.0.0.1";
                lcfg.port = tport;
                lcfg.server_name = "localhost";
                lcfg.ca_pem = cert;
                cli_tr = TlsTransport::connect_client(cfd, lcfg);
            });

            bssl::UniquePtr<SSL> srv_ssl(SSL_new(sctx.get()));
            assert(srv_ssl && SSL_set_fd(srv_ssl.get(), sfd) == 1);
            assert(SSL_accept(srv_ssl.get()) == 1);
            cli_th.join();
            assert(cli_tr != nullptr);
            cli_tr->set_read_timeout_ms(3000);

            const SSL_CIPHER* cipher = SSL_get_current_cipher(srv_ssl.get());
            bssl::Span<const uint8_t> rsec, wsec;
            assert(bssl::SSL_get_traffic_secrets(srv_ssl.get(), &rsec, &wsec));
            Tls13Cipher srv_tx;
            assert(srv_tx.init(SSL_CIPHER_get_protocol_id(cipher), wsec.data(), wsec.size(),
                               SSL_get_write_sequence(srv_ssl.get())));

            // Send 2-byte prefix of a NewSessionTicket (inner_ct=22), then ApplicationData (23).
            const uint8_t partial_hs[2] = {0x04, 0x00};
            uint8_t rec1[64], rec2[64];
            size_t len1 = srv_tx.seal_record(rec1, 22, partial_hs, sizeof partial_hs);
            const uint8_t app_byte = 'X';
            size_t len2 = srv_tx.seal_record(rec2, 23, &app_byte, 1);
            assert(len1 > 0 && len2 > 0);
            assert(fd_write_all(sfd, rec1, len1));
            assert(fd_write_all(sfd, rec2, len2));

            uint8_t out = 0;
            assert(cli_tr->read_some(&out, 1) < 0);
            cli_tr->close();
            srv_ssl.reset();
            ::close(sfd);
        }

        // 2a. TlsTransport rejects >32 consecutive empty TLS 1.3 ApplicationData records.
        {
            uint16_t tport = free_port();
            int tlfd = bind_tcp_listener("127.0.0.1", tport);
            assert(tlfd >= 0);
            int cfd = dial_tcp_host("127.0.0.1", tport, nullptr, 5000);
            assert(cfd >= 0);
            int sfd = ::accept(tlfd, nullptr, nullptr);
            assert(sfd >= 0);
            ::close(tlfd);

            auto sctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, true, cert, key);
            SSL_CTX_set_num_tickets(sctx.get(), 0);
            std::shared_ptr<TlsTransport> srv_tr;
            std::thread srv_th([&]() {
                srv_tr = TlsTransport::accept_server(sfd, sctx.get());
            });

            auto cctx = contract_tests::tls_contract_ctx(TLS1_3_VERSION, false, cert, key);
            bssl::UniquePtr<SSL> cli_ssl(SSL_new(cctx.get()));
            assert(cli_ssl && SSL_set_fd(cli_ssl.get(), cfd) == 1);
            assert(SSL_set_tlsext_host_name(cli_ssl.get(), "localhost") == 1);
            assert(SSL_connect(cli_ssl.get()) == 1);
            srv_th.join();
            assert(srv_tr != nullptr);
            srv_tr->set_read_timeout_ms(3000);

            for (int i = 0; i < 40; ++i) {
                if (SSL_write(cli_ssl.get(), nullptr, 0) < 0) break;
            }
            uint8_t out = 0;
            assert(srv_tr->read_some(&out, 1) < 0);
            srv_tr->close();
            cli_ssl.reset();
            ::close(cfd);
        }

        // 2b. ShadowTlsV2Transport and ShadowTlsV3Transport reject >32 consecutive empty records.
        {
            int sv[2]{-1, -1};
            assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
            ShadowTlsV2Transport v2_rx(sv[0]);
            const uint8_t empty_v2[5] = {23, 0x03, 0x03, 0x00, 0x00};
            for (int i = 0; i < 33; ++i) {
                assert(fd_write_all(sv[1], empty_v2, sizeof empty_v2));
            }
            uint8_t out = 0;
            assert(v2_rx.read_some(&out, 1) < 0);
            ::close(sv[1]);
        }
        {
            int sv[2]{-1, -1};
            assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
            std::array<uint8_t, 32> rnd{};
            HmacSha1 rmac("pw", rnd, uint8_t('C'));
            HmacSha1 wmac("pw", rnd, uint8_t('C'));
            ShadowTlsV3Transport v3_rx(sv[0], rmac, HmacSha1("pw", rnd, uint8_t('S')));
            for (int i = 0; i < 33; ++i) {
                auto tag = wmac.tag4();
                wmac.update(tag.data(), tag.size());
                const uint8_t empty_v3[9] = {23, 0x03, 0x03, 0x00, 0x04,
                                             tag[0], tag[1], tag[2], tag[3]};
                assert(fd_write_all(sv[1], empty_v3, sizeof empty_v3));
            }
            uint8_t out = 0;
            assert(v3_rx.read_some(&out, 1) < 0);
            ::close(sv[1]);
        }
    }

    // ShadowTLS hardening regressions:
    //   1. ShadowTLS v1 has no byte-by-byte SHA-256(password) prefix oracle, falls back on
    //      <32-byte TLS 1.2 ChaCha20-Poly1305 records, and closes promptly on mid-handshake EOF.
    //   2. ShadowTLS v2 preserves partial TLS record bytes on fallback and forwards short
    //      non-TLS probes without waiting for 5 bytes.
    //   3. Module config validation rejects invalid security and out-of-range ShadowTLS versions.
    {
        using namespace anytls_internal;
        DecoyTlsServer decoy;
        assert(decoy.start(cert, key));

        Stats st1;
        Outbound ob1;
        AnyTlsInbound in1("stls-v1-oracle", ob1, st1);
        const std::string inner_pw = "v1-secret-pass";
        assert(in1.add_user({"alice", inner_pw}));
        ShadowTlsServerConfig sc1;
        sc1.version = 1;
        sc1.handshake_host = "127.0.0.1";
        sc1.handshake_port = decoy.port;
        uint16_t p1 = free_port();
        assert(in1.listen_shadowtls("127.0.0.1", p1, sc1));

        // 1a. 1-byte matching SHA-256 prefix vs 1-byte mismatching prefix both fall back
        //     identically to the TLS 1.2 decoy server (< 1.5s) instead of hanging 15s on match.
        auto pw_digest = sha256_bytes(inner_pw.data(), inner_pw.size());
        auto probe_single_raw_byte_after_tls12 = [&](uint8_t raw_byte) -> int64_t {
            SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);
            SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION);
            SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
            int fd = dial_tcp_host("127.0.0.1", p1, nullptr, 3000);
            assert(fd >= 0);
            set_socket_timeouts(fd, 3000);
            SSL* ssl = SSL_new(cctx);
            SSL_set_fd(ssl, fd);
            assert(SSL_connect(ssl) == 1);
            // Drop SSL wrapper without close_notify and send a single raw byte on TCP.
            SSL_free(ssl);
            SSL_CTX_free(cctx);

            const auto t0 = std::chrono::steady_clock::now();
            // Send 5 raw bytes whose first byte matches/mismatches pw_digest[0] and whose
            // remaining bytes form a non-TLS header `[b, 0xFF, 0xFF, 0x00, 0x00]` (< 32 bytes)
            // so the decoy TLS 1.2 server immediately emits a fatal alert upon fallback.
            const uint8_t probe[5] = {raw_byte, 0xFF, 0xFF, 0x00, 0x00};
            assert(fd_write_all(fd, probe, sizeof probe));
            uint8_t resp[64]{};
            ssize_t got = fd_read_some(fd, resp, sizeof resp);
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            ::close(fd);
            assert(got > 0 && resp[0] == 21);  // Decoy TLS fatal alert received on both!
            return elapsed_ms;
        };

        const int64_t match_ms = probe_single_raw_byte_after_tls12(pw_digest[0]);
        const int64_t mismatch_ms =
            probe_single_raw_byte_after_tls12(static_cast<uint8_t>(pw_digest[0] ^ 0xFF));
        assert(match_ms < 2000 && mismatch_ms < 2000);

        // 1b. <32-byte TLS 1.2 ChaCha20-Poly1305 record ("hi" = 5 + 2 + 16 = 23 wire bytes)
        //     falls back transparently to the decoy server.
        {
            SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, nullptr);
            SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION);
            SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
            assert(SSL_CTX_set_strict_cipher_list(
                       cctx, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256") == 1);
            int fd = dial_tcp_host("127.0.0.1", p1, nullptr, 3000);
            assert(fd >= 0);
            set_socket_timeouts(fd, 3000);
            SSL* ssl = SSL_new(cctx);
            SSL_set_fd(ssl, fd);
            assert(SSL_connect(ssl) == 1);
            assert(ssl_write_all(ssl, reinterpret_cast<const uint8_t*>("hi"), 2));
            uint8_t reply[8]{};
            assert(ssl_read_exact(ssl, reply, sizeof reply));
            assert(std::memcmp(reply, "DECOY:hi", 8) == 0);
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(fd);
            SSL_CTX_free(cctx);
        }

        // 1c. Mid-handshake client EOF on ShadowTLS v1 shuts down promptly without a 15s stall.
        {
            SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION);
            SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION);
            SSL* ssl = SSL_new(cctx);
            BIO* rbio = ::BIO_new(::BIO_s_mem());
            BIO* wbio = ::BIO_new(::BIO_s_mem());
            SSL_set_bio(ssl, rbio, wbio);
            (void)SSL_connect(ssl);
            size_t pend = ::BIO_ctrl_pending(wbio);
            std::vector<uint8_t> ch(pend);
            assert(::BIO_read(wbio, ch.data(), static_cast<int>(pend)) == static_cast<int>(pend));
            SSL_free(ssl);
            SSL_CTX_free(cctx);

            const auto t0 = std::chrono::steady_clock::now();
            int fd = dial_tcp_host("127.0.0.1", p1, nullptr, 3000);
            assert(fd >= 0);
            set_socket_timeouts(fd, 4000);
            assert(fd_write_all(fd, ch.data(), ch.size()));
            // Read first record (ServerHello), then half-close client write end mid-handshake.
            uint8_t sh_hdr[5]{};
            assert(fd_read_exact(fd, sh_hdr, 5));
            std::vector<uint8_t> sh_body((size_t(sh_hdr[3]) << 8) | sh_hdr[4]);
            assert(fd_read_exact(fd, sh_body.data(), sh_body.size()));
            assert(::shutdown(fd, SHUT_WR) == 0);
            uint8_t drain[4096];
            while (fd_read_some(fd, drain, sizeof drain) > 0) {}
            const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)
                                        .count();
            ::close(fd);
            assert(elapsed_ms < 3000);
        }

        // 2. ShadowTLS v2 fallback preserves partial TLS record bytes & short non-TLS probes.
        {
            int raw_lfd = bind_tcp_listener("127.0.0.1", 0);
            assert(raw_lfd >= 0);
            sockaddr_in baddr{};
            socklen_t blen = sizeof baddr;
            assert(::getsockname(raw_lfd, reinterpret_cast<sockaddr*>(&baddr), &blen) == 0);
            uint16_t raw_decoy_port = ntohs(baddr.sin_port);

            Stats st2;
            Outbound ob2;
            AnyTlsInbound in2("stls-v2-partial", ob2, st2);
            assert(in2.add_user({"alice", "inner"}));
            ShadowTlsServerConfig sc2;
            sc2.version = 2;
            sc2.password = "outer-v2";
            sc2.handshake_host = "127.0.0.1";
            sc2.handshake_port = raw_decoy_port;
            uint16_t p2 = free_port();
            assert(in2.listen_shadowtls("127.0.0.1", p2, sc2));

            // 2a. Short 2-byte non-TLS probe ("G\n") forwards immediately (< 2s) without waiting
            //     15s for 5 TLS header bytes.
            std::thread raw_srv1([&]() {
                int dfd = ::accept(raw_lfd, nullptr, nullptr);
                assert(dfd >= 0);
                set_socket_timeouts(dfd, 3000);
                uint8_t got[2]{};
                assert(fd_read_exact(dfd, got, 2));
                assert(got[0] == 'G' && got[1] == '\n');
                assert(fd_write_all(dfd, reinterpret_cast<const uint8_t*>("HTTP-ERR"), 8));
                ::close(dfd);
            });
            const auto t0 = std::chrono::steady_clock::now();
            int c1 = dial_tcp_host("127.0.0.1", p2, nullptr, 3000);
            assert(c1 >= 0);
            set_socket_timeouts(c1, 3000);
            assert(fd_write_all(c1, reinterpret_cast<const uint8_t*>("G\n"), 2));
            uint8_t rep1[8]{};
            assert(fd_read_exact(c1, rep1, sizeof rep1));
            assert(std::memcmp(rep1, "HTTP-ERR", 8) == 0);
            ::close(c1);
            raw_srv1.join();
            assert(std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count() < 2000);

            // 2b. Valid initial ClientHello record followed by a truncated TLS record + SHUT_WR
            //     forwards the complete truncated record bytes to the decoy server intact.
            //     Also reply with a coalesced TLS 1.2 [ServerHello (no extensions) || Certificate]
            //     record to exercise bounded ServerHello extension parsing.
            std::vector<uint8_t> ch_rec = {22, 0x03, 0x01, 0x00, 0x2d,
                                           0x01, 0x00, 0x00, 0x29, 0x03, 0x03};
            ch_rec.insert(ch_rec.end(), 32, 0x11);
            ch_rec.insert(ch_rec.end(), {0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00});
            assert(ch_rec.size() == 5 + 0x2d);
            const std::vector<uint8_t> truncated_rec = {22, 0x03, 0x03, 0x00, 0x40,
                                                        0x10, 0xaa, 0xbb, 0xcc};

            std::vector<uint8_t> decoy_received;
            std::thread raw_srv2([&]() {
                int dfd = ::accept(raw_lfd, nullptr, nullptr);
                assert(dfd >= 0);
                set_socket_timeouts(dfd, 3000);
                uint8_t init_buf[50]{};
                assert(fd_read_exact(dfd, init_buf, sizeof init_buf));
                decoy_received.insert(decoy_received.end(), init_buf, init_buf + sizeof init_buf);

                // Coalesced TLS 1.2 ServerHello (38B body, 0 extensions) + fake Certificate bytes
                // that would mimic a TLS 1.3 supported_versions extension if over-read.
                std::vector<uint8_t> sh_coalesced = {22, 0x03, 0x03, 0x00, 50,
                                                     0x02, 0x00, 0x00, 38, 0x03, 0x03};
                sh_coalesced.insert(sh_coalesced.end(), 32, 0x22);
                sh_coalesced.insert(sh_coalesced.end(), {0x00, 0x00, 0x2f, 0x00});
                // Trailing 8 bytes (start of next handshake msg) intentionally craft [0,6, 0,43, 0,2, 3,4].
                sh_coalesced.insert(sh_coalesced.end(),
                                    {0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x04});
                assert(sh_coalesced.size() == 5 + 50);
                assert(fd_write_all(dfd, sh_coalesced.data(), sh_coalesced.size()));

                uint8_t rem_buf[64]{};
                for (;;) {
                    ssize_t n = fd_read_some(dfd, rem_buf, sizeof rem_buf);
                    if (n <= 0) break;
                    decoy_received.insert(decoy_received.end(), rem_buf, rem_buf + n);
                }
                ::close(dfd);
            });

            int c2 = dial_tcp_host("127.0.0.1", p2, nullptr, 3000);
            assert(c2 >= 0);
            set_socket_timeouts(c2, 3000);
            assert(fd_write_all(c2, ch_rec.data(), ch_rec.size()));
            uint8_t sh_sink[55]{};
            assert(fd_read_exact(c2, sh_sink, sizeof sh_sink));
            assert(fd_write_all(c2, truncated_rec.data(), truncated_rec.size()));
            assert(::shutdown(c2, SHUT_WR) == 0);
            uint8_t eof_sink[16]{};
            while (fd_read_some(c2, eof_sink, sizeof eof_sink) > 0) {}
            ::close(c2);
            raw_srv2.join();
            ::close(raw_lfd);

            std::vector<uint8_t> expected_all = ch_rec;
            expected_all.insert(expected_all.end(), truncated_rec.begin(), truncated_rec.end());
            assert(decoy_received == expected_all);
        }

        // 3. Module JSON validation rejects wrapped/invalid versions, missing ShadowTLS passwords,
        //    and unsupported security modes without leaking credentials.
        {
            const auto& mod = kerlico::modules::anytls();
            Stats mstats;
            Outbound mout;
            std::string err;

            InboundSpec bad_in;
            bad_in.tag = "bad-in";
            bad_in.protocol = "anytls";
            bad_in.listen = "127.0.0.1";
            bad_in.port = free_port();
            bad_in.accounts = {{"alice", "top-secret-pw", {}}};

            bad_in.settings = json{{"security", "none"}};
            assert(!mod.make_inbound(bad_in, mout, mstats, err) && !err.empty());

            // Version 257 must not truncate modulo 256 to ShadowTLS v1.
            bad_in.settings = json{
                {"shadowtls",
                 {{"version", 257}, {"handshakeServer", "127.0.0.1:443"}}}};
            err.clear();
            assert(!mod.make_inbound(bad_in, mout, mstats, err) &&
                   err == "unsupported shadowtls version");

            LandingSpec bad_land;
            bad_land.name = "bad-land";
            bad_land.protocol = "anytls";
            bad_land.address = "127.0.0.1";
            bad_land.port = 8443;

            bad_land.settings = json{{"password", "secret-land-pw"}, {"security", "none"}};
            err.clear();
            assert(!mod.make_landing(bad_land, err) && err == "unsupported security");

            // Version 256 must not truncate modulo 256 to plain TLS (version 0).
            bad_land.settings = json{
                {"password", "secret-land-pw"},
                {"shadowtls", {{"version", 256}, {"password", "secret-outer-pw"}}}};
            err.clear();
            assert(!mod.make_landing(bad_land, err) && err == "unsupported shadowtls version");

            // ShadowTLS v3 landing without outer password must fail at setup without leaking secrets.
            bad_land.settings = json{
                {"password", "secret-land-pw"},
                {"shadowtls", {{"version", 3}}}};
            err.clear();
            assert(!mod.make_landing(bad_land, err) && err == "shadowtls password is required");
            assert(err.find("secret-land-pw") == std::string::npos);
        }
    }

    std::printf("anytls inbound + landing + shadowtls v1/v2/v3 end-to-end tests ok\n");
    return 0;
}
