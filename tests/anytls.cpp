// AnyTLS inbound end-to-end: an official-format client (TLS + sha256 auth +
// session frames per anytls/anytls-go docs/protocol.md) relays through a TCP
// echo; a wrong password is rejected before the session starts.

#include "../anytls.hpp"

#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

constexpr uint8_t kCmdSyn = 1;
constexpr uint8_t kCmdPsh = 2;
constexpr uint8_t kCmdFin = 3;
constexpr uint8_t kCmdSettings = 4;
constexpr uint8_t kCmdSynAck = 7;
constexpr uint8_t kCmdServerSettings = 10;

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    sockaddr_in bound{};
    socklen_t length = sizeof bound;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 8) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof buffer, 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, n - done, 0);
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

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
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
    uint8_t header[7] = {command, uint8_t(stream_id >> 24), uint8_t(stream_id >> 16),
                         uint8_t(stream_id >> 8), uint8_t(stream_id), uint8_t(length >> 8),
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
    TestClient(uint16_t port) {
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

    bool authenticate(const std::string& password) {
        uint8_t digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(password.data()), password.size(), digest);
        std::vector<uint8_t> auth(digest, digest + sizeof digest);
        auth.push_back(0);
        auth.push_back(0);
        return ssl_write_all(ssl_, auth.data(), auth.size());
    }

    // Opens stream 1 toward `target` and pushes `payload` after the address.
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

    // Waits for the stream's SYNACK, then reads PSH data until `wanted`
    // bytes arrive (ignoring settings frames).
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

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t tls_port = free_port();

    std::string cert = read_file(KERLICO_SOURCE_DIR "/build/testdata/anytls-test.crt");
    std::string key = read_file(KERLICO_SOURCE_DIR "/build/testdata/anytls-test.key");
    assert(!cert.empty() && !key.empty());

    Stats stats;
    Outbound outbound;
    AnyTlsInbound inbound("any-node", outbound, stats);
    inbound.add_user({"alice@example", "secret"});
    assert(inbound.listen("127.0.0.1", tls_port, cert, key));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Correct password relays through the echo.
    {
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("secret"));
        const std::vector<uint8_t> payload = {'a', 'n', 'y', 'p', 'i', 'n', 'g'};
        assert(client.open_stream(1, echo_port, payload));
        auto reply = client.read_reply(1, payload.size());
        assert(reply == payload);
    }

    // Wrong password: the server closes, no session frames arrive.
    {
        TestClient client(tls_port);
        assert(client.valid());
        assert(client.authenticate("wrong"));
        const std::vector<uint8_t> payload = {'x'};
        assert(client.open_stream(1, echo_port, payload));
        struct timeval tv{2, 0};
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        (void)fd;
        // The read times out or the server drops the TLS connection.
        auto reply = client.read_reply(1, 1);
        assert(reply.empty());
    }

    std::printf("anytls inbound end-to-end tests ok\n");
    return 0;
}
