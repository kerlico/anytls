#include "anytls.hpp"

#include <openssl/err.h>
#include <openssl/sha.h>

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico {

namespace {

// Official command set (protocol.md).
enum Command : uint8_t {
    CmdWaste = 0,
    CmdSyn = 1,
    CmdPsh = 2,
    CmdFin = 3,
    CmdSettings = 4,
    CmdAlert = 5,
    CmdUpdatePaddingScheme = 6,
    CmdSynAck = 7,
    CmdHeartRequest = 8,
    CmdHeartResponse = 9,
    CmdServerSettings = 10,
};

constexpr size_t MAX_FRAME = 64 * 1024;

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

// Reads one session frame header: command, streamId, length.
struct Frame {
    uint8_t command;
    uint32_t stream_id;
    uint16_t length;
};

bool read_frame_header(SSL* ssl, Frame& frame) {
    uint8_t header[7];
    if (!ssl_read_exact(ssl, header, sizeof header)) return false;
    frame.command = header[0];
    frame.stream_id = (uint32_t(header[1]) << 24) | (uint32_t(header[2]) << 16) |
                      (uint32_t(header[3]) << 8) | header[4];
    frame.length = (uint16_t(header[5]) << 8) | header[6];
    return true;
}

bool send_frame(SSL* ssl, uint8_t command, uint32_t stream_id, const uint8_t* data,
                size_t length) {
    if (length > 0xFFFF) return false;
    uint8_t header[7] = {command, uint8_t(stream_id >> 24), uint8_t(stream_id >> 16),
                         uint8_t(stream_id >> 8), uint8_t(stream_id), uint8_t(length >> 8),
                         uint8_t(length)};
    if (!ssl_write_all(ssl, header, sizeof header)) return false;
    if (length > 0 && !ssl_write_all(ssl, data, length)) return false;
    return true;
}

// SOCKS address format (same bytes as the ss2022 request address).
std::optional<Destination> parse_socks_address(const uint8_t* data, size_t length,
                                               size_t& consumed) {
    if (length < 1 + 2) return std::nullopt;
    std::string host;
    size_t at = 0;
    switch (data[0]) {
        case 0x01: {
            if (length < at + 1 + 4 + 2) return std::nullopt;
            char text[16];
            std::snprintf(text, sizeof text, "%u.%u.%u.%u", data[1], data[2], data[3], data[4]);
            host = text;
            at = 5;
            break;
        }
        case 0x03: {
            uint8_t name_length = data[1];
            if (length < at + 2 + name_length + 2) return std::nullopt;
            host.assign(reinterpret_cast<const char*>(data) + 2, name_length);
            at = size_t(2) + name_length;
            break;
        }
        case 0x04: {
            if (length < at + 1 + 16 + 2) return std::nullopt;
            char text[46];
            std::snprintf(text, sizeof text,
                          "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                          data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                          data[8], data[9], data[10], data[11], data[12], data[13], data[14],
                          data[15], data[16]);
            host = text;
            at = 17;
            break;
        }
        default:
            return std::nullopt;
    }
    if (length < at + 2) return std::nullopt;
    uint16_t port = (uint16_t(data[at]) << 8) | data[at + 1];
    if (port == 0) return std::nullopt;
    consumed = at + 2;
    return Destination{std::move(host), port, Transport::Tcp};
}

/// A single AnyTLS stream: the user flow handed to the outbound module.
/// The session loop owns reads; the outbound copy loop drives writes.
class AnyTlsStream : public InboundStream {
public:
    AnyTlsStream() = default;

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty()) return 0;
        size_t n = std::min(capacity, pending_.front().size());
        std::memcpy(buffer, pending_.front().data(), n);
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        on_write_(data, length);
        return length;
    }

    void push(std::vector<uint8_t> payload) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.push_back(std::move(payload));
        }
        ready_.notify_all();
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        ready_.notify_all();
    }

    void set_writer(std::function<void(const uint8_t*, size_t)> on_write) {
        on_write_ = std::move(on_write);
    }

    void report_connect(bool) override {}

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_write_;
};

}  // namespace

AnyTlsInbound::AnyTlsInbound(std::string tag, Outbound& outbound, Stats& stats)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {}

AnyTlsInbound::~AnyTlsInbound() {
    stopping_.store(true);
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    if (ctx_) SSL_CTX_free(ctx_);
}

bool AnyTlsInbound::add_user(const AnyTlsAccount& account) {
    if (account.email.empty() || account.password.empty()) return false;
    std::vector<uint8_t> digest(SHA256_DIGEST_LENGTH);
    SHA256(reinterpret_cast<const uint8_t*>(account.password.data()), account.password.size(),
           digest.data());
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    for (auto it = hashed_.begin(); it != hashed_.end();) {
        it = (it->second == account.email) ? hashed_.erase(it) : std::next(it);
    }
    hashed_[digest] = account.email;
    return true;
}

bool AnyTlsInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    bool removed = false;
    for (auto it = hashed_.begin(); it != hashed_.end();) {
        if (it->second == email) {
            it = hashed_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool AnyTlsInbound::listen(const std::string& address, uint16_t port,
                            const std::string& cert_pem, const std::string& key_pem) {
    ctx_ = SSL_CTX_new(TLS_server_method());
    if (!ctx_) return false;
    SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);

    BIO* cert_bio = ::BIO_new_mem_buf(cert_pem.data(), int(cert_pem.size()));
    X509* certificate = PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr);
    ::BIO_free(cert_bio);
    if (!certificate || SSL_CTX_use_certificate(ctx_, certificate) != 1) {
        if (certificate) X509_free(certificate);
        return false;
    }
    X509_free(certificate);

    BIO* key_bio = ::BIO_new_mem_buf(key_pem.data(), int(key_pem.size()));
    EVP_PKEY* key = PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr);
    ::BIO_free(key_bio);
    if (!key || SSL_CTX_use_PrivateKey(ctx_, key) != 1) {
        if (key) EVP_PKEY_free(key);
        return false;
    }
    EVP_PKEY_free(key);
    if (SSL_CTX_check_private_key(ctx_) != 1) return false;

    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &addr.sin_addr) != 1 ||
        ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
        ::listen(listen_fd_, 64) < 0) {
        return false;
    }
    accept_thread_ = std::thread([this]() { serve(); });
    return true;
}

void AnyTlsInbound::serve() {
    while (!stopping_.load()) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load()) break;
            continue;
        }
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
}

bool AnyTlsInbound::authenticate(SSL* ssl, std::string& email) {
    // sha256(password) | padding0 length (BE16) | padding0
    uint8_t auth[32];
    if (!ssl_read_exact(ssl, auth, sizeof auth)) return false;
    uint8_t length_bytes[2];
    if (!ssl_read_exact(ssl, length_bytes, sizeof length_bytes)) return false;
    uint16_t padding = (uint16_t(length_bytes[0]) << 8) | length_bytes[1];
    std::vector<uint8_t> discard(padding);
    if (padding > 0 && !ssl_read_exact(ssl, discard.data(), discard.size())) return false;

    std::vector<uint8_t> digest(auth, auth + sizeof auth);
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    auto it = hashed_.find(digest);
    if (it == hashed_.end()) return false;
    email = it->second;
    return true;
}

void AnyTlsInbound::session_loop(SSL* ssl, const std::string& email) {
    // Shared session state, owned by the session thread AND every flow
    // thread through shared_ptr: the session thread may exit before the
    // flows finish, and the flows must still retire cleanly.
    struct SessionStreams {
        std::mutex mutex;
        std::map<uint32_t, std::shared_ptr<AnyTlsStream>> streams;
    };
    auto streams = std::make_shared<SessionStreams>();
    auto live_streams = std::make_shared<std::atomic<size_t>>(0);

    for (;;) {
        Frame frame;
        if (!read_frame_header(ssl, frame)) {
            break;
        }
        std::vector<uint8_t> data;
        if (frame.length > 0) {
            if (size_t(frame.length) > MAX_FRAME) break;
            data.resize(frame.length);
            if (!ssl_read_exact(ssl, data.data(), data.size())) {
                break;
            }
        }

        switch (frame.command) {
            case CmdWaste:
                continue;  // read and drop, already done

            case CmdHeartRequest:
                if (!send_frame(ssl, CmdHeartResponse, 0, nullptr, 0)) return;
                continue;

            case CmdSettings:
                // Client settings (v=2...): accepted, nothing to do for now.
                // Reply with our server settings once.
                {
                    const char settings[] = "v=2";
                    if (!send_frame(ssl, CmdServerSettings, 0,
                                    reinterpret_cast<const uint8_t*>(settings),
                                    sizeof settings - 1)) {
                        return;
                    }
                }
                continue;

            case CmdSyn: {
                // The first PSH on this stream carries the target address.
                uint32_t id = frame.stream_id;
                auto stream = std::make_shared<AnyTlsStream>();

                // Read the target PSH right here (the spec has SYN carry no
                // data; the address comes in the first PSH).
                Frame target_frame;
                if (!read_frame_header(ssl, target_frame)) {
                    return;
                }
                if (target_frame.command != CmdPsh || target_frame.stream_id != id) {
                    return;
                }
                if (size_t(target_frame.length) > MAX_FRAME) return;
                std::vector<uint8_t> target_data(target_frame.length);
                if (!target_data.empty() &&
                    !ssl_read_exact(ssl, target_data.data(), target_data.size())) {
                    return;
                }

                size_t consumed = 0;
                auto destination = parse_socks_address(target_data.data(),
                                                       target_data.size(), consumed);
                if (!destination.has_value()) return;
                std::vector<uint8_t> initial(target_data.begin() + static_cast<long>(consumed),
                                             target_data.end());

                // Writer: the outbound's copy loop pushes stream data here;
                // seal it into a PSH frame toward the client.
                SSL* ssl_handle = ssl;
                stream->set_writer([ssl_handle, id](const uint8_t* payload, size_t length) {
                    send_frame(ssl_handle, CmdPsh, id, payload, length);
                });

                if (!initial.empty()) stream->push(std::move(initial));
                {
                    std::lock_guard<std::mutex> lock(streams->mutex);
                    streams->streams[id] = stream;
                }
                live_streams->fetch_add(1);

                // SYNACK: the outbound dials asynchronously; the baseline
                // sends it immediately (the spec allows this).
                send_frame(ssl, CmdSynAck, id, nullptr, 0);

                Handoff flow{tag_, email, *destination, stream};
                std::thread([this, flow = std::move(flow), streams, live_streams, id]()
                                mutable {
                    std::vector<Rule> no_rules;
                    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default,
                                       stats_, std::nullopt);
                    // FIN toward the client, then retire the stream.
                    live_streams->fetch_sub(1);
                    std::shared_ptr<AnyTlsStream> dead;
                    {
                        std::lock_guard<std::mutex> lock(streams->mutex);
                        if (auto it = streams->streams.find(id); it != streams->streams.end()) {
                            dead = it->second;
                            streams->streams.erase(it);
                        }
                    }
                    if (dead) dead->close_input();
                }).detach();
                continue;
            }

            case CmdPsh: {
                std::shared_ptr<AnyTlsStream> stream;
                {
                    std::lock_guard<std::mutex> lock(streams->mutex);
                    auto it = streams->streams.find(frame.stream_id);
                    if (it == streams->streams.end()) continue;  // unknown or closed
                    stream = it->second;
                }
                stream->push(std::move(data));
                continue;
            }

            case CmdFin: {
                std::shared_ptr<AnyTlsStream> stream;
                {
                    std::lock_guard<std::mutex> lock(streams->mutex);
                    auto it = streams->streams.find(frame.stream_id);
                    if (it == streams->streams.end()) continue;
                    stream = it->second;
                    streams->streams.erase(it);
                }
                if (stream) stream->close_input();
                // No FIN reply per the spec.
                continue;
            }

            default:
                // Unknown command: skip its data, keep the session.
                continue;
        }
    }

    // Session teardown closes every remaining stream.
    {
        std::lock_guard<std::mutex> lock(streams->mutex);
        for (auto& [id, stream] : streams->streams) stream->close_input();
    }
}

void AnyTlsInbound::handle_connection(int fd) {
    SSL* ssl = SSL_new(ctx_);
    if (!ssl) {
        ::close(fd);
        return;
    }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        ::close(fd);
        return;
    }

    std::string email;
    if (!authenticate(ssl, email)) {
        SSL_free(ssl);
        ::close(fd);
        return;
    }

    session_loop(ssl, email);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    ::close(fd);
}

}  // namespace kerlico
