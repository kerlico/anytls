#include "anytls.hpp"

#include "shadowtls.hpp"
#include "wire.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>

namespace kerlico {

namespace {

using namespace anytls_internal;

constexpr size_t kStreamRxLimit = 1 << 20;     // 1 MiB per TCP stream
constexpr size_t kUdpLegRxLimit = 256 << 10;   // 256 KiB per UDP destination leg

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_hex_md5(const std::string& s) {
    if (s.size() != 32) return false;
    for (char c : s) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

// Bounded contiguous ring buffer grown on demand (from 4 KiB up to `max_cap_`)
// so active streams perform zero steady-state heap allocations and release memory on close.
class BoundedByteRing {
public:
    explicit BoundedByteRing(size_t max_cap = kStreamRxLimit) : max_cap_(max_cap) {}

    bool empty() const { return size_ == 0; }
    size_t size() const { return size_; }
    size_t free_space() const { return max_cap_ - size_; }

    uint8_t byte_at(size_t offset) const {
        return buf_[(head_ + offset) % buf_.size()];
    }

    size_t push_up_to(const uint8_t* data, size_t len) {
        size_t take = std::min(len, max_cap_ - size_);
        if (take == 0) return 0;
        if (size_ + take > buf_.size()) {
            grow(size_ + take);
        }
        const size_t cap = buf_.size();
        const size_t tail = (head_ + size_) % cap;
        const size_t first = std::min(take, cap - tail);
        std::memcpy(buf_.data() + tail, data, first);
        if (take > first) {
            std::memcpy(buf_.data(), data + first, take - first);
        }
        size_ += take;
        return take;
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        if (size_ == 0 || capacity == 0) return 0;
        const size_t cap = buf_.size();
        const size_t take = std::min(capacity, size_);
        const size_t first = std::min(take, cap - head_);
        std::memcpy(dst, buf_.data() + head_, first);
        if (take > first) {
            std::memcpy(dst + first, buf_.data(), take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) {
        if (n >= size_) {
            size_ = 0;
            head_ = 0;
        } else {
            head_ = (head_ + n) % buf_.size();
            size_ -= n;
        }
    }

    void clear_and_release() {
        std::vector<uint8_t>().swap(buf_);
        head_ = 0;
        size_ = 0;
    }

private:
    void grow(size_t min_cap) {
        const size_t old_cap = buf_.size();
        size_t new_cap = (old_cap == 0) ? 4096 : old_cap;
        while (new_cap < min_cap && new_cap < max_cap_) {
            new_cap = std::min(max_cap_, new_cap * 2);
        }
        std::vector<uint8_t> next(new_cap);
        if (size_ > 0) {
            const size_t first = std::min(size_, old_cap - head_);
            std::memcpy(next.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(next.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_ = std::move(next);
        head_ = 0;
    }

    size_t max_cap_;
    std::vector<uint8_t> buf_;
    size_t head_{0};
    size_t size_{0};
};

// ------------------------- Server-side TCP Stream ---------------------------

class AnyTlsTcpStream final : public InboundStream {
public:
    AnyTlsTcpStream(uint32_t stream_id, std::shared_ptr<TransportIo> transport)
        : stream_id_(stream_id), transport_(std::move(transport)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        data_cv_.wait(
            lock, [&] { return !ring_.empty() || remote_eof_ || local_closed_ || down_closed_; });
        if (local_closed_ || ring_.empty()) {
            if (ring_.empty()) ring_.clear_and_release();
            return 0;
        }

        size_t copied = ring_.pop(buffer, capacity);
        if (ring_.empty() && remote_eof_) {
            ring_.clear_and_release();
        }
        lock.unlock();
        space_cv_.notify_all();
        return copied;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || remote_eof_) return 0;
        }
        if (!transport_->send_psh_data(stream_id_, data, length)) {
            close_from_peer();
            return 0;
        }
        return length;
    }

    void close_write() override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            down_closed_ = true;
        }
        data_cv_.notify_all();
    }

    void push(const uint8_t* data, size_t len) {
        if (len == 0) return;
        size_t offset = 0;
        while (offset < len) {
            std::unique_lock<std::mutex> lock(mutex_);
            space_cv_.wait(lock, [&] {
                return local_closed_ || remote_eof_ || ring_.free_space() > 0;
            });
            if (local_closed_ || remote_eof_) return;
            offset += ring_.push_up_to(data + offset, len - offset);
            lock.unlock();
            data_cv_.notify_all();
        }
    }

    // Peer sent CmdFin or session ended: remaining queued bytes can still be drained,
    // and we must NOT send a reply CmdFin.
    void close_from_peer() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_eof_ = true;
        }
        data_cv_.notify_all();
        space_cv_.notify_all();
    }

    // Local outbound flow finished: returns true if we should emit CmdFin to peer.
    bool close_locally() {
        bool should_send_fin = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!local_closed_) {
                local_closed_ = true;
                should_send_fin = !remote_eof_;
            }
            ring_.clear_and_release();
        }
        data_cv_.notify_all();
        space_cv_.notify_all();
        return should_send_fin;
    }

private:
    uint32_t stream_id_;
    std::shared_ptr<TransportIo> transport_;
    std::mutex mutex_;
    std::condition_variable data_cv_;
    std::condition_variable space_cv_;
    BoundedByteRing ring_{kStreamRxLimit};
    bool remote_eof_{false};
    bool local_closed_{false};
    bool down_closed_{false};
};

// ------------------------- Server-side UoT UDP Leg --------------------------

class AnyTlsUdpLegStream final : public InboundStream {
public:
    AnyTlsUdpLegStream(uint32_t stream_id, std::shared_ptr<TransportIo> transport,
                       std::string target_host, uint16_t target_port, bool is_connect)
        : stream_id_(stream_id),
          transport_(std::move(transport)),
          is_connect_(is_connect) {
        if (!is_connect_) {
            addr_valid_ = encode_target_addr(target_host, target_port, AddrFamily::Uot,
                                             encoded_addr_);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [&] { return !datagrams_.empty() || closed_; });
        if (datagrams_.empty()) return 0;
        auto pkt = std::move(datagrams_.front());
        datagrams_.pop_front();
        queued_bytes_ -= pkt.size();
        size_t n = std::min(capacity, pkt.size());
        if (n > 0) std::memcpy(buffer, pkt.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length > 0xFFFF || !addr_valid_) return 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return 0;
        }
        const size_t prefix_len = encoded_addr_.size();
        const size_t total = prefix_len + 2 + length;
        uint8_t stack_buf[2048];
        std::vector<uint8_t> heap_buf;
        uint8_t* out = stack_buf;
        if (total > sizeof stack_buf) {
            heap_buf.resize(total);
            out = heap_buf.data();
        }
        if (prefix_len > 0) {
            std::memcpy(out, encoded_addr_.data(), prefix_len);
        }
        out[prefix_len] = static_cast<uint8_t>((length >> 8) & 0xFF);
        out[prefix_len + 1] = static_cast<uint8_t>(length & 0xFF);
        if (length > 0 && data != nullptr) {
            std::memcpy(out + prefix_len + 2, data, length);
        }
        if (!transport_->send_psh_data(stream_id_, out, total)) {
            close();
            return 0;
        }
        return length;
    }

    void push_datagram(const uint8_t* data, size_t len) {
        // Outbound treats read() == 0 as EOF; ignore empty datagrams on leg queue.
        if (len == 0) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || queued_bytes_ + len > kUdpLegRxLimit) return;
            datagrams_.emplace_back(data, data + len);
            queued_bytes_ += len;
        }
        cv_.notify_one();
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            std::deque<std::vector<uint8_t>>().swap(datagrams_);
            queued_bytes_ = 0;
        }
        cv_.notify_all();
    }

    bool is_closed() {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    uint32_t stream_id_;
    std::shared_ptr<TransportIo> transport_;
    bool is_connect_;
    bool addr_valid_{true};
    std::vector<uint8_t> encoded_addr_;

    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::vector<uint8_t>> datagrams_;
    size_t queued_bytes_{0};
    bool closed_{false};
};

// Per-stream state inside an AnyTLS server session.
enum class ServerStreamPhase {
    ReadingSocksAddr,
    ReadingUotV2Request,
    TcpData,
    UotPackets,
};

struct UdpLegKey {
    std::string host_lower;
    uint16_t port{0};
    bool operator<(const UdpLegKey& other) const {
        if (port != other.port) return port < other.port;
        return host_lower < other.host_lower;
    }
};

struct ServerStreamEntry {
    uint32_t id{0};
    ServerStreamPhase phase{ServerStreamPhase::ReadingSocksAddr};
    std::vector<uint8_t> pending_buf;
    std::shared_ptr<AnyTlsTcpStream> tcp_stream;

    // UoT state
    bool uot_is_connect{false};
    std::string uot_connect_host;
    uint16_t uot_connect_port{0};
    std::mutex legs_mutex;
    std::map<UdpLegKey, std::shared_ptr<AnyTlsUdpLegStream>> uot_legs;

    void close_from_peer() {
        if (tcp_stream) {
            tcp_stream->close_from_peer();
        }
        std::vector<std::shared_ptr<AnyTlsUdpLegStream>> legs;
        {
            std::lock_guard<std::mutex> lock(legs_mutex);
            for (auto& [k, leg] : uot_legs) {
                legs.push_back(leg);
            }
            uot_legs.clear();
        }
        for (auto& leg : legs) {
            leg->close();
        }
    }
};

// ------------------------- Landing Client Session ---------------------------

struct ClientSessionState {
    std::shared_ptr<TransportIo> transport;
    std::shared_ptr<PaddingSchemeCell> scheme_cell;
    bool is_udp{false};

    std::mutex tx_mutex;
    uint32_t pkt_counter{1};  // pkt=0 was auth, pkt=1 was settings+SYN+target
    bool send_padding{true};
    std::vector<uint8_t> udp_tx_buf;

    std::mutex rx_mutex;
    std::condition_variable rx_cv;
    std::condition_variable space_cv;
    BoundedByteRing rx_ring{kStreamRxLimit};

    bool synack_seen{false};
    bool server_settings_seen{false};
    uint8_t peer_version{0};
    bool remote_fin{false};
    bool session_eof{false};
    bool stream_error{false};
    bool local_closed{false};
};

void run_client_reader_loop(const std::shared_ptr<ClientSessionState>& state) {
    std::vector<uint8_t> frame_buf;
    for (;;) {
        FrameHeader hdr;
        if (!state->transport->read_frame_header(hdr)) {
            break;
        }
        if (hdr.length > 0) {
            if (frame_buf.size() < hdr.length) {
                frame_buf.resize(hdr.length);
            }
            if (!state->transport->read_exact(frame_buf.data(), hdr.length)) {
                break;
            }
        }

        switch (hdr.command) {
            case CmdWaste:
                break;

            case CmdSyn:
                // mihomo client immediately closes server-initiated streams with FIN.
                state->transport->send_frame(CmdFin, hdr.stream_id, nullptr, 0);
                break;

            case CmdPsh: {
                if (hdr.stream_id != 1 || hdr.length == 0) break;
                size_t offset = 0;
                while (offset < hdr.length) {
                    std::unique_lock<std::mutex> lock(state->rx_mutex);
                    state->space_cv.wait(lock, [&] {
                        return state->local_closed || state->remote_fin ||
                               state->rx_ring.free_space() > 0;
                    });
                    if (state->local_closed || state->remote_fin) break;
                    offset += state->rx_ring.push_up_to(frame_buf.data() + offset,
                                                        hdr.length - offset);
                    lock.unlock();
                    state->rx_cv.notify_all();
                }
                break;
            }

            case CmdFin: {
                if (hdr.stream_id == 1) {
                    {
                        std::lock_guard<std::mutex> lock(state->rx_mutex);
                        state->remote_fin = true;
                    }
                    state->rx_cv.notify_all();
                    state->space_cv.notify_all();
                }
                break;
            }

            case CmdAlert: {
                if (hdr.length > 0) {
                    {
                        std::lock_guard<std::mutex> lock(state->rx_mutex);
                        state->stream_error = true;
                        state->session_eof = true;
                    }
                    state->rx_cv.notify_all();
                    state->space_cv.notify_all();
                    return;
                }
                break;
            }

            case CmdUpdatePaddingScheme: {
                if (hdr.length > 0) {
                    state->scheme_cell->update(frame_buf.data(), hdr.length);
                }
                break;
            }

            case CmdSynAck: {
                if (hdr.stream_id == 1) {
                    {
                        std::lock_guard<std::mutex> lock(state->rx_mutex);
                        state->synack_seen = true;
                        if (hdr.length > 0) {
                            state->stream_error = true;
                            state->remote_fin = true;
                        }
                    }
                    state->rx_cv.notify_all();
                    state->space_cv.notify_all();
                }
                break;
            }

            case CmdHeartRequest:
                if (!state->transport->send_frame(CmdHeartResponse, hdr.stream_id, nullptr, 0)) {
                    break;
                }
                break;

            case CmdHeartResponse:
                break;

            case CmdServerSettings: {
                if (hdr.length > 0) {
                    auto kv = parse_string_map(frame_buf.data(), hdr.length);
                    if (auto it = kv.find("v"); it != kv.end()) {
                        if (auto v = parse_go_int(it->second); v.has_value() && *v > 0) {
                            std::lock_guard<std::mutex> lock(state->rx_mutex);
                            state->peer_version =
                                static_cast<uint8_t>(std::min<int64_t>(*v, 255));
                            state->server_settings_seen = true;
                        }
                    }
                    state->rx_cv.notify_all();
                }
                break;
            }

            default:
                break;
        }
    }

    {
        std::lock_guard<std::mutex> lock(state->rx_mutex);
        state->session_eof = true;
    }
    state->rx_cv.notify_all();
    state->space_cv.notify_all();
}

class AnyTlsClientStream final : public InboundStream {
public:
    explicit AnyTlsClientStream(std::shared_ptr<ClientSessionState> state)
        : state_(std::move(state)) {}

    ~AnyTlsClientStream() override {
        bool send_fin = false;
        {
            std::lock_guard<std::mutex> lock(state_->rx_mutex);
            if (!state_->local_closed) {
                state_->local_closed = true;
                send_fin = !state_->remote_fin && !state_->session_eof;
            }
            state_->rx_ring.clear_and_release();
        }
        state_->rx_cv.notify_all();
        state_->space_cv.notify_all();
        {
            std::lock_guard<std::mutex> tx_lock(state_->tx_mutex);
            if (send_fin) {
                state_->transport->send_frame(CmdFin, 1, nullptr, 0);
            }
            std::vector<uint8_t>().swap(state_->udp_tx_buf);
        }
        state_->transport->close();
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(state_->rx_mutex);

        if (state_->is_udp) {
            for (;;) {
                if (state_->local_closed || state_->stream_error) {
                    state_->rx_ring.clear_and_release();
                    return 0;
                }
                if (state_->rx_ring.size() >= 2) {
                    size_t dgram_len = (size_t(state_->rx_ring.byte_at(0)) << 8) |
                                       size_t(state_->rx_ring.byte_at(1));
                    if (state_->rx_ring.size() >= 2 + dgram_len) {
                        state_->rx_ring.consume(2);
                        size_t copied = std::min(capacity, dgram_len);
                        if (copied > 0) {
                            state_->rx_ring.pop(buffer, copied);
                        }
                        if (dgram_len > copied) {
                            state_->rx_ring.consume(dgram_len - copied);
                        }
                        if (state_->rx_ring.empty() &&
                            (state_->remote_fin || state_->session_eof)) {
                            state_->rx_ring.clear_and_release();
                        }
                        lock.unlock();
                        state_->space_cv.notify_all();
                        return copied;
                    }
                }
                if (state_->remote_fin || state_->session_eof) {
                    state_->rx_ring.clear_and_release();
                    return 0;
                }
                state_->rx_cv.wait(lock);
            }
        }

        state_->rx_cv.wait(lock, [&] {
            return !state_->rx_ring.empty() || state_->remote_fin || state_->session_eof ||
                   state_->local_closed || state_->stream_error;
        });
        if (state_->local_closed || state_->stream_error || state_->rx_ring.empty()) {
            if (state_->rx_ring.empty()) state_->rx_ring.clear_and_release();
            return 0;
        }

        size_t copied = state_->rx_ring.pop(buffer, capacity);
        if (state_->rx_ring.empty() && (state_->remote_fin || state_->session_eof)) {
            state_->rx_ring.clear_and_release();
        }
        lock.unlock();
        state_->space_cv.notify_all();
        return copied;
    }

    size_t write(const uint8_t* data, size_t length) override {
        {
            std::lock_guard<std::mutex> lock(state_->rx_mutex);
            if (state_->local_closed || state_->remote_fin || state_->session_eof ||
                state_->stream_error) {
                return 0;
            }
        }

        if (state_->is_udp) {
            if (length > 0xFFFF) return 0;
            std::lock_guard<std::mutex> lock(state_->tx_mutex);
            const size_t total = 2 + length;
            if (state_->udp_tx_buf.size() < total) {
                state_->udp_tx_buf.resize(total);
            }
            state_->udp_tx_buf[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
            state_->udp_tx_buf[1] = static_cast<uint8_t>(length & 0xFF);
            if (length > 0 && data != nullptr) {
                std::memcpy(state_->udp_tx_buf.data() + 2, data, length);
            }
            if (!send_client_payload_locked(state_->udp_tx_buf.data(), total)) return 0;
            return length;
        }

        if (length == 0) return 0;
        std::lock_guard<std::mutex> lock(state_->tx_mutex);
        if (!send_client_payload_locked(data, length)) return 0;
        return length;
    }

private:
    bool send_client_payload_locked(const uint8_t* payload, size_t len) {
        if (state_->send_padding) {
            auto scheme = state_->scheme_cell->load();
            uint32_t next_pkt = state_->pkt_counter + 1;
            state_->pkt_counter = next_pkt;
            if (next_pkt < scheme->stop) {
                std::vector<uint8_t> frames;
                frames.reserve(len + ((len / kMaxFrameData) + 1) * kFrameHeaderSize);
                append_psh_frames(frames, 1, payload, len);
                auto sizes = scheme->record_sizes(next_pkt);
                return emit_padded_packet(*state_->transport, frames.data(), frames.size(),
                                          sizes);
            }
            state_->send_padding = false;
        }
        return state_->transport->send_psh_data(1, payload, len);
    }

    std::shared_ptr<ClientSessionState> state_;
};

}  // namespace

// ------------------------------------------------------------ AnyTlsInbound -

AnyTlsInbound::AnyTlsInbound(std::string tag, Outbound& outbound, Stats& stats)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats) {}

AnyTlsInbound::~AnyTlsInbound() {
    stopping_.store(true, std::memory_order_release);
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        for (int cfd : active_fds_) {
            ::shutdown(cfd, SHUT_RDWR);
        }
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    {
        std::unique_lock<std::mutex> lock(conn_mutex_);
        conn_cv_.wait(lock, [&] { return active_workers_ == 0; });
    }
    if (ctx_) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

bool AnyTlsInbound::add_user(const AnyTlsAccount& account) {
    if (account.email.empty() || account.password.empty()) return false;
    auto digest = sha256_bytes(account.password.data(), account.password.size());
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    if (auto existing = hashed_.find(digest);
        existing != hashed_.end() && *existing->second == account.email) {
        return true;
    }
    for (auto it = hashed_.begin(); it != hashed_.end();) {
        it = (*it->second == account.email) ? hashed_.erase(it) : std::next(it);
    }
    hashed_[digest] = std::make_shared<const std::string>(account.email);
    return true;
}

bool AnyTlsInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    bool removed = false;
    for (auto it = hashed_.begin(); it != hashed_.end();) {
        if (*it->second == email) {
            it = hashed_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

bool AnyTlsInbound::is_current_user(const std::array<uint8_t, 32>& hash,
                                    const std::shared_ptr<const std::string>& account) {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    auto it = hashed_.find(hash);
    return it != hashed_.end() && it->second == account;
}

bool AnyTlsInbound::listen(const std::string& address, uint16_t port,
                           const std::string& cert_pem, const std::string& key_pem) {
    if (listen_fd_ >= 0 || ctx_ != nullptr || shadow_config_.has_value()) return false;

    ctx_ = SSL_CTX_new(TLS_server_method());
    if (!ctx_) return false;
    SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);

    BIO* cert_bio = ::BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    X509* certificate = cert_bio ? PEM_read_bio_X509(cert_bio, nullptr, nullptr, nullptr) : nullptr;
    if (cert_bio) ::BIO_free(cert_bio);
    if (!certificate || SSL_CTX_use_certificate(ctx_, certificate) != 1) {
        if (certificate) X509_free(certificate);
        ERR_clear_error();
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }
    X509_free(certificate);

    // Load any intermediate chain certificates following the leaf PEM block.
    {
        BIO* chain_bio = ::BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
        if (chain_bio) {
            X509* first = PEM_read_bio_X509(chain_bio, nullptr, nullptr, nullptr);
            if (first) X509_free(first);
            for (;;) {
                X509* extra = PEM_read_bio_X509(chain_bio, nullptr, nullptr, nullptr);
                if (!extra) break;
                if (SSL_CTX_add0_chain_cert(ctx_, extra) != 1) {
                    X509_free(extra);
                    break;
                }
            }
            ERR_clear_error();
            ::BIO_free(chain_bio);
        }
    }

    BIO* key_bio = ::BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    EVP_PKEY* key = key_bio ? PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr) : nullptr;
    if (key_bio) ::BIO_free(key_bio);
    if (!key || SSL_CTX_use_PrivateKey(ctx_, key) != 1) {
        if (key) EVP_PKEY_free(key);
        ERR_clear_error();
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }
    EVP_PKEY_free(key);

    if (SSL_CTX_check_private_key(ctx_) != 1) {
        ERR_clear_error();
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }

    listen_fd_ = bind_tcp_listener(address, port);
    if (listen_fd_ < 0) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }

    accept_thread_ = std::thread([this]() { serve(); });
    return true;
}

bool AnyTlsInbound::listen_shadowtls(const std::string& address, uint16_t port,
                                     const ShadowTlsServerConfig& shadow) {
    if (listen_fd_ >= 0 || ctx_ != nullptr || shadow_config_.has_value()) return false;
    if (shadow.version < 1 || shadow.version > 3) return false;
    if (shadow.handshake_host.empty() || shadow.handshake_port == 0) return false;

    std::vector<std::string> pws;
    if (!shadow.password.empty()) {
        pws.push_back(shadow.password);
    }
    for (const auto& p : shadow.passwords) {
        if (!p.empty() && std::find(pws.begin(), pws.end(), p) == pws.end()) {
            pws.push_back(p);
        }
    }
    if ((shadow.version == 2 || shadow.version == 3) && pws.empty()) {
        return false;
    }

    listen_fd_ = bind_tcp_listener(address, port);
    if (listen_fd_ < 0) return false;

    shadow_config_ = shadow;
    shadow_passwords_ = std::move(pws);
    accept_thread_ = std::thread([this]() { serve(); });
    return true;
}

void AnyTlsInbound::track_connection(int fd) {
    std::lock_guard<std::mutex> lock(conn_mutex_);
    active_fds_.insert(fd);
    ++active_workers_;
}

void AnyTlsInbound::untrack_connection(int fd) {
    {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        active_fds_.erase(fd);
        if (active_workers_ > 0) --active_workers_;
    }
    conn_cv_.notify_all();
}

void AnyTlsInbound::serve() {
    while (!stopping_.load(std::memory_order_acquire)) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load(std::memory_order_acquire)) break;
            continue;
        }
        if (stopping_.load(std::memory_order_acquire)) {
            ::close(fd);
            break;
        }
        track_connection(fd);
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
}

void AnyTlsInbound::handle_connection(int fd) {
    if (shadow_config_.has_value()) {
        handle_shadowtls_connection(fd);
    } else {
        handle_tls_connection(fd);
    }
}

void AnyTlsInbound::handle_tls_connection(int fd) {
    auto transport = TlsTransport::accept_server(fd, ctx_);
    if (!transport) {
        untrack_connection(fd);
        ::close(fd);
        return;
    }

    std::shared_ptr<const std::string> account;
    std::array<uint8_t, 32> user_hash{};
    if (authenticate(*transport, account, user_hash)) {
        transport->clear_read_timeout();
        session_loop(transport, account, user_hash);
    }

    transport->close();
    untrack_connection(fd);
}

void AnyTlsInbound::handle_shadowtls_connection(int fd) {
    auto dns = outbound_.dns();
    auto has_prefix = [this](const uint8_t* prefix, size_t len) -> bool {
        if (len > 32) return false;
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        for (const auto& [digest, _] : hashed_) {
            if (std::memcmp(digest.data(), prefix, len) == 0) return true;
        }
        return false;
    };

    auto transport = accept_shadowtls_server(fd, *shadow_config_, shadow_passwords_, dns.get(),
                                             has_prefix);
    if (!transport) {
        untrack_connection(fd);
        ::close(fd);
        return;
    }

    std::shared_ptr<const std::string> account;
    std::array<uint8_t, 32> user_hash{};
    if (authenticate(*transport, account, user_hash)) {
        transport->clear_read_timeout();
        session_loop(transport, account, user_hash);
    }

    transport->close();
    untrack_connection(fd);
}

bool AnyTlsInbound::authenticate(TransportIo& transport,
                                 std::shared_ptr<const std::string>& account,
                                 std::array<uint8_t, 32>& user_hash) {
    // Wire format: sha256(password)[32] | BE16(padding0_len) | zero_padding[padding0_len]
    uint8_t header[34]{};
    if (!transport.read_exact(header, sizeof header)) return false;

    std::memcpy(user_hash.data(), header, 32);
    uint16_t padding_len = static_cast<uint16_t>((uint16_t(header[32]) << 8) | header[33]);

    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        auto it = hashed_.find(user_hash);
        if (it == hashed_.end()) return false;
        account = it->second;
    }

    size_t rem_pad = padding_len;
    uint8_t discard[256];
    while (rem_pad > 0) {
        size_t step = std::min(rem_pad, sizeof discard);
        if (!transport.read_exact(discard, step)) return false;
        rem_pad -= step;
    }
    return true;
}

void AnyTlsInbound::session_loop(std::shared_ptr<TransportIo> transport,
                                 std::shared_ptr<const std::string> account,
                                 const std::array<uint8_t, 32>& user_hash) {
    struct SessionTable {
        std::mutex mutex;
        std::unordered_map<uint32_t, std::shared_ptr<ServerStreamEntry>> streams;
    };
    auto table = std::make_shared<SessionTable>();

    bool settings_seen = false;
    uint8_t peer_version = 0;

    auto close_and_retire_stream = [&](uint32_t sid,
                                       const std::shared_ptr<ServerStreamEntry>& entry,
                                       bool send_fin) {
        bool removed = false;
        {
            std::lock_guard<std::mutex> lock(table->mutex);
            auto it = table->streams.find(sid);
            if (it != table->streams.end() && it->second == entry) {
                table->streams.erase(it);
                removed = true;
            }
        }
        entry->close_from_peer();
        if (removed && send_fin) {
            transport->send_frame(CmdFin, sid, nullptr, 0);
        }
    };

    auto spawn_udp_leg = [&](const std::shared_ptr<ServerStreamEntry>& entry,
                             const std::string& dst_host, uint16_t dst_port,
                             const uint8_t* payload, size_t payload_len) {
        if (!is_current_user(user_hash, account)) return;
        UdpLegKey key{to_lower_ascii(dst_host), dst_port};
        std::shared_ptr<AnyTlsUdpLegStream> leg;
        bool created = false;
        {
            std::lock_guard<std::mutex> lock(entry->legs_mutex);
            auto it = entry->uot_legs.find(key);
            if (it != entry->uot_legs.end() && !it->second->is_closed()) {
                leg = it->second;
            } else {
                leg = std::make_shared<AnyTlsUdpLegStream>(
                    entry->id, transport, dst_host, dst_port, entry->uot_is_connect);
                entry->uot_legs[key] = leg;
                created = true;
            }
        }
        leg->push_datagram(payload, payload_len);

        if (created) {
            Handoff flow{tag_, *account, Destination{dst_host, dst_port, Transport::Udp}, leg};
            std::thread([this, flow = std::move(flow), entry, key, leg]() mutable {
                outbound_.dispatch_node(std::move(flow), stats_);
                leg->close();
                std::lock_guard<std::mutex> lock(entry->legs_mutex);
                auto it = entry->uot_legs.find(key);
                if (it != entry->uot_legs.end() && it->second == leg) {
                    entry->uot_legs.erase(it);
                }
            }).detach();
        }
    };

    auto feed_stream_bytes = [&](const std::shared_ptr<ServerStreamEntry>& entry,
                                 const uint8_t* chunk, size_t chunk_len) {
        const uint8_t* cur = chunk;
        size_t cur_len = chunk_len;

        while (cur_len > 0 || entry->phase != ServerStreamPhase::TcpData) {
            if (entry->phase == ServerStreamPhase::TcpData) {
                if (cur_len > 0 && entry->tcp_stream) {
                    entry->tcp_stream->push(cur, cur_len);
                }
                return;
            }

            if (entry->phase == ServerStreamPhase::ReadingSocksAddr) {
                const uint8_t* parse_ptr = cur;
                size_t parse_len = cur_len;
                if (!entry->pending_buf.empty()) {
                    if (cur_len > 0) {
                        entry->pending_buf.insert(entry->pending_buf.end(), cur, cur + cur_len);
                        cur = nullptr;
                        cur_len = 0;
                    }
                    parse_ptr = entry->pending_buf.data();
                    parse_len = entry->pending_buf.size();
                } else {
                    cur = nullptr;
                    cur_len = 0;
                }
                if (parse_len == 0) return;

                DecodedTarget decoded;
                auto st = decode_target_addr(parse_ptr, parse_len, AddrFamily::Socks, decoded);
                if (st == DecodeStatus::NeedMore) {
                    if (parse_len > 512) {
                        close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                        return;
                    }
                    if (entry->pending_buf.empty()) {
                        entry->pending_buf.assign(parse_ptr, parse_ptr + parse_len);
                    }
                    return;
                }
                if (st == DecodeStatus::Invalid) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }

                const bool is_uot_v2 = (decoded.host == kUotV2Host);
                const bool is_uot_v1 =
                    (decoded.host == kUotV1Host || decoded.host == kUotV1AltHost);
                if (!is_uot_v2 && !is_uot_v1 && decoded.port == 0) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }

                // Per AnyTLS v2 spec, reply SYNACK immediately once target address parses.
                if (peer_version >= 2) {
                    if (!transport->send_frame(CmdSynAck, entry->id, nullptr, 0)) {
                        return;
                    }
                }

                if (is_uot_v2 || is_uot_v1) {
                    if (entry->pending_buf.empty()) {
                        if (parse_len > decoded.consumed) {
                            entry->pending_buf.assign(parse_ptr + decoded.consumed,
                                                      parse_ptr + parse_len);
                        }
                    } else {
                        entry->pending_buf.erase(
                            entry->pending_buf.begin(),
                            entry->pending_buf.begin() + static_cast<long>(decoded.consumed));
                    }
                    if (is_uot_v2) {
                        entry->phase = ServerStreamPhase::ReadingUotV2Request;
                    } else {
                        entry->phase = ServerStreamPhase::UotPackets;
                        entry->uot_is_connect = false;
                    }
                    if (entry->pending_buf.empty()) return;
                    continue;
                }

                // Regular TCP stream.
                if (!is_current_user(user_hash, account)) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }

                auto tcp_stream = std::make_shared<AnyTlsTcpStream>(entry->id, transport);
                if (parse_len > decoded.consumed) {
                    tcp_stream->push(parse_ptr + decoded.consumed, parse_len - decoded.consumed);
                }
                if (!entry->pending_buf.empty()) {
                    std::vector<uint8_t>().swap(entry->pending_buf);
                }
                entry->tcp_stream = tcp_stream;
                entry->phase = ServerStreamPhase::TcpData;

                Handoff flow{tag_, *account,
                             Destination{decoded.host, decoded.port, Transport::Tcp}, tcp_stream};
                uint32_t sid = entry->id;
                std::thread([this, flow = std::move(flow), table, transport, entry, tcp_stream,
                             sid]() mutable {
                    outbound_.dispatch_node(std::move(flow), stats_);
                    bool send_fin = tcp_stream->close_locally();
                    bool removed = false;
                    {
                        std::lock_guard<std::mutex> lock(table->mutex);
                        auto it = table->streams.find(sid);
                        if (it != table->streams.end() && it->second == entry) {
                            table->streams.erase(it);
                            removed = true;
                        }
                    }
                    if (removed && send_fin) {
                        transport->send_frame(CmdFin, sid, nullptr, 0);
                    }
                }).detach();
                return;
            }

            if (entry->phase == ServerStreamPhase::ReadingUotV2Request) {
                if (cur_len > 0) {
                    entry->pending_buf.insert(entry->pending_buf.end(), cur, cur + cur_len);
                    cur = nullptr;
                    cur_len = 0;
                }
                if (entry->pending_buf.size() < 2) return;

                DecodedTarget req_target;
                auto st = decode_target_addr(entry->pending_buf.data() + 1,
                                             entry->pending_buf.size() - 1, AddrFamily::Socks,
                                             req_target);
                if (st == DecodeStatus::NeedMore) {
                    if (entry->pending_buf.size() > 512) {
                        close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    }
                    return;
                }
                if (st == DecodeStatus::Invalid) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }

                entry->uot_is_connect = (entry->pending_buf[0] != 0);
                if (entry->uot_is_connect && req_target.port == 0) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }
                entry->uot_connect_host = std::move(req_target.host);
                entry->uot_connect_port = req_target.port;

                entry->pending_buf.erase(
                    entry->pending_buf.begin(),
                    entry->pending_buf.begin() + static_cast<long>(1 + req_target.consumed));
                entry->phase = ServerStreamPhase::UotPackets;
                if (entry->pending_buf.empty()) return;
                continue;
            }

            if (entry->phase == ServerStreamPhase::UotPackets) {
                if (cur_len > 0) {
                    entry->pending_buf.insert(entry->pending_buf.end(), cur, cur + cur_len);
                    cur = nullptr;
                    cur_len = 0;
                }

                size_t offset = 0;
                while (offset < entry->pending_buf.size()) {
                    const uint8_t* p = entry->pending_buf.data() + offset;
                    size_t avail = entry->pending_buf.size() - offset;

                    std::string pkt_host;
                    uint16_t pkt_port = 0;
                    size_t addr_len = 0;

                    if (entry->uot_is_connect) {
                        pkt_host = entry->uot_connect_host;
                        pkt_port = entry->uot_connect_port;
                    } else {
                        DecodedTarget dt;
                        auto st = decode_target_addr(p, avail, AddrFamily::Uot, dt);
                        if (st == DecodeStatus::NeedMore) break;
                        if (st == DecodeStatus::Invalid || dt.port == 0) {
                            close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                            return;
                        }
                        pkt_host = std::move(dt.host);
                        pkt_port = dt.port;
                        addr_len = dt.consumed;
                    }

                    if (avail < addr_len + 2) break;
                    size_t dgram_len = (size_t(p[addr_len]) << 8) | size_t(p[addr_len + 1]);
                    if (avail < addr_len + 2 + dgram_len) break;

                    spawn_udp_leg(entry, pkt_host, pkt_port, p + addr_len + 2, dgram_len);
                    offset += addr_len + 2 + dgram_len;
                }

                if (offset > 0) {
                    entry->pending_buf.erase(entry->pending_buf.begin(),
                                             entry->pending_buf.begin() +
                                                 static_cast<long>(offset));
                }
                return;
            }
        }
    };

    std::vector<uint8_t> frame_buf;
    for (;;) {
        FrameHeader frame;
        if (!transport->read_frame_header(frame)) {
            break;
        }
        if (frame.length > 0) {
            if (frame_buf.size() < frame.length) {
                frame_buf.resize(frame.length);
            }
            if (!transport->read_exact(frame_buf.data(), frame.length)) {
                break;
            }
        }

        switch (frame.command) {
            case CmdWaste:
                continue;

            case CmdHeartRequest:
                if (!transport->send_frame(CmdHeartResponse, frame.stream_id, nullptr, 0)) {
                    goto teardown;
                }
                continue;

            case CmdHeartResponse:
                continue;

            case CmdAlert:
                if (frame.length > 0) {
                    goto teardown;
                }
                continue;

            case CmdSettings: {
                settings_seen = true;
                auto kv = parse_string_map(frame_buf.data(), frame.length);
                if (auto md5_it = kv.find("padding-md5"); md5_it != kv.end()) {
                    if (is_hex_md5(md5_it->second) &&
                        to_lower_ascii(md5_it->second) != kDefaultPaddingMd5) {
                        if (!transport->send_frame(
                                CmdUpdatePaddingScheme, 0,
                                reinterpret_cast<const uint8_t*>(kDefaultPaddingScheme.data()),
                                kDefaultPaddingScheme.size())) {
                            goto teardown;
                        }
                    }
                }
                if (auto v_it = kv.find("v"); v_it != kv.end()) {
                    if (auto v = parse_go_int(v_it->second); v.has_value() && *v >= 2) {
                        peer_version = static_cast<uint8_t>(std::min<int64_t>(*v, 255));
                        static constexpr char kServerSettings[] = "v=2";
                        if (!transport->send_frame(
                                CmdServerSettings, 0,
                                reinterpret_cast<const uint8_t*>(kServerSettings),
                                sizeof(kServerSettings) - 1)) {
                            goto teardown;
                        }
                    }
                }
                continue;
            }

            case CmdSyn: {
                if (!settings_seen) {
                    static constexpr char kAlertMsg[] = "client did not send its settings";
                    transport->send_frame(CmdAlert, 0,
                                          reinterpret_cast<const uint8_t*>(kAlertMsg),
                                          sizeof(kAlertMsg) - 1);
                    goto teardown;
                }
                auto entry = std::make_shared<ServerStreamEntry>();
                entry->id = frame.stream_id;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    table->streams.emplace(frame.stream_id, std::move(entry));
                }
                continue;
            }

            case CmdPsh: {
                if (frame.length == 0) continue;
                std::shared_ptr<ServerStreamEntry> entry;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    auto it = table->streams.find(frame.stream_id);
                    if (it == table->streams.end()) continue;
                    entry = it->second;
                }
                feed_stream_bytes(entry, frame_buf.data(), frame.length);
                continue;
            }

            case CmdFin: {
                std::shared_ptr<ServerStreamEntry> entry;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    auto it = table->streams.find(frame.stream_id);
                    if (it != table->streams.end()) {
                        entry = it->second;
                        table->streams.erase(it);
                    }
                }
                if (entry) {
                    entry->close_from_peer();
                }
                continue;
            }

            default:
                continue;
        }
    }

teardown:
    std::vector<std::shared_ptr<ServerStreamEntry>> remaining;
    {
        std::lock_guard<std::mutex> lock(table->mutex);
        for (auto& [id, entry] : table->streams) {
            remaining.push_back(entry);
        }
        table->streams.clear();
    }
    for (auto& entry : remaining) {
        entry->close_from_peer();
    }
}

// ------------------------------------------------------ make_anytls_landing -

LandFn make_anytls_landing(AnyTlsLandingConfig config) {
    auto scheme_cell = std::make_shared<PaddingSchemeCell>();

    return [cfg = std::move(config),
            scheme_cell](const Destination& destination) -> std::shared_ptr<InboundStream> {
        if (cfg.address.empty() || cfg.port == 0 || cfg.password.empty()) {
            return nullptr;
        }
        if (destination.host.empty() || destination.port == 0) {
            return nullptr;
        }
        if (cfg.shadowtls_version > 3) {
            return nullptr;
        }
        if ((cfg.shadowtls_version == 2 || cfg.shadowtls_version == 3) &&
            cfg.shadowtls_password.empty()) {
            return nullptr;
        }

        // Encode target address before dialing so malformed targets fail without network I/O.
        const bool is_udp = (destination.transport == Transport::Udp);
        std::vector<uint8_t> target_payload;
        if (is_udp) {
            if (!encode_target_addr(std::string(kUotV2Host), 0, AddrFamily::Socks,
                                    target_payload)) {
                return nullptr;
            }
            target_payload.push_back(0x01);  // UoT v2 connect mode (isConnect = 1)
            if (!encode_target_addr(destination.host, destination.port, AddrFamily::Socks,
                                    target_payload)) {
                return nullptr;
            }
        } else {
            if (!encode_target_addr(destination.host, destination.port, AddrFamily::Socks,
                                    target_payload)) {
                return nullptr;
            }
        }

        int fd = dial_tcp_host(cfg.address, cfg.port, cfg.dns.get(), kHandshakeTimeoutMs);
        if (fd < 0) return nullptr;

        std::shared_ptr<TransportIo> transport;
        if (cfg.shadowtls_version == 0) {
            transport = TlsTransport::connect_client(fd, cfg);
        } else {
            transport = connect_shadowtls_client(fd, cfg);
        }
        if (!transport) return nullptr;

        auto scheme = scheme_cell->load();

        // Packet 0: sha256(password)[32] | BE16(pad0_len) | zero_padding[pad0_len]
        auto pkt0_sizes = scheme->record_sizes(0);
        uint16_t pad0 = 30;
        if (!pkt0_sizes.empty() && pkt0_sizes[0] >= 0 && pkt0_sizes[0] <= 0xFFFF) {
            pad0 = static_cast<uint16_t>(pkt0_sizes[0]);
        }
        auto pw_hash = sha256_bytes(cfg.password.data(), cfg.password.size());
        std::vector<uint8_t> auth_wire;
        auth_wire.reserve(34 + pad0);
        auth_wire.insert(auth_wire.end(), pw_hash.begin(), pw_hash.end());
        auth_wire.push_back(static_cast<uint8_t>((pad0 >> 8) & 0xFF));
        auth_wire.push_back(static_cast<uint8_t>(pad0 & 0xFF));
        auth_wire.resize(34 + pad0, 0);
        if (!transport->write_all(auth_wire.data(), auth_wire.size())) {
            transport->close();
            return nullptr;
        }

        // Packet 1: cmdSettings(v=2...) + cmdSYN(1) + cmdPSH(1, target_payload)
        std::string settings_text = "v=2\nclient=kerlico/2.0\npadding-md5=" + scheme->md5;
        std::vector<uint8_t> pkt1;
        pkt1.reserve(7 + settings_text.size() + 7 + 7 + target_payload.size());
        append_frame(pkt1, CmdSettings, 0,
                     reinterpret_cast<const uint8_t*>(settings_text.data()), settings_text.size());
        append_frame(pkt1, CmdSyn, 1, nullptr, 0);
        append_frame(pkt1, CmdPsh, 1, target_payload.data(), target_payload.size());

        auto state = std::make_shared<ClientSessionState>();
        state->transport = transport;
        state->scheme_cell = scheme_cell;
        state->is_udp = is_udp;
        state->pkt_counter = 1;
        state->send_padding = (1 < scheme->stop);

        bool pkt1_ok = false;
        if (1 < scheme->stop) {
            pkt1_ok =
                emit_padded_packet(*transport, pkt1.data(), pkt1.size(), scheme->record_sizes(1));
        } else {
            pkt1_ok = transport->write_all(pkt1.data(), pkt1.size());
        }
        if (!pkt1_ok) {
            transport->close();
            return nullptr;
        }

        std::thread([state]() { run_client_reader_loop(state); }).detach();

        // Wait (within handshake timeout) for server v=2 acknowledgement (cmdSYNACK / cmdServerSettings)
        // so wrong AnyTLS/ShadowTLS passwords fail fast before returning an InboundStream.
        {
            std::unique_lock<std::mutex> lock(state->rx_mutex);
            state->rx_cv.wait(lock, [&] {
                return state->synack_seen || state->stream_error || state->session_eof;
            });
            if (state->stream_error || (!state->synack_seen && state->session_eof)) {
                lock.unlock();
                transport->close();
                return nullptr;
            }
        }

        transport->clear_read_timeout();
        return std::make_shared<AnyTlsClientStream>(std::move(state));
    };
}

}  // namespace kerlico
