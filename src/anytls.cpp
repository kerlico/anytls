#include "anytls.hpp"
#include "kerlico/core/socket_tune.hpp"

#include "relay_reactor.hpp"
#include "shadowtls.hpp"
#include "wire.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <unordered_map>

namespace kerlico {

namespace anytls_internal {

struct DigestHash {
    size_t operator()(const std::array<uint8_t, 32>& d) const noexcept {
        uint64_t h = 0;
        std::memcpy(&h, d.data(), sizeof h);
        return static_cast<size_t>(h ^ (h >> 32));
    }
};

struct AccountMap {
    FlatHashMap<std::array<uint8_t, 32>, std::shared_ptr<const std::string>, DigestHash> map;
};

struct InboundWorkerState {
    size_t active_connections{0};
    size_t active_substream_workers{0};
    size_t idle_workers{0};
    uint64_t next_worker_id{0};
    std::condition_variable cv;
    std::vector<std::function<void()>> queue;
    FlatHashMap<uint64_t, CompactThread> live;
    std::vector<CompactThread> retired;
};

}  // namespace anytls_internal

namespace {

using namespace anytls_internal;

constexpr size_t kStreamRxLimit = 4 << 20;     // 4 MiB per TCP stream
constexpr size_t kUdpLegRxLimit = 256 << 10;   // 256 KiB per UDP destination leg
constexpr size_t kMaxStreamsPerSession = 64;
constexpr size_t kMaxServerStreamsPerSession = 256;
constexpr size_t kMaxUdpLegsPerStream = 128;
constexpr size_t kMaxActiveConnections = 256;
constexpr size_t kMaxSubstreamWorkers = 512;
constexpr size_t kMaxIdleInboundWorkers = 32;
constexpr size_t kMaxIdlePooledSessions = 8;
constexpr auto kClientPoolIdleTimeout = std::chrono::seconds(60);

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
        return buf_[(head_ + offset) % buf_.capacity()];
    }

    size_t push_up_to(const uint8_t* data, size_t len) {
        size_t take = std::min(len, max_cap_ - size_);
        if (take == 0) return 0;
        if (size_ + take > buf_.capacity()) {
            grow(size_ + take);
        }
        const size_t cap = buf_.capacity();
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
        const size_t cap = buf_.capacity();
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
            head_ = (head_ + n) % buf_.capacity();
            size_ -= n;
        }
    }

    void clear_and_release() {
        buf_.release();
        head_ = 0;
        size_ = 0;
    }

private:
    void grow(size_t min_cap) {
        const size_t old_cap = buf_.capacity();
        size_t new_cap = (old_cap == 0) ? 4096 : old_cap;
        while (new_cap < min_cap && new_cap < max_cap_) {
            new_cap = std::min(max_cap_, new_cap * 2);
        }
        AlignedRawBuf next(new_cap);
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
    AlignedRawBuf buf_;
    size_t head_{0};
    size_t size_{0};
};

int anytls_send_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

struct ServerStreamEntry;

struct AnyTlsSessionTable {
    std::mutex mutex;
    bool closing{false};
    FlatHashMap<uint32_t, std::shared_ptr<ServerStreamEntry>> streams;
    uint32_t mru_id{0};
    std::shared_ptr<ServerStreamEntry> mru_entry;

    std::shared_ptr<ServerStreamEntry> find_locked(uint32_t sid) noexcept {
        if (mru_entry && mru_id == sid) return mru_entry;
        auto* p = streams.find(sid);
        if (!p) return nullptr;
        mru_id = sid;
        mru_entry = *p;
        return *p;
    }

    bool try_insert_locked(uint32_t sid, std::shared_ptr<ServerStreamEntry> entry) {
        auto [ptr, inserted] = streams.try_emplace(sid, std::move(entry));
        if (!inserted) return false;
        mru_id = sid;
        mru_entry = *ptr;
        return true;
    }

    bool erase_locked(uint32_t sid) noexcept {
        if (mru_entry && mru_id == sid) mru_entry.reset();
        return streams.erase(sid);
    }

    bool erase_if_same_locked(uint32_t sid, const std::shared_ptr<ServerStreamEntry>& entry) noexcept {
        auto* p = streams.find(sid);
        if (!p || *p != entry) return false;
        if (mru_entry && mru_id == sid) mru_entry.reset();
        streams.erase(sid);
        return true;
    }

    void clear_locked() noexcept {
        mru_entry.reset();
        streams.clear();
    }
};

void erase_stream_if_same(const std::weak_ptr<AnyTlsSessionTable>& weak_table,
                          const std::weak_ptr<ServerStreamEntry>& weak_entry, uint32_t sid) {
    auto tbl = weak_table.lock();
    auto entry = weak_entry.lock();
    if (!tbl || !entry) return;
    std::lock_guard<std::mutex> lock(tbl->mutex);
    tbl->erase_if_same_locked(sid, entry);
}

void erase_udp_leg_if_same(const std::weak_ptr<ServerStreamEntry>& weak_entry,
                           const std::string& host_lower, uint16_t port,
                           const void* leg_ptr);

// ------------------------- Server-side TCP Stream ---------------------------

class AnyTlsTcpStream final : public InboundStream,
                              public AnyTlsRelayReactor::Flow,
                              public std::enable_shared_from_this<AnyTlsTcpStream> {
public:
    AnyTlsTcpStream(uint32_t stream_id, std::shared_ptr<TransportIo> transport,
                    std::shared_ptr<AnyTlsRelayReactor> reactor,
                    std::weak_ptr<AnyTlsSessionTable> table,
                    std::weak_ptr<ServerStreamEntry> entry,
                    bool expect_synack = false)
        : stream_id_(stream_id),
          transport_(std::move(transport)),
          reactor_(std::move(reactor)),
          table_(std::move(table)),
          entry_(std::move(entry)),
          expect_synack_(expect_synack) {}

    bool is_adopted() const noexcept { return adopted_.load(std::memory_order_acquire); }

    bool try_adopt_native_tcp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_uplink = nullptr,
                                 size_t initial_uplink_len = 0) override {
        if (target_fd < 0 || !reactor_) return false;
        auto tbl = table_.lock();
        auto entry = entry_.lock();
        if (!tbl || !entry) return false;

        // Pre-initialize the shard before mutating socket flags or sending bytes.
        AnyTlsRelayReactor::Shard* shard = nullptr;
        try {
            shard = &reactor_->shard(tbl.get());
        } catch (...) {
            return false;
        }

        // Lock hierarchy: tbl->mutex -> mutex_ -> Shard::mu_.
        // Keeping tbl->mutex across shard->add guarantees teardown's
        // close_owner_sync sees every adopted stream without a race.
        bool send_fin_after = false;
        bool adopted_dead = false;
        {
            std::lock_guard<std::mutex> tlock(tbl->mutex);
            if (tbl->closing) return false;
            auto current = tbl->find_locked(stream_id_);
            if (current != entry) return false;

            const int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
            if (orig_flags < 0) return false;

            std::lock_guard<std::mutex> slock(mutex_);
            if (local_closed_ || adopted_.load(std::memory_order_relaxed)) return false;

            if (::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) return false;

            bool any_sent = false;
            size_t total_sent = 0;
            bool hard_err = false;
            auto send_nb = [&](const uint8_t* data, size_t len) -> size_t {
                size_t sent = 0;
                while (sent < len) {
                    ssize_t n = ::send(target_fd, data + sent, len - sent,
                                       anytls_send_flags() | MSG_DONTWAIT);
                    if (n > 0) {
                        sent += static_cast<size_t>(n);
                        total_sent += static_cast<size_t>(n);
                        any_sent = true;
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    hard_err = true;
                    break;
                }
                return sent;
            };

            size_t init_sent = 0;
            if (initial_uplink && initial_uplink_len > 0) {
                init_sent = send_nb(initial_uplink, initial_uplink_len);
                if (hard_err && !any_sent) {
                    ::fcntl(target_fd, F_SETFL, orig_flags);
                    return false;
                }
                if (init_sent < initial_uplink_len && !hard_err) {
                    uplink_spill_.append(initial_uplink + init_sent,
                                         initial_uplink_len - init_sent);
                }
            }

            if (!hard_err && !ring_.empty()) {
                uint8_t tmp[16384];
                if (uplink_spill_.empty()) {
                    while (!ring_.empty() && !hard_err) {
                        const size_t n = ring_.pop(tmp, sizeof tmp);
                        const size_t sent = send_nb(tmp, n);
                        if (sent < n && !hard_err) {
                            uplink_spill_.append(tmp + sent, n - sent);
                            break;
                        }
                    }
                }
                while (!hard_err && !ring_.empty()) {
                    const size_t n = ring_.pop(tmp, sizeof tmp);
                    uplink_spill_.append(tmp, n);
                }
            }

            counters_.handles = counters;
            if (total_sent > 0) {
                counters_.add_up(total_sent);
            }
            ring_.clear_and_release();

            if (hard_err) {
                // At least one byte was sent; claim ownership and close without replay.
                uplink_spill_.clear();
                ::close(target_fd);
                target_fd_ = -1;
                downlink_eof_ = true;
                adopted_.store(true, std::memory_order_release);
                if (!fin_sent_) {
                    fin_sent_ = true;
                    send_fin_after = true;
                }
                adopted_dead = true;
                tbl->erase_if_same_locked(stream_id_, entry);
            } else {
                if (remote_eof_ && uplink_spill_.empty()) {
                    ::shutdown(target_fd, SHUT_WR);
                    shut_wr_sent_ = true;
                }
                target_fd_ = target_fd;
                shard_ = shard;
                idle_timeout_sec_ = (idle_timeout_sec > 0) ? idle_timeout_sec : 300;
                last_io_sec_.store(AnyTlsRelayReactor::now_sec(), std::memory_order_relaxed);
                const bool want_write = !uplink_spill_.empty();
                try {
                    reg_id_ = shard->add(tbl.get(), target_fd_, shared_from_this(), want_write);
                    adopted_.store(true, std::memory_order_release);
                } catch (...) {
                    uplink_spill_.clear();
                    ::close(target_fd);
                    target_fd_ = -1;
                    downlink_eof_ = true;
                    adopted_.store(true, std::memory_order_release);
                    if (!fin_sent_) {
                        fin_sent_ = true;
                        send_fin_after = true;
                    }
                    adopted_dead = true;
                    tbl->erase_if_same_locked(stream_id_, entry);
                }
            }
        }
        if (adopted_dead && send_fin_after) {
            transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
        }
        return true;
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        data_cv_.wait(lock, [&] { return !ring_.empty() || remote_eof_ || local_closed_; });
        if (local_closed_ || ring_.empty()) {
            if (ring_.empty()) ring_.clear_and_release();
            return 0;
        }

        size_t copied = ring_.pop(buffer, capacity);
        if (ring_.empty() && remote_eof_) {
            ring_.clear_and_release();
        }
        return copied;
    }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(mutex_);
        auto ready = [&] { return !ring_.empty() || remote_eof_ || local_closed_; };
        if (!ready()) {
            if (timeout_ms <= 0) return -1;
            if (!data_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
                return -1;
            }
        }
        if (local_closed_ || ring_.empty()) {
            if (ring_.empty()) ring_.clear_and_release();
            return 0;
        }

        size_t copied = ring_.pop(buffer, capacity);
        if (ring_.empty() && remote_eof_) {
            ring_.clear_and_release();
        }
        return static_cast<int64_t>(copied);
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || down_closed_) return 0;
        }
        if (!transport_->send_psh_data(stream_id_, data, length)) {
            close_from_peer();
            return 0;
        }
        return length;
    }

    void close_write() override {
        bool should_send_fin = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            down_closed_ = true;
            if (!local_closed_ && !fin_sent_) {
                fin_sent_ = true;
                should_send_fin = true;
            }
        }
        if (should_send_fin) {
            transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
        }
    }

    void abort() override {
        const bool should_send_fin = close_locally();
        erase_stream_if_same(table_, entry_, stream_id_);
        if (should_send_fin) {
            transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
        }
    }

    void report_connect(bool ok) override {
        if (!expect_synack_) return;
        if (synack_sent_.exchange(true, std::memory_order_acq_rel)) return;
        if (ok) {
            transport_->send_frame(CmdSynAck, stream_id_, nullptr, 0);
        } else {
            static constexpr char kErrMsg[] = "dial failed";
            transport_->send_frame(CmdSynAck, stream_id_,
                                   reinterpret_cast<const uint8_t*>(kErrMsg),
                                   sizeof(kErrMsg) - 1);
            if (close_locally()) {
                transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
            }
        }
    }

    // Non-blocking push so the single Mux session reader thread never stalls
    // behind a slow substream. Returns false if the substream exceeds its
    // hard cap or the adopted socket fails, resetting only this stream.
    bool try_push(const uint8_t* data, size_t len) {
        if (len == 0) return true;
        bool arm_write = false;
        bool notify_cv = false;
        uint64_t reg = 0;
        AnyTlsRelayReactor::Shard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || remote_eof_) return true;
            if (!adopted_.load(std::memory_order_relaxed)) {
                if (len > ring_.free_space()) {
                    return false;
                }
                ring_.push_up_to(data, len);
                notify_cv = true;
            } else {
                if (target_fd_ < 0 || (downlink_eof_ && shut_wr_sent_)) return true;
                if (uplink_spill_.empty()) {
                    size_t sent = 0;
                    while (sent < len) {
                        ssize_t n = ::send(target_fd_, data + sent, len - sent,
                                           anytls_send_flags() | MSG_DONTWAIT);
                        if (n > 0) {
                            sent += static_cast<size_t>(n);
                            counters_.add_up(static_cast<size_t>(n));
                            continue;
                        }
                        if (n < 0 && errno == EINTR) continue;
                        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        ::shutdown(target_fd_, SHUT_RDWR);
                        return false;
                    }
                    if (sent > 0) {
                        last_io_sec_.store(AnyTlsRelayReactor::now_sec(),
                                           std::memory_order_relaxed);
                    }
                    if (sent < len) {
                        const size_t rem = len - sent;
                        if (rem > kStreamRxLimit) return false;
                        uplink_spill_.append(data + sent, rem);
                        arm_write = true;
                        reg = reg_id_;
                        shard = shard_;
                    }
                } else {
                    if (uplink_spill_.size() + len > kStreamRxLimit) return false;
                    uplink_spill_.append(data, len);
                }
            }
        }
        if (arm_write && shard && reg != 0) {
            shard->enable_write(reg);
        }
        if (notify_cv) {
            data_cv_.notify_all();
        }
        return true;
    }

    // Peer sent CmdFin or session ended: remaining queued bytes can still be drained,
    // and we must NOT send a reply CmdFin.
    void close_from_peer() {
        bool notify_cv = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            remote_eof_ = true;
            if (adopted_.load(std::memory_order_relaxed)) {
                if (target_fd_ >= 0 && uplink_spill_.empty() && !shut_wr_sent_) {
                    ::shutdown(target_fd_, SHUT_WR);
                    shut_wr_sent_ = true;
                }
            } else {
                notify_cv = true;
            }
        }
        if (notify_cv) {
            data_cv_.notify_all();
        }
    }

    // Local outbound flow finished or substream overflowed: returns true if we
    // should emit CmdFin to peer.
    bool close_locally() {
        bool should_send_fin = false;
        bool retire_reactor = false;
        uint64_t reg = 0;
        AnyTlsRelayReactor::Shard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!local_closed_) {
                local_closed_ = true;
                if (!fin_sent_) {
                    fin_sent_ = true;
                    should_send_fin = true;
                }
            }
            ring_.clear_and_release();
            uplink_spill_.clear();
            if (adopted_.load(std::memory_order_relaxed) && target_fd_ >= 0 && shard_ &&
                reg_id_ != 0) {
                ::shutdown(target_fd_, SHUT_RDWR);
                retire_reactor = true;
                reg = reg_id_;
                shard = shard_;
            }
        }
        data_cv_.notify_all();
        if (retire_reactor) {
            shard->update_interest(reg, AnyTlsRelayReactor::kRetire);
        }
        return should_send_fin;
    }

    // AnyTlsRelayReactor::Flow (runs strictly on the pinned shard thread).
    int on_event(int events, int64_t available, int64_t now_sec,
                 AlignedRawBuf& scratch, AnyTlsRelayReactor::CorkList& dirty) override {
        (void)scratch;
        using R = AnyTlsRelayReactor;
        int fd = -1;
        bool flush_err = false;
        bool emit_fin_now = false;
        bool read_now = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (local_closed_ || target_fd_ < 0) return R::kRetire;
            fd = target_fd_;

            if ((events & R::kEvWrite) && !uplink_spill_.empty()) {
                struct iovec iov[2];
                while (!uplink_spill_.empty()) {
                    const int niov = uplink_spill_.readable_iov(iov);
                    if (niov == 0) break;
                    msghdr msg{};
                    msg.msg_iov = iov;
                    msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(niov);
                    ssize_t n = ::sendmsg(fd, &msg, anytls_send_flags() | MSG_DONTWAIT);
                    if (n > 0) {
                        uplink_spill_.consume(static_cast<size_t>(n));
                        counters_.add_up(static_cast<size_t>(n));
                        last_io_sec_.store(now_sec, std::memory_order_relaxed);
                        continue;
                    }
                    if (n < 0 && errno == EINTR) continue;
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    flush_err = true;
                    break;
                }
            }
            if (flush_err) {
                downlink_eof_ = true;
                uplink_spill_.clear();
                if (!fin_sent_) {
                    fin_sent_ = true;
                    emit_fin_now = true;
                }
            } else if (uplink_spill_.empty() && remote_eof_ && !shut_wr_sent_) {
                ::shutdown(fd, SHUT_WR);
                shut_wr_sent_ = true;
            }
            read_now = !downlink_eof_ && ((events & (R::kEvRead | R::kEvErr)) != 0);
        }

        if (read_now) {
            int64_t avail = (events & R::kEvRead) ? available : -1;
            bool got_eof = false;
            bool cork_failed = false;
            size_t total = 0;
            while (total < 65536) {
                size_t got = 0;
                bool added_dirty = false;
                if (!transport_->cork_recv_tcp(stream_id_, fd, avail, got, got_eof,
                                               added_dirty)) {
                    transport_->close();
                    cork_failed = true;
                    break;
                }
                if (added_dirty) {
                    R::mark_cork_dirty(dirty, transport_);
                }
                if (got > 0) {
                    total += got;
                    counters_.add_down(got);
                    last_io_sec_.store(now_sec, std::memory_order_relaxed);
                }
                if (got_eof || got == 0) break;
                if (avail >= 0 && avail <= 0) break;
            }
            if (cork_failed) {
                std::lock_guard<std::mutex> lock(mutex_);
                downlink_eof_ = true;
                return R::kRetire;
            }
            if (got_eof) {
                std::lock_guard<std::mutex> lock(mutex_);
                downlink_eof_ = true;
                if (!fin_sent_) {
                    fin_sent_ = true;
                    emit_fin_now = true;
                }
            }
        }

        if (emit_fin_now) {
            erase_stream_if_same(table_, entry_, stream_id_);
            transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
        }

        std::lock_guard<std::mutex> lock(mutex_);
        const bool want_read = !downlink_eof_;
        const bool want_write = !uplink_spill_.empty();
        if (local_closed_ || (!want_read && !want_write)) return R::kRetire;
        return (want_read ? R::kEvRead : 0) | (want_write ? R::kEvWrite : 0);
    }

    bool expired(int64_t now_sec) const override {
        return (now_sec - last_io_sec_.load(std::memory_order_relaxed)) >= idle_timeout_sec_;
    }

    void retire(bool send_fin) override {
        int fd = -1;
        bool emit_fin = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            fd = target_fd_;
            target_fd_ = -1;
            uplink_spill_.clear();
            uplink_spill_.trim_if_empty(0);
            if (send_fin && !fin_sent_) {
                fin_sent_ = true;
                emit_fin = true;
            }
        }
        if (fd >= 0) ::close(fd);
        erase_stream_if_same(table_, entry_, stream_id_);
        if (emit_fin) {
            transport_->send_frame(CmdFin, stream_id_, nullptr, 0);
        }
    }

private:
    uint32_t stream_id_;
    std::shared_ptr<TransportIo> transport_;
    std::shared_ptr<AnyTlsRelayReactor> reactor_;
    std::weak_ptr<AnyTlsSessionTable> table_;
    std::weak_ptr<ServerStreamEntry> entry_;
    bool expect_synack_{false};
    std::atomic<bool> synack_sent_{false};
    std::atomic<bool> adopted_{false};
    std::atomic<int64_t> last_io_sec_{AnyTlsRelayReactor::now_sec()};
    int idle_timeout_sec_{300};
    AnyTlsTrafficCounters counters_;
    AnyTlsRelayReactor::Shard* shard_{nullptr};
    uint64_t reg_id_{0};
    int target_fd_{-1};
    std::mutex mutex_;
    std::condition_variable data_cv_;
    BoundedByteRing ring_{kStreamRxLimit};
    ContiguousByteRing uplink_spill_;
    bool remote_eof_{false};
    bool local_closed_{false};
    bool down_closed_{false};
    bool downlink_eof_{false};
    bool shut_wr_sent_{false};
    bool fin_sent_{false};
};

// ------------------------- Server-side UoT UDP Leg --------------------------

class AnyTlsUdpLegStream final : public InboundStream,
                                 public AnyTlsRelayReactor::Flow,
                                 public std::enable_shared_from_this<AnyTlsUdpLegStream> {
public:
    AnyTlsUdpLegStream(uint32_t stream_id, std::shared_ptr<TransportIo> transport,
                       std::shared_ptr<AnyTlsRelayReactor> reactor,
                       std::weak_ptr<AnyTlsSessionTable> table,
                       std::weak_ptr<ServerStreamEntry> entry,
                       std::string target_host, std::string host_lower,
                       uint16_t target_port, bool is_connect)
        : stream_id_(stream_id),
          transport_(std::move(transport)),
          reactor_(std::move(reactor)),
          table_(std::move(table)),
          entry_(std::move(entry)),
          host_lower_(std::move(host_lower)),
          target_port_(target_port),
          is_connect_(is_connect) {
        if (!is_connect_) {
            addr_valid_ = encode_target_addr(target_host, target_port, AddrFamily::Uot,
                                             encoded_addr_);
        }
    }

    bool is_adopted() const noexcept { return adopted_.load(std::memory_order_acquire); }

    bool try_adopt_native_udp_fd(int target_fd, const TrafficCounters& counters,
                                 int idle_timeout_sec,
                                 const uint8_t* initial_datagram = nullptr,
                                 size_t initial_datagram_len = 0) override {
        if (target_fd < 0 || !addr_valid_ || !reactor_) return false;
        auto tbl = table_.lock();
        auto entry = entry_.lock();
        if (!tbl || !entry) return false;

        AnyTlsRelayReactor::Shard* shard = nullptr;
        try {
            shard = &reactor_->shard(tbl.get());
        } catch (...) {
            return false;
        }

        // Lock hierarchy: tbl->mutex -> mutex_ -> Shard::mu_.
        std::lock_guard<std::mutex> tlock(tbl->mutex);
        if (tbl->closing) return false;
        if (tbl->find_locked(stream_id_) != entry) return false;

        const int orig_flags = ::fcntl(target_fd, F_GETFL, 0);
        if (orig_flags < 0) return false;

        std::lock_guard<std::mutex> slock(mutex_);
        if (closed_ || adopted_.load(std::memory_order_relaxed)) return false;

        if (::fcntl(target_fd, F_SETFL, orig_flags | O_NONBLOCK) != 0) return false;
        int buf_sz = 1 << 20;
        ::setsockopt(target_fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof buf_sz);
        ::setsockopt(target_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof buf_sz);

        counters_.handles = counters;
        bool any_sent = false;
        bool hard_err = false;
        auto send_dgram = [&](const uint8_t* data, size_t len) {
            if (len == 0) return;
            ssize_t n;
            do {
                n = ::send(target_fd, data, len, anytls_send_flags() | MSG_DONTWAIT);
            } while (n < 0 && errno == EINTR);
            if (n > 0) {
                any_sent = true;
                counters_.add_up(static_cast<size_t>(n));
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                hard_err = true;
            }
        };

        if (initial_datagram && initial_datagram_len > 0) {
            send_dgram(initial_datagram, initial_datagram_len);
            if (hard_err && !any_sent) {
                ::fcntl(target_fd, F_SETFL, orig_flags);
                return false;
            }
        }
        while (!hard_err && !datagrams_.empty()) {
            const auto& pkt = datagrams_.front();
            send_dgram(pkt.data(), pkt.size());
            datagrams_.pop_front();
        }
        std::deque<std::vector<uint8_t>>().swap(datagrams_);
        queued_bytes_ = 0;

        idle_timeout_sec_ = (idle_timeout_sec > 0) ? idle_timeout_sec : 300;
        last_io_sec_.store(AnyTlsRelayReactor::now_sec(), std::memory_order_relaxed);
        shard_ = shard;
        adopted_fd_.store(target_fd, std::memory_order_seq_cst);
        try {
            reg_id_ = shard->add(tbl.get(), target_fd, shared_from_this(), false);
            adopted_.store(true, std::memory_order_release);
        } catch (...) {
            adopted_fd_.store(-1, std::memory_order_seq_cst);
            ::close(target_fd);
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            adopted_.store(true, std::memory_order_release);
        }
        return true;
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
        if (adopted_.load(std::memory_order_acquire)) {
            active_senders_.fetch_add(1, std::memory_order_seq_cst);
            const int fd = adopted_fd_.load(std::memory_order_seq_cst);
            if (fd >= 0) {
                ssize_t n;
                do {
                    n = ::send(fd, data, len, anytls_send_flags() | MSG_DONTWAIT);
                } while (n < 0 && errno == EINTR);
                if (n > 0) {
                    counters_.add_up(static_cast<size_t>(n));
                    last_io_sec_.store(AnyTlsRelayReactor::now_sec(),
                                       std::memory_order_relaxed);
                }
            }
            active_senders_.fetch_sub(1, std::memory_order_seq_cst);
            return;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            if (adopted_.load(std::memory_order_relaxed)) {
                // Adopted concurrently before we acquired mutex_.
                active_senders_.fetch_add(1, std::memory_order_seq_cst);
                const int fd = adopted_fd_.load(std::memory_order_seq_cst);
                if (fd >= 0) {
                    ssize_t n;
                    do {
                        n = ::send(fd, data, len, anytls_send_flags() | MSG_DONTWAIT);
                    } while (n < 0 && errno == EINTR);
                    if (n > 0) {
                        counters_.add_up(static_cast<size_t>(n));
                        last_io_sec_.store(AnyTlsRelayReactor::now_sec(),
                                           std::memory_order_relaxed);
                    }
                }
                active_senders_.fetch_sub(1, std::memory_order_seq_cst);
                return;
            }
            if (queued_bytes_ + len > kUdpLegRxLimit) return;
            datagrams_.emplace_back(data, data + len);
            queued_bytes_ += len;
        }
        cv_.notify_one();
    }

    void close_write() override { close(); }
    void abort() override { close(); }

    void close() {
        bool retire_reactor = false;
        uint64_t reg = 0;
        AnyTlsRelayReactor::Shard* shard = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
            std::deque<std::vector<uint8_t>>().swap(datagrams_);
            queued_bytes_ = 0;
            if (adopted_.load(std::memory_order_relaxed) && shard_ && reg_id_ != 0) {
                retire_reactor = true;
                reg = reg_id_;
                shard = shard_;
            }
        }
        cv_.notify_all();
        if (retire_reactor) {
            shard->update_interest(reg, AnyTlsRelayReactor::kRetire);
        }
    }

    bool is_closed() {
        return closed_flag_.load(std::memory_order_acquire);
    }

    bool is_closed_fast() const noexcept {
        return closed_flag_.load(std::memory_order_acquire);
    }

    int on_event(int events, int64_t available, int64_t now_sec,
                 AlignedRawBuf& scratch, AnyTlsRelayReactor::CorkList& dirty) override {
        using R = AnyTlsRelayReactor;
        const int fd = adopted_fd_.load(std::memory_order_relaxed);
        if (fd < 0) return R::kRetire;
        if ((events & (R::kEvRead | R::kEvErr)) == 0) return R::kEvRead;

        int64_t avail = (events & R::kEvRead) ? available : -1;
        for (int drained = 0; drained < 32; ++drained) {
            size_t got = 0;
            bool added_dirty = false;
            if (!transport_->cork_recv_udp(stream_id_, fd, encoded_addr_.data(),
                                           encoded_addr_.size(), avail, scratch, got,
                                           added_dirty)) {
                transport_->close();
                return R::kRetire;
            }
            if (added_dirty) {
                R::mark_cork_dirty(dirty, transport_);
            }
            if (got == 0) break;
            counters_.add_down(got);
            last_io_sec_.store(now_sec, std::memory_order_relaxed);
            if (avail >= 0 && avail <= 0) break;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        return closed_ ? R::kRetire : R::kEvRead;
    }

    bool expired(int64_t now_sec) const override {
        return (now_sec - last_io_sec_.load(std::memory_order_relaxed)) >= idle_timeout_sec_;
    }

    void retire(bool) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            closed_flag_.store(true, std::memory_order_release);
        }
        const int fd = adopted_fd_.exchange(-1, std::memory_order_seq_cst);
        while (active_senders_.load(std::memory_order_seq_cst) != 0) {}
        if (fd >= 0) ::close(fd);
        erase_udp_leg_if_same(entry_, host_lower_, target_port_, this);
    }

private:
    uint32_t stream_id_;
    std::shared_ptr<TransportIo> transport_;
    std::shared_ptr<AnyTlsRelayReactor> reactor_;
    std::weak_ptr<AnyTlsSessionTable> table_;
    std::weak_ptr<ServerStreamEntry> entry_;
    std::string host_lower_;
    uint16_t target_port_{0};
    bool is_connect_;
    bool addr_valid_{true};
    std::vector<uint8_t> encoded_addr_;

    std::atomic<bool> adopted_{false};
    std::atomic<int> adopted_fd_{-1};
    std::atomic<uint32_t> active_senders_{0};
    std::atomic<int64_t> last_io_sec_{AnyTlsRelayReactor::now_sec()};
    int idle_timeout_sec_{300};
    AnyTlsTrafficCounters counters_;
    AnyTlsRelayReactor::Shard* shard_{nullptr};
    uint64_t reg_id_{0};

    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::vector<uint8_t>> datagrams_;
    size_t queued_bytes_{0};
    std::atomic<bool> closed_flag_{false};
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
    bool operator==(const UdpLegKey& other) const noexcept {
        return port == other.port && host_lower == other.host_lower;
    }
};

struct UdpLegKeyHash {
    size_t operator()(const UdpLegKey& k) const noexcept {
        return std::hash<std::string>{}(k.host_lower) ^ (size_t(k.port) * 2654435761u);
    }
};

struct ServerStreamEntry {
    uint32_t id{0};
    ServerStreamPhase phase{ServerStreamPhase::ReadingSocksAddr};
    bool peer_fin{false};
    std::vector<uint8_t> pending_buf;
    std::shared_ptr<AnyTlsTcpStream> tcp_stream;

    // UoT state
    bool uot_is_connect{false};
    std::string uot_connect_host;
    uint16_t uot_connect_port{0};
    std::shared_ptr<AnyTlsUdpLegStream> uot_connect_leg;
    std::mutex legs_mutex;
    FlatHashMap<UdpLegKey, std::shared_ptr<AnyTlsUdpLegStream>, UdpLegKeyHash> uot_legs;
    UdpLegKey leg_mru_key[2];
    std::shared_ptr<AnyTlsUdpLegStream> leg_mru[2];
    size_t leg_mru_next{0};

    void close_from_peer() {
        if (tcp_stream) {
            tcp_stream->close_from_peer();
        }
        close_all_udp_legs();
    }

    void abort_from_session() {
        if (tcp_stream) {
            (void)tcp_stream->close_locally();
        }
        close_all_udp_legs();
    }

    void close_all_udp_legs() {
        std::vector<std::shared_ptr<AnyTlsUdpLegStream>> legs;
        {
            std::lock_guard<std::mutex> lock(legs_mutex);
            uot_legs.for_each([&](const UdpLegKey&, const std::shared_ptr<AnyTlsUdpLegStream>& leg) {
                legs.push_back(leg);
            });
            uot_legs.clear();
            leg_mru[0].reset();
            leg_mru[1].reset();
            uot_connect_leg.reset();
        }
        for (auto& leg : legs) {
            leg->close();
        }
    }
};

void erase_udp_leg_if_same(const std::weak_ptr<ServerStreamEntry>& weak_entry,
                           const std::string& host_lower, uint16_t port,
                           const void* leg_ptr) {
    auto entry = weak_entry.lock();
    if (!entry) return;
    UdpLegKey key{host_lower, port};
    std::lock_guard<std::mutex> lock(entry->legs_mutex);
    auto* found = entry->uot_legs.find(key);
    if (found && found->get() == leg_ptr) {
        entry->uot_legs.erase(key);
        for (auto& slot : entry->leg_mru) {
            if (slot.get() == leg_ptr) slot.reset();
        }
        if (entry->uot_connect_leg.get() == leg_ptr) entry->uot_connect_leg.reset();
    }
}

// ------------------------- Landing Client Session & Pool --------------------

int64_t steady_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

struct ClientStreamState {
    uint32_t stream_id{0};
    bool is_udp{false};

    std::mutex rx_mutex;
    std::condition_variable rx_cv;
    BoundedByteRing rx_ring{kStreamRxLimit};

    bool synack_seen{false};
    bool remote_fin{false};
    bool session_eof{false};
    bool stream_error{false};
    bool local_closed{false};
    bool fin_sent{false};
};

struct PooledClientSession {
    std::shared_ptr<TransportIo> transport;
    std::shared_ptr<PaddingSchemeCell> scheme_cell;

    std::mutex tx_mutex;
    uint32_t pkt_counter{0};
    bool send_padding{true};
    uint32_t next_stream_id{1};
    std::vector<uint8_t> udp_tx_buf;

    std::mutex streams_mutex;
    FlatHashMap<uint32_t, std::shared_ptr<ClientStreamState>> streams;
    uint32_t stream_mru_id{0};
    std::shared_ptr<ClientStreamState> stream_mru;

    std::shared_ptr<ClientStreamState> find_stream_locked(uint32_t sid) noexcept {
        if (stream_mru && stream_mru_id == sid) return stream_mru;
        auto* p = streams.find(sid);
        if (!p) return nullptr;
        stream_mru_id = sid;
        stream_mru = *p;
        return *p;
    }

    void insert_stream_locked(uint32_t sid, std::shared_ptr<ClientStreamState> st) {
        auto& slot = streams.insert_or_assign(sid, std::move(st));
        stream_mru_id = sid;
        stream_mru = slot;
    }

    void erase_stream_locked(uint32_t sid) noexcept {
        if (stream_mru && stream_mru_id == sid) stream_mru.reset();
        streams.erase(sid);
    }

    void erase_stream_if_same_locked(uint32_t sid,
                                     const std::shared_ptr<ClientStreamState>& st) noexcept {
        auto* p = streams.find(sid);
        if (!p || *p != st) return;
        if (stream_mru && stream_mru_id == sid) stream_mru.reset();
        streams.erase(sid);
    }

    std::atomic<uint8_t> peer_version{0};
    std::atomic<bool> server_settings_seen{false};
    std::atomic<bool> dead{false};
    std::atomic<size_t> active_streams{0};
    std::atomic<int64_t> last_used_ms{0};

    bool send_raw_packet_locked(const uint8_t* data, size_t len) {
        if (send_padding) {
            auto scheme = scheme_cell->load();
            uint32_t next_pkt = pkt_counter + 1;
            pkt_counter = next_pkt;
            if (next_pkt < scheme->stop) {
                auto sizes = scheme->record_sizes(next_pkt);
                return emit_padded_packet(*transport, data, len, sizes);
            }
            send_padding = false;
        }
        return transport->write_all(data, len);
    }

    bool send_psh_locked(uint32_t sid, const uint8_t* payload, size_t len) {
        if (send_padding) {
            auto scheme = scheme_cell->load();
            uint32_t next_pkt = pkt_counter + 1;
            pkt_counter = next_pkt;
            if (next_pkt < scheme->stop) {
                std::vector<uint8_t> frames;
                frames.reserve(len + ((len / kMaxFrameData) + 1) * kFrameHeaderSize);
                append_psh_frames(frames, sid, payload, len);
                auto sizes = scheme->record_sizes(next_pkt);
                return emit_padded_packet(*transport, frames.data(), frames.size(), sizes);
            }
            send_padding = false;
        }
        return transport->send_psh_data(sid, payload, len);
    }

    void notify_all_streams_settings() {
        std::vector<std::shared_ptr<ClientStreamState>> snapshot;
        {
            std::lock_guard<std::mutex> lock(streams_mutex);
            snapshot.reserve(streams.size());
            streams.for_each([&](uint32_t, const std::shared_ptr<ClientStreamState>& st) {
                snapshot.push_back(st);
            });
        }
        for (auto& st : snapshot) {
            std::lock_guard<std::mutex> rlock(st->rx_mutex);
            st->rx_cv.notify_all();
        }
    }

    void fail_all_streams(bool as_error) {
        dead.store(true, std::memory_order_release);
        std::vector<std::shared_ptr<ClientStreamState>> snapshot;
        {
            std::lock_guard<std::mutex> lock(streams_mutex);
            snapshot.reserve(streams.size());
            streams.for_each([&](uint32_t, const std::shared_ptr<ClientStreamState>& st) {
                snapshot.push_back(st);
            });
            stream_mru.reset();
            streams.clear();
        }
        for (auto& st : snapshot) {
            {
                std::lock_guard<std::mutex> rlock(st->rx_mutex);
                if (as_error) st->stream_error = true;
                st->session_eof = true;
            }
            st->rx_cv.notify_all();
        }
    }

    std::mutex reader_join_mutex;
    CompactThread reader_thread;

    ~PooledClientSession() { close_and_join(); }

    void close_transport() {
        dead.store(true, std::memory_order_release);
        if (transport) {
            transport->close();
        }
    }

    void close_and_join() {
        close_transport();
        std::lock_guard<std::mutex> lock(reader_join_mutex);
        if (reader_thread.joinable()) {
            reader_thread.join();
        }
    }
};

class AnyTlsClientPool {
public:
    ~AnyTlsClientPool() {
        std::vector<std::shared_ptr<PooledClientSession>> to_close;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            for (auto& s : sessions_) {
                if (s->active_streams.load(std::memory_order_acquire) == 0) {
                    to_close.push_back(s);
                }
            }
            sessions_.clear();
        }
        for (auto& s : to_close) {
            s->close_and_join();
        }
    }

    std::shared_ptr<PooledClientSession> try_acquire() {
        const int64_t now_ms = steady_now_ms();
        const int64_t idle_limit_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(kClientPoolIdleTimeout).count();
        std::shared_ptr<PooledClientSession> chosen;
        std::vector<std::shared_ptr<PooledClientSession>> to_close;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return nullptr;

            size_t idle_kept = 0;
            for (auto it = sessions_.begin(); it != sessions_.end();) {
                auto& s = *it;
                bool is_dead = s->dead.load(std::memory_order_acquire);
                size_t active = s->active_streams.load(std::memory_order_acquire);
                int64_t last_ms = s->last_used_ms.load(std::memory_order_acquire);
                bool expired = (active == 0 && (now_ms - last_ms) > idle_limit_ms);
                if (is_dead || expired) {
                    if (active == 0) to_close.push_back(s);
                    it = sessions_.erase(it);
                    continue;
                }
                if (!chosen && active < kMaxStreamsPerSession) {
                    s->active_streams.fetch_add(1, std::memory_order_acq_rel);
                    s->last_used_ms.store(now_ms, std::memory_order_release);
                    chosen = s;
                    ++it;
                    continue;
                }
                if (active == 0) {
                    if (idle_kept >= kMaxIdlePooledSessions) {
                        to_close.push_back(s);
                        it = sessions_.erase(it);
                        continue;
                    }
                    ++idle_kept;
                }
                ++it;
            }
        }

        for (auto& s : to_close) {
            s->close_and_join();
        }
        return chosen;
    }

    void add_session(const std::shared_ptr<PooledClientSession>& s) {
        bool already_closed = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) {
                already_closed = true;
            } else {
                sessions_.push_back(s);
            }
        }
        if (already_closed && s->active_streams.load(std::memory_order_acquire) == 0) {
            s->close_and_join();
        }
    }

    void remove_session(const std::shared_ptr<PooledClientSession>& s) {
        std::lock_guard<std::mutex> lock(mutex_);
        sessions_.erase(std::remove(sessions_.begin(), sessions_.end(), s), sessions_.end());
    }

    void on_stream_closed(const std::shared_ptr<PooledClientSession>& s) {
        bool should_close = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || s->dead.load(std::memory_order_acquire) ||
                std::find(sessions_.begin(), sessions_.end(), s) == sessions_.end()) {
                should_close = true;
            }
        }
        if (should_close) {
            s->close_and_join();
        }
    }

private:
    std::mutex mutex_;
    std::vector<std::shared_ptr<PooledClientSession>> sessions_;
    bool closed_{false};
};

void run_client_reader_loop(PooledClientSession* session) {
    FrameReader reader;
    FrameHeader hdr;
    const uint8_t* payload;
    while (reader.next(*session->transport, hdr, payload)) {
        switch (hdr.command) {
            case CmdWaste:
                break;

            case CmdSyn:
                // Client immediately closes server-initiated streams with FIN.
                session->transport->send_frame(CmdFin, hdr.stream_id, nullptr, 0);
                break;

            case CmdPsh: {
                if (hdr.length == 0) break;
                std::shared_ptr<ClientStreamState> stream;
                {
                    std::lock_guard<std::mutex> lock(session->streams_mutex);
                    stream = session->find_stream_locked(hdr.stream_id);
                }
                if (!stream) break;
                bool overflowed = false;
                {
                    std::lock_guard<std::mutex> lock(stream->rx_mutex);
                    // AnyTLS v1 servers do not send CmdSynAck; receiving CmdPsh
                    // proves the stream is connected.
                    if (!stream->synack_seen) {
                        stream->synack_seen = true;
                    }
                    if (!stream->local_closed && !stream->remote_fin) {
                        if (hdr.length > stream->rx_ring.free_space()) {
                            overflowed = true;
                            stream->stream_error = true;
                            stream->remote_fin = true;
                            stream->rx_ring.clear_and_release();
                        } else {
                            stream->rx_ring.push_up_to(payload, hdr.length);
                        }
                    }
                }
                stream->rx_cv.notify_all();
                if (overflowed) {
                    {
                        std::lock_guard<std::mutex> lock(session->streams_mutex);
                        session->erase_stream_if_same_locked(hdr.stream_id, stream);
                    }
                    session->transport->send_frame(CmdFin, hdr.stream_id, nullptr, 0);
                }
                break;
            }

            case CmdFin: {
                std::shared_ptr<ClientStreamState> stream;
                {
                    std::lock_guard<std::mutex> lock(session->streams_mutex);
                    stream = session->find_stream_locked(hdr.stream_id);
                    if (stream) session->erase_stream_locked(hdr.stream_id);
                }
                if (stream) {
                    {
                        std::lock_guard<std::mutex> lock(stream->rx_mutex);
                        stream->remote_fin = true;
                    }
                    stream->rx_cv.notify_all();
                }
                break;
            }

            case CmdAlert: {
                if (hdr.length > 0) {
                    session->fail_all_streams(/*as_error=*/true);
                    session->close_transport();
                    return;
                }
                break;
            }

            case CmdUpdatePaddingScheme: {
                if (hdr.length == 0 || !session->scheme_cell->update(payload, hdr.length)) {
                    session->fail_all_streams(/*as_error=*/true);
                    session->close_transport();
                    return;
                }
                break;
            }

            case CmdSynAck: {
                std::shared_ptr<ClientStreamState> stream;
                {
                    std::lock_guard<std::mutex> lock(session->streams_mutex);
                    stream = session->find_stream_locked(hdr.stream_id);
                    if (stream && hdr.length > 0) {
                        session->erase_stream_locked(hdr.stream_id);
                    }
                }
                if (stream) {
                    {
                        std::lock_guard<std::mutex> lock(stream->rx_mutex);
                        stream->synack_seen = true;
                        if (hdr.length > 0) {
                            stream->stream_error = true;
                            stream->remote_fin = true;
                        }
                    }
                    stream->rx_cv.notify_all();
                }
                break;
            }

            case CmdHeartRequest:
                if (!session->transport->send_frame(CmdHeartResponse, hdr.stream_id, nullptr, 0)) {
                    session->fail_all_streams(/*as_error=*/false);
                    session->close_transport();
                    return;
                }
                break;

            case CmdHeartResponse:
                break;

            case CmdServerSettings: {
                if (hdr.length > 0) {
                    auto kv = parse_string_map(payload, hdr.length);
                    if (auto it = kv.find("v"); it != kv.end()) {
                        if (auto v = parse_go_int(it->second); v.has_value() && *v > 0) {
                            session->peer_version.store(
                                static_cast<uint8_t>(std::min<int64_t>(*v, 255)),
                                std::memory_order_release);
                            session->server_settings_seen.store(true, std::memory_order_release);
                            session->notify_all_streams_settings();
                        }
                    }
                }
                break;
            }

            default:
                break;
        }
    }

    session->fail_all_streams(/*as_error=*/false);
    session->close_transport();
}

class AnyTlsClientStream final : public InboundStream {
public:
    AnyTlsClientStream(std::shared_ptr<PooledClientSession> session,
                       std::shared_ptr<ClientStreamState> stream,
                       std::weak_ptr<AnyTlsClientPool> pool)
        : session_(std::move(session)),
          stream_(std::move(stream)),
          pool_(std::move(pool)) {}

    ~AnyTlsClientStream() override {
        bool send_fin = false;
        {
            std::lock_guard<std::mutex> lock(stream_->rx_mutex);
            if (!stream_->local_closed) {
                stream_->local_closed = true;
            }
            if (!stream_->fin_sent && !stream_->session_eof && !stream_->stream_error) {
                stream_->fin_sent = true;
                send_fin = true;
            }
            stream_->rx_ring.clear_and_release();
        }
        stream_->rx_cv.notify_all();

        {
            std::lock_guard<std::mutex> slock(session_->streams_mutex);
            session_->erase_stream_if_same_locked(stream_->stream_id, stream_);
        }

        if (send_fin && !session_->dead.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> tx_lock(session_->tx_mutex);
            session_->transport->send_frame(CmdFin, stream_->stream_id, nullptr, 0);
        }

        session_->last_used_ms.store(steady_now_ms(), std::memory_order_release);
        size_t remaining = session_->active_streams.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (remaining == 0) {
            if (auto pool = pool_.lock()) {
                pool->on_stream_closed(session_);
            } else {
                session_->close_and_join();
            }
        }
    }

    void close_write() override {
        bool send_fin = false;
        bool wake_reader = false;
        {
            std::lock_guard<std::mutex> lock(stream_->rx_mutex);
            if (stream_->is_udp) {
                stream_->local_closed = true;
                stream_->rx_ring.clear_and_release();
                wake_reader = true;
            }
            if (!stream_->fin_sent && !stream_->session_eof && !stream_->stream_error) {
                stream_->fin_sent = true;
                send_fin = true;
            }
        }
        if (wake_reader) {
            stream_->rx_cv.notify_all();
        }
        if (send_fin && !session_->dead.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> tx_lock(session_->tx_mutex);
            session_->transport->send_frame(CmdFin, stream_->stream_id, nullptr, 0);
        }
    }

    void abort() override {
        bool send_fin = false;
        {
            std::lock_guard<std::mutex> lock(stream_->rx_mutex);
            stream_->local_closed = true;
            stream_->rx_ring.clear_and_release();
            if (!stream_->fin_sent && !stream_->session_eof && !stream_->stream_error) {
                stream_->fin_sent = true;
                send_fin = true;
            }
        }
        stream_->rx_cv.notify_all();
        {
            std::lock_guard<std::mutex> slock(session_->streams_mutex);
            session_->erase_stream_if_same_locked(stream_->stream_id, stream_);
        }
        if (send_fin && !session_->dead.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> tx_lock(session_->tx_mutex);
            session_->transport->send_frame(CmdFin, stream_->stream_id, nullptr, 0);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        std::unique_lock<std::mutex> lock(stream_->rx_mutex);

        if (stream_->is_udp) {
            for (;;) {
                if (stream_->local_closed || stream_->stream_error) {
                    stream_->rx_ring.clear_and_release();
                    return 0;
                }
                if (stream_->rx_ring.size() >= 2) {
                    size_t dgram_len = (size_t(stream_->rx_ring.byte_at(0)) << 8) |
                                       size_t(stream_->rx_ring.byte_at(1));
                    if (stream_->rx_ring.size() >= 2 + dgram_len) {
                        stream_->rx_ring.consume(2);
                        size_t copied = std::min(capacity, dgram_len);
                        if (copied > 0) {
                            stream_->rx_ring.pop(buffer, copied);
                        }
                        if (dgram_len > copied) {
                            stream_->rx_ring.consume(dgram_len - copied);
                        }
                        if (stream_->rx_ring.empty() &&
                            (stream_->remote_fin || stream_->session_eof)) {
                            stream_->rx_ring.clear_and_release();
                        }
                        return copied;
                    }
                }
                if (stream_->remote_fin || stream_->session_eof) {
                    stream_->rx_ring.clear_and_release();
                    return 0;
                }
                stream_->rx_cv.wait(lock);
            }
        }

        stream_->rx_cv.wait(lock, [&] {
            return !stream_->rx_ring.empty() || stream_->remote_fin || stream_->session_eof ||
                   stream_->local_closed || stream_->stream_error;
        });
        if (stream_->local_closed || stream_->stream_error || stream_->rx_ring.empty()) {
            if (stream_->rx_ring.empty()) stream_->rx_ring.clear_and_release();
            return 0;
        }

        size_t copied = stream_->rx_ring.pop(buffer, capacity);
        if (stream_->rx_ring.empty() && (stream_->remote_fin || stream_->session_eof)) {
            stream_->rx_ring.clear_and_release();
        }
        return copied;
    }

    size_t write(const uint8_t* data, size_t length) override {
        {
            std::lock_guard<std::mutex> lock(stream_->rx_mutex);
            if (stream_->local_closed || stream_->fin_sent || stream_->session_eof ||
                stream_->stream_error) {
                return 0;
            }
        }
        if (session_->dead.load(std::memory_order_acquire)) return 0;

        if (stream_->is_udp) {
            if (length > 0xFFFF) return 0;
            std::lock_guard<std::mutex> lock(session_->tx_mutex);
            const size_t total = 2 + length;
            if (session_->udp_tx_buf.size() < total) {
                session_->udp_tx_buf.resize(total);
            }
            session_->udp_tx_buf[0] = static_cast<uint8_t>((length >> 8) & 0xFF);
            session_->udp_tx_buf[1] = static_cast<uint8_t>(length & 0xFF);
            if (length > 0 && data != nullptr) {
                std::memcpy(session_->udp_tx_buf.data() + 2, data, length);
            }
            if (!session_->send_psh_locked(stream_->stream_id, session_->udp_tx_buf.data(), total)) {
                return 0;
            }
            return length;
        }

        if (length == 0) return 0;
        std::lock_guard<std::mutex> lock(session_->tx_mutex);
        if (!session_->send_psh_locked(stream_->stream_id, data, length)) return 0;
        return length;
    }

private:
    std::shared_ptr<PooledClientSession> session_;
    std::shared_ptr<ClientStreamState> stream_;
    std::weak_ptr<AnyTlsClientPool> pool_;
};

}  // namespace

// ------------------------------------------------------------ AnyTlsInbound -

AnyTlsInbound::AnyTlsInbound(std::string tag, Outbound& outbound, Stats& stats)
    : tag_(std::move(tag)),
      outbound_(outbound),
      stats_(stats),
      workers_(std::make_unique<anytls_internal::InboundWorkerState>()) {}

AnyTlsInbound::~AnyTlsInbound() {
    stopping_.store(true, std::memory_order_release);
    stop_pipe_.signal();
    if (accept_thread_.joinable()) accept_thread_.join();
    if (listen_fd_ >= 0) ::close(listen_fd_);

    std::vector<CompactThread> to_join;
    {
        std::unique_lock<std::mutex> lock(conn_mutex_);
        for (int fd : active_fds_) ::shutdown(fd, SHUT_RDWR);
        workers_->cv.notify_all();
        conn_cv_.wait(lock, [&] {
            return active_workers_ == 0 && workers_->queue.empty();
        });
        workers_->cv.notify_all();
        workers_->live.for_each([&](uint64_t, CompactThread& th) {
            to_join.push_back(std::move(th));
        });
        workers_->live.clear();
        for (auto& th : workers_->retired) {
            to_join.push_back(std::move(th));
        }
        workers_->retired.clear();
    }
    for (auto& th : to_join) {
        if (th.joinable()) th.join();
    }

    reactor_.reset();
    if (ctx_) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

bool AnyTlsInbound::add_user(const AnyTlsAccount& account) {
    if (account.email.empty() || account.password.empty()) return false;
    auto digest = sha256_bytes(account.password.data(), account.password.size());
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    if (!accounts_) accounts_ = std::make_shared<AccountMap>();
    if (auto* existing = accounts_->map.find(digest);
        existing && **existing == account.email) {
        return true;
    }
    SmallVec<std::array<uint8_t, 32>, 4> stale;
    accounts_->map.for_each([&](const std::array<uint8_t, 32>& k,
                                const std::shared_ptr<const std::string>& v) {
        if (*v == account.email) stale.push_back(k);
    });
    for (const auto& k : stale) accounts_->map.erase(k);
    accounts_->map.insert_or_assign(digest, std::make_shared<const std::string>(account.email));
    accounts_epoch_.fetch_add(1, std::memory_order_acq_rel);
    return true;
}

bool AnyTlsInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    if (!accounts_) return false;
    SmallVec<std::array<uint8_t, 32>, 4> stale;
    accounts_->map.for_each([&](const std::array<uint8_t, 32>& k,
                                const std::shared_ptr<const std::string>& v) {
        if (*v == email) stale.push_back(k);
    });
    if (stale.empty()) return false;
    for (const auto& k : stale) accounts_->map.erase(k);
    accounts_epoch_.fetch_add(1, std::memory_order_acq_rel);
    return true;
}

bool AnyTlsInbound::is_current_user(const std::array<uint8_t, 32>& hash,
                                    const std::shared_ptr<const std::string>& account,
                                    uint64_t& verified_epoch) {
    const uint64_t epoch = accounts_epoch_.load(std::memory_order_acquire);
    if (epoch == verified_epoch) return true;
    std::lock_guard<std::mutex> lock(accounts_mutex_);
    if (!accounts_) return false;
    auto* found = accounts_->map.find(hash);
    if (!found || *found != account) return false;
    verified_epoch = accounts_epoch_.load(std::memory_order_acquire);
    return true;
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

    if (!start_listener(address, port)) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }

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

    shadow_config_ = shadow;
    shadow_passwords_ = std::move(pws);
    if (shadow.version == 3) {
        shadow_replay_cache_ = std::make_unique<anytls_internal::ShadowTlsReplayCache>();
    }
    if (start_listener(address, port)) return true;
    shadow_replay_cache_.reset();
    shadow_config_.reset();
    shadow_passwords_.clear();
    return false;
}

void AnyTlsInbound::worker_loop(uint64_t worker_id) {
    for (;;) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lock(conn_mutex_);
            if (workers_->queue.empty()) {
                if (stopping_.load(std::memory_order_acquire) ||
                    workers_->idle_workers >= kMaxIdleInboundWorkers) {
                    if (auto* th = workers_->live.find(worker_id)) {
                        workers_->retired.push_back(std::move(*th));
                        workers_->live.erase(worker_id);
                    }
                    return;
                }
                ++workers_->idle_workers;
                workers_->cv.wait(lock, [this] {
                    return stopping_.load(std::memory_order_acquire) ||
                           !workers_->queue.empty();
                });
                --workers_->idle_workers;
                if (workers_->queue.empty()) {
                    if (auto* th = workers_->live.find(worker_id)) {
                        workers_->retired.push_back(std::move(*th));
                        workers_->live.erase(worker_id);
                    }
                    return;
                }
            }
            task = std::move(workers_->queue.back());
            workers_->queue.pop_back();
        }
        task();
        task = {};
    }
}

template <typename Fn>
bool AnyTlsInbound::start_worker(int fd, Fn&& task) {
    std::vector<CompactThread> to_reap;
    {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        to_reap.swap(workers_->retired);
    }
    for (auto& th : to_reap) {
        if (th.joinable()) th.join();
    }
    to_reap.clear();

    // Publish the count only after successful launch. A fast worker must
    // reacquire this mutex to retire, even if it exits before spawn returns.
    std::lock_guard<std::mutex> lock(conn_mutex_);
    if (stopping_.load(std::memory_order_acquire)) return false;
    const bool is_conn = (fd >= 0);
    if (is_conn) {
        if (workers_->active_connections >= kMaxActiveConnections) return false;
    } else {
        if (workers_->active_substream_workers >= kMaxSubstreamWorkers) return false;
    }

    uint64_t spawned_id = 0;
    bool pushed_task = false;
    try {
        if (is_conn) active_fds_.insert(fd);
        if (before_start_) before_start_();

        std::function<void()> wrapped = [this, is_conn,
                                         fn = std::forward<Fn>(task)]() mutable {
            {
                auto run = std::move(fn);
                run();
            }
            std::lock_guard<std::mutex> done(conn_mutex_);
            if (is_conn) {
                --workers_->active_connections;
            } else {
                --workers_->active_substream_workers;
            }
            if (--active_workers_ == 0) conn_cv_.notify_all();
        };

        workers_->queue.push_back(std::move(wrapped));
        pushed_task = true;

        if (workers_->queue.size() > workers_->idle_workers) {
            spawned_id = ++workers_->next_worker_id;
            auto [slot, _] = workers_->live.try_emplace(spawned_id);
            *slot = CompactThread([this, spawned_id]() { worker_loop(spawned_id); });
        }
    } catch (...) {
        if (pushed_task && !workers_->queue.empty()) {
            workers_->queue.pop_back();
        }
        if (spawned_id != 0) {
            workers_->live.erase(spawned_id);
        }
        if (is_conn) active_fds_.erase(fd);
        return false;
    }

    if (is_conn) {
        ++workers_->active_connections;
    } else {
        ++workers_->active_substream_workers;
    }
    ++active_workers_;
    workers_->cv.notify_all();
    return true;
}

void AnyTlsInbound::untrack_connection(int fd) {
    // Remove before close, independently of when the worker finishes.
    std::lock_guard<std::mutex> lock(conn_mutex_);
    active_fds_.erase(fd);
}

bool AnyTlsInbound::start_listener(const std::string& address, uint16_t port) {
    int fd = bind_tcp_listener(address, port);
    if (fd < 0) return false;
    if (!prepare_listener(fd) || !stop_pipe_.open()) {
        ::close(fd);
        return false;
    }
    listen_fd_ = fd;
    try {
        if (before_start_) before_start_();
        reactor_ = AnyTlsRelayReactor::acquire();
        accept_thread_ = std::thread([this] { serve(); });
    } catch (...) {
        reactor_.reset();
        ::close(fd);
        listen_fd_ = -1;
        stop_pipe_.reset();
        return false;
    }
    return true;
}

void AnyTlsInbound::serve() {
    while (!stopping_.load(std::memory_order_acquire)) {
        int fd = accept_client(listen_fd_, stop_pipe_);
        if (fd < 0) break;
        if (!start_worker(fd, [this, fd] { handle_connection(fd); })) ::close(fd);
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
    uint64_t verified_epoch = 0;
    if (authenticate(*transport, account, user_hash, verified_epoch)) {
        transport->clear_read_timeout();
        session_loop(transport, account, user_hash, verified_epoch);
    }

    transport->close();
    transport->release_cork_buffer();
    untrack_connection(fd);
}

void AnyTlsInbound::handle_shadowtls_connection(int fd) {
    auto dns = outbound_.dns();
    auto has_prefix = [this](const uint8_t* prefix, size_t len) -> bool {
        if (len > 32) return false;
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (!accounts_) return false;
        bool matched = false;
        accounts_->map.for_each([&](const std::array<uint8_t, 32>& digest,
                                    const std::shared_ptr<const std::string>&) {
            if (!matched && std::memcmp(digest.data(), prefix, len) == 0) matched = true;
        });
        return matched;
    };

    auto transport = accept_shadowtls_server(fd, *shadow_config_, shadow_passwords_, dns.get(),
                                             has_prefix, shadow_replay_cache_.get());
    if (!transport) {
        untrack_connection(fd);
        ::close(fd);
        return;
    }

    std::shared_ptr<const std::string> account;
    std::array<uint8_t, 32> user_hash{};
    uint64_t verified_epoch = 0;
    if (authenticate(*transport, account, user_hash, verified_epoch)) {
        transport->clear_read_timeout();
        session_loop(transport, account, user_hash, verified_epoch);
    }

    transport->close();
    transport->release_cork_buffer();
    untrack_connection(fd);
}

bool AnyTlsInbound::authenticate(TransportIo& transport,
                                 std::shared_ptr<const std::string>& account,
                                 std::array<uint8_t, 32>& user_hash,
                                 uint64_t& verified_epoch) {
    // Wire format: sha256(password)[32] | BE16(padding0_len) | zero_padding[padding0_len]
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeDeadlineMs);
    uint8_t header[34]{};
    if (!transport.read_exact_deadline(header, sizeof header, deadline)) return false;

    std::memcpy(user_hash.data(), header, 32);
    uint16_t padding_len = static_cast<uint16_t>((uint16_t(header[32]) << 8) | header[33]);

    {
        std::lock_guard<std::mutex> lock(accounts_mutex_);
        if (!accounts_) return false;
        auto* found = accounts_->map.find(user_hash);
        if (!found) return false;
        account = *found;
        verified_epoch = accounts_epoch_.load(std::memory_order_acquire);
    }

    size_t rem_pad = padding_len;
    uint8_t discard[256];
    while (rem_pad > 0) {
        size_t step = std::min(rem_pad, sizeof discard);
        if (!transport.read_exact_deadline(discard, step, deadline)) return false;
        rem_pad -= step;
    }
    return true;
}

void AnyTlsInbound::session_loop(std::shared_ptr<TransportIo> transport,
                                 std::shared_ptr<const std::string> account,
                                 const std::array<uint8_t, 32>& user_hash,
                                 uint64_t verified_epoch) {
    auto table = std::make_shared<AnyTlsSessionTable>();

    bool settings_seen = false;
    uint8_t peer_version = 0;

    auto close_and_retire_stream = [&](uint32_t sid,
                                       const std::shared_ptr<ServerStreamEntry>& entry,
                                       bool send_fin, bool discard_buffered = false) {
        bool removed = false;
        {
            std::lock_guard<std::mutex> lock(table->mutex);
            removed = table->erase_if_same_locked(sid, entry);
        }
        if (discard_buffered && entry->tcp_stream) {
            bool local_fin = entry->tcp_stream->close_locally();
            if (removed && send_fin && local_fin) {
                transport->send_frame(CmdFin, sid, nullptr, 0);
            }
            return;
        }
        entry->close_from_peer();
        if (removed && send_fin) {
            transport->send_frame(CmdFin, sid, nullptr, 0);
        }
    };

    auto spawn_udp_leg = [&](const std::shared_ptr<ServerStreamEntry>& entry,
                             const std::string& dst_host, uint16_t dst_port,
                             const uint8_t* payload, size_t payload_len) {
        if (!is_current_user(user_hash, account, verified_epoch)) return;
        UdpLegKey key{to_lower_ascii(dst_host), dst_port};
        std::shared_ptr<AnyTlsUdpLegStream> leg;
        bool created = false;
        {
            std::lock_guard<std::mutex> lock(entry->legs_mutex);
            for (size_t i = 0; i < 2; ++i) {
                if (entry->leg_mru[i] && entry->leg_mru_key[i] == key &&
                    !entry->leg_mru[i]->is_closed_fast()) {
                    leg = entry->leg_mru[i];
                    break;
                }
            }
            if (!leg) {
                auto* found = entry->uot_legs.find(key);
                if (found && !(*found)->is_closed_fast()) {
                    leg = *found;
                } else {
                    if (!found && entry->uot_legs.size() >= kMaxUdpLegsPerStream) {
                        entry->uot_legs.erase_if(
                            [&](const UdpLegKey&,
                                const std::shared_ptr<AnyTlsUdpLegStream>& existing) {
                                if (!existing->is_closed_fast()) return false;
                                for (auto& slot : entry->leg_mru) {
                                    if (slot == existing) slot.reset();
                                }
                                if (entry->uot_connect_leg == existing) {
                                    entry->uot_connect_leg.reset();
                                }
                                return true;
                            });
                        if (entry->uot_legs.size() >= kMaxUdpLegsPerStream) {
                            return;
                        }
                    }
                    leg = std::make_shared<AnyTlsUdpLegStream>(
                        entry->id, transport, reactor_, table, entry, dst_host, key.host_lower,
                        dst_port, entry->uot_is_connect);
                    entry->uot_legs.insert_or_assign(key, leg);
                    created = true;
                }
                const size_t slot = entry->leg_mru_next++ & 1u;
                entry->leg_mru_key[slot] = key;
                entry->leg_mru[slot] = leg;
                if (entry->uot_is_connect) entry->uot_connect_leg = leg;
            }
        }
        leg->push_datagram(payload, payload_len);

        if (created) {
            Handoff flow{tag_, *account, Destination{dst_host, dst_port, Transport::Udp}, leg};
            auto retire = [entry, key, leg] {
                leg->close();
                std::lock_guard<std::mutex> lock(entry->legs_mutex);
                auto* found = entry->uot_legs.find(key);
                if (found && *found == leg) {
                    entry->uot_legs.erase(key);
                    for (auto& slot : entry->leg_mru) {
                        if (slot == leg) slot.reset();
                    }
                    if (entry->uot_connect_leg == leg) entry->uot_connect_leg.reset();
                }
            };
            auto task = [this, flow = std::move(flow), leg, retire]() mutable {
                outbound_.dispatch_node(std::move(flow), stats_);
                if (!leg->is_adopted()) retire();
            };
            if (!start_worker(-1, std::move(task))) retire();
        }
    };

    auto feed_stream_bytes = [&](const std::shared_ptr<ServerStreamEntry>& entry,
                                 const uint8_t* chunk, size_t chunk_len) {
        const uint8_t* cur = chunk;
        size_t cur_len = chunk_len;

        while (cur_len > 0 || entry->phase != ServerStreamPhase::TcpData) {
            if (entry->phase == ServerStreamPhase::TcpData) {
                if (cur_len > 0 && entry->tcp_stream) {
                    if (!entry->tcp_stream->try_push(cur, cur_len)) {
                        close_and_retire_stream(entry->id, entry, /*send_fin=*/true,
                                                /*discard_buffered=*/true);
                    }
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

                if (is_uot_v2 || is_uot_v1) {
                    // For UoT streams, routing happens per-datagram, so acknowledge once accepted.
                    if (peer_version >= 2) {
                        if (!transport->send_frame(CmdSynAck, entry->id, nullptr, 0)) {
                            return;
                        }
                    }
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

                // Regular TCP stream: defer CmdSynAck until Outbound::report_connect(ok).
                if (!is_current_user(user_hash, account, verified_epoch)) {
                    close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                    return;
                }

                auto tcp_stream = std::make_shared<AnyTlsTcpStream>(
                    entry->id, transport, reactor_, table, entry,
                    /*expect_synack=*/peer_version >= 2);
                if (parse_len > decoded.consumed) {
                    if (!tcp_stream->try_push(parse_ptr + decoded.consumed,
                                              parse_len - decoded.consumed)) {
                        close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                        return;
                    }
                }
                if (!entry->pending_buf.empty()) {
                    std::vector<uint8_t>().swap(entry->pending_buf);
                }
                entry->tcp_stream = tcp_stream;
                entry->phase = ServerStreamPhase::TcpData;

                Handoff flow{tag_, *account,
                             Destination{decoded.host, decoded.port, Transport::Tcp}, tcp_stream};
                uint32_t sid = entry->id;
                auto task = [this, flow = std::move(flow), table, transport, entry,
                             tcp_stream, sid]() mutable {
                    bool ok = outbound_.dispatch_node(std::move(flow), stats_);
                    if (tcp_stream->is_adopted()) return;
                    if (!ok) {
                        tcp_stream->report_connect(false);
                    }
                    bool send_fin = tcp_stream->close_locally();
                    {
                        std::lock_guard<std::mutex> lock(table->mutex);
                        table->erase_if_same_locked(sid, entry);
                    }
                    if (send_fin) {
                        transport->send_frame(CmdFin, sid, nullptr, 0);
                    }
                };
                if (!start_worker(-1, std::move(task))) {
                    tcp_stream->report_connect(false);
                    close_and_retire_stream(sid, entry, /*send_fin=*/true,
                                            /*discard_buffered=*/true);
                }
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
                const uint8_t* parse_ptr = cur;
                size_t parse_len = cur_len;
                bool using_pending = !entry->pending_buf.empty();
                if (using_pending) {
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

                size_t offset = 0;
                if (entry->uot_is_connect) {
                    while (offset + 2 <= parse_len) {
                        const uint8_t* p = parse_ptr + offset;
                        const size_t dgram_len = (size_t(p[0]) << 8) | size_t(p[1]);
                        if (parse_len - offset < 2 + dgram_len) break;
                        auto& cached = entry->uot_connect_leg;
                        if (cached && !cached->is_closed_fast() &&
                            accounts_epoch_.load(std::memory_order_acquire) == verified_epoch) {
                            cached->push_datagram(p + 2, dgram_len);
                        } else {
                            spawn_udp_leg(entry, entry->uot_connect_host, entry->uot_connect_port,
                                          p + 2, dgram_len);
                        }
                        offset += 2 + dgram_len;
                    }
                } else {
                    while (offset < parse_len) {
                        const uint8_t* p = parse_ptr + offset;
                        const size_t avail = parse_len - offset;
                        DecodedTarget dt;
                        auto st = decode_target_addr(p, avail, AddrFamily::Uot, dt);
                        if (st == DecodeStatus::NeedMore) break;
                        if (st == DecodeStatus::Invalid || dt.port == 0) {
                            close_and_retire_stream(entry->id, entry, /*send_fin=*/true);
                            return;
                        }
                        const size_t addr_len = dt.consumed;
                        if (avail < addr_len + 2) break;
                        const size_t dgram_len =
                            (size_t(p[addr_len]) << 8) | size_t(p[addr_len + 1]);
                        if (avail < addr_len + 2 + dgram_len) break;
                        spawn_udp_leg(entry, dt.host, dt.port, p + addr_len + 2, dgram_len);
                        offset += addr_len + 2 + dgram_len;
                    }
                }

                if (using_pending) {
                    if (offset == parse_len) {
                        entry->pending_buf.clear();
                    } else if (offset > 0) {
                        entry->pending_buf.erase(entry->pending_buf.begin(),
                                                 entry->pending_buf.begin() +
                                                     static_cast<long>(offset));
                    }
                } else if (offset < parse_len) {
                    entry->pending_buf.assign(parse_ptr + offset, parse_ptr + parse_len);
                }
                return;
            }
        }
    };

    FrameReader reader;
    FrameHeader frame;
    const uint8_t* payload;
    while (reader.next(*transport, frame, payload)) {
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
                auto kv = parse_string_map(payload, frame.length);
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
                bool duplicate = false;
                bool over_limit = false;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    if (table->streams.find(frame.stream_id) != nullptr) {
                        duplicate = true;
                    } else if (table->streams.size() >= kMaxServerStreamsPerSession) {
                        over_limit = true;
                    } else {
                        table->try_insert_locked(frame.stream_id, std::move(entry));
                    }
                }
                if (duplicate) {
                    static constexpr char kDupMsg[] = "duplicate stream id";
                    transport->send_frame(CmdAlert, 0,
                                          reinterpret_cast<const uint8_t*>(kDupMsg),
                                          sizeof(kDupMsg) - 1);
                    goto teardown;
                }
                if (over_limit) {
                    if (peer_version >= 2) {
                        static constexpr char kLimitMsg[] = "stream limit exceeded";
                        if (!transport->send_frame(CmdSynAck, frame.stream_id,
                                                   reinterpret_cast<const uint8_t*>(kLimitMsg),
                                                   sizeof(kLimitMsg) - 1)) {
                            goto teardown;
                        }
                    }
                    if (!transport->send_frame(CmdFin, frame.stream_id, nullptr, 0)) {
                        goto teardown;
                    }
                }
                continue;
            }

            case CmdPsh: {
                if (frame.length == 0) continue;
                std::shared_ptr<ServerStreamEntry> entry;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    entry = table->find_locked(frame.stream_id);
                    if (!entry) continue;
                }
                if (entry->peer_fin) continue;
                try {
                    feed_stream_bytes(entry, payload, frame.length);
                } catch (const std::bad_alloc&) {
                    // Preparing a handoff can fail before a worker owns it.
                    close_and_retire_stream(frame.stream_id, entry, /*send_fin=*/true,
                                            /*discard_buffered=*/true);
                }
                continue;
            }

            case CmdFin: {
                std::shared_ptr<ServerStreamEntry> entry;
                {
                    std::lock_guard<std::mutex> lock(table->mutex);
                    entry = table->find_locked(frame.stream_id);
                    // Keep active TCP streams in `table->streams` until their worker or
                    // reactor flow retires so half-closed streams can still adopt onto
                    // the reactor, reject duplicate CmdSyn, and abort cleanly on teardown.
                    if (entry && !entry->tcp_stream) {
                        table->erase_locked(frame.stream_id);
                    }
                }
                if (entry) {
                    entry->peer_fin = true;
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
        table->closing = true;
        table->streams.for_each([&](uint32_t, const std::shared_ptr<ServerStreamEntry>& entry) {
            remaining.push_back(entry);
        });
        table->clear_locked();
    }
    for (auto& entry : remaining) {
        entry->abort_from_session();
    }
    if (reactor_) {
        reactor_->close_owner_sync(table.get());
    }
}

// ------------------------------------------------------ make_anytls_landing -

LandFn make_anytls_landing(AnyTlsLandingConfig config) {
    auto scheme_cell = std::make_shared<PaddingSchemeCell>();
    auto pool = std::make_shared<AnyTlsClientPool>();
    std::shared_ptr<SSL_CTX> shared_tls_ctx;
    if (config.shadowtls_version == 0) {
        if (SSL_CTX* raw = TlsTransport::build_client_ctx(config)) {
            shared_tls_ctx = std::shared_ptr<SSL_CTX>(raw, SSL_CTX_free);
        }
    }

    return [cfg = std::move(config), scheme_cell, pool,
            shared_tls_ctx](const Destination& destination) -> std::shared_ptr<InboundStream> {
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

        enum class OpenResult { Ok, RetryFresh, HardFail };

        auto open_on_session =
            [&](const std::shared_ptr<PooledClientSession>& session, bool is_fresh,
                std::shared_ptr<InboundStream>& out_stream) -> OpenResult {
            auto stream = std::make_shared<ClientStreamState>();
            stream->is_udp = is_udp;

            uint32_t sid = 0;
            bool write_ok = false;
            {
                std::lock_guard<std::mutex> tx_lock(session->tx_mutex);
                sid = session->next_stream_id++;
                if (sid == 0) {
                    session->dead.store(true, std::memory_order_release);
                    session->active_streams.fetch_sub(1, std::memory_order_acq_rel);
                    pool->remove_session(session);
                    return OpenResult::RetryFresh;
                }
                stream->stream_id = sid;
                {
                    std::lock_guard<std::mutex> slock(session->streams_mutex);
                    session->insert_stream_locked(sid, stream);
                }

                if (is_fresh) {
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
                    if (session->transport->write_all(auth_wire.data(), auth_wire.size())) {
                        // Packet 1: cmdSettings(v=2...) + cmdSYN(sid) + cmdPSH(sid, target_payload)
                        std::string settings_text =
                            "v=2\nclient=kerlico/2.0\npadding-md5=" + scheme->md5;
                        std::vector<uint8_t> pkt1;
                        pkt1.reserve(7 + settings_text.size() + 7 + 7 + target_payload.size());
                        append_frame(pkt1, CmdSettings, 0,
                                     reinterpret_cast<const uint8_t*>(settings_text.data()),
                                     settings_text.size());
                        append_frame(pkt1, CmdSyn, sid, nullptr, 0);
                        append_frame(pkt1, CmdPsh, sid, target_payload.data(),
                                     target_payload.size());

                        session->pkt_counter = 1;
                        session->send_padding = (1 < scheme->stop);
                        if (1 < scheme->stop) {
                            write_ok = emit_padded_packet(*session->transport, pkt1.data(),
                                                          pkt1.size(), scheme->record_sizes(1));
                        } else {
                            write_ok = session->transport->write_all(pkt1.data(), pkt1.size());
                        }
                    }
                } else {
                    std::vector<uint8_t> open_frames;
                    open_frames.reserve(7 + 7 + target_payload.size());
                    append_frame(open_frames, CmdSyn, sid, nullptr, 0);
                    append_frame(open_frames, CmdPsh, sid, target_payload.data(),
                                 target_payload.size());
                    write_ok =
                        session->send_raw_packet_locked(open_frames.data(), open_frames.size());
                }
            }

            if (write_ok && is_fresh) {
                session->transport->clear_read_timeout();
                try {
                    PooledClientSession* raw_session = session.get();
                    session->reader_thread =
                        CompactThread([raw_session] { run_client_reader_loop(raw_session); });
                } catch (...) {
                    write_ok = false;
                }
            }
            if (!write_ok) {
                {
                    std::lock_guard<std::mutex> slock(session->streams_mutex);
                    session->erase_stream_locked(sid);
                }
                if (is_fresh) {
                    session->close_and_join();
                } else {
                    session->close_transport();
                }
                pool->remove_session(session);
                session->active_streams.fetch_sub(1, std::memory_order_acq_rel);
                return is_fresh ? OpenResult::HardFail : OpenResult::RetryFresh;
            }

            // Wait with a bounded wall-clock deadline for server v=2 acknowledgement
            // (CmdSynAck), v1 server settings (v < 2), or early CmdPsh data.
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(kHandshakeDeadlineMs);
            bool timed_out = false;
            bool stream_err = false;
            bool got_eof = false;
            bool got_fin_no_ack = false;
            {
                std::unique_lock<std::mutex> lock(stream->rx_mutex);
                auto ready = [&] {
                    return stream->synack_seen || stream->stream_error || stream->remote_fin ||
                           stream->session_eof ||
                           (session->server_settings_seen.load(std::memory_order_acquire) &&
                            session->peer_version.load(std::memory_order_acquire) < 2);
                };
                if (!stream->rx_cv.wait_until(lock, deadline, ready)) {
                    timed_out = true;
                } else {
                    stream_err = stream->stream_error;
                    got_eof = stream->session_eof && !stream->synack_seen;
                    got_fin_no_ack = stream->remote_fin && !stream->synack_seen;
                }
            }

            if (timed_out || stream_err || got_eof || got_fin_no_ack) {
                {
                    std::lock_guard<std::mutex> slock(session->streams_mutex);
                    session->erase_stream_locked(sid);
                }
                if (is_fresh || timed_out || got_eof) {
                    session->close_transport();
                    pool->remove_session(session);
                } else if (!session->dead.load(std::memory_order_acquire)) {
                    session->last_used_ms.store(steady_now_ms(), std::memory_order_release);
                }
                size_t rem = session->active_streams.fetch_sub(1, std::memory_order_acq_rel) - 1;
                if (rem == 0) {
                    if (is_fresh || session->dead.load(std::memory_order_acquire)) {
                        session->close_and_join();
                    } else {
                        pool->on_stream_closed(session);
                    }
                }
                if (!is_fresh && got_eof && !stream_err) {
                    return OpenResult::RetryFresh;
                }
                return OpenResult::HardFail;
            }

            if (is_fresh) {
                session->last_used_ms.store(steady_now_ms(), std::memory_order_release);
                pool->add_session(session);
            }
            out_stream = std::make_shared<AnyTlsClientStream>(session, stream, pool);
            return OpenResult::Ok;
        };

        // Try reusing a healthy pooled session first.
        if (auto reused = pool->try_acquire()) {
            std::shared_ptr<InboundStream> stream;
            OpenResult res = open_on_session(reused, /*is_fresh=*/false, stream);
            if (res == OpenResult::Ok) return stream;
            if (res == OpenResult::HardFail) return nullptr;
        }

        // Open a fresh authenticated AnyTLS session.
        int fd = dial_tcp_host(cfg.address, cfg.port, cfg.dns.get(), kHandshakeTimeoutMs);
        if (fd < 0) return nullptr;

        std::shared_ptr<TransportIo> transport;
        if (cfg.shadowtls_version == 0) {
            transport = TlsTransport::connect_client(fd, cfg, shared_tls_ctx.get());
        } else {
            transport = connect_shadowtls_client(fd, cfg);
        }
        if (!transport) return nullptr;

        auto fresh = std::make_shared<PooledClientSession>();
        fresh->transport = std::move(transport);
        fresh->scheme_cell = scheme_cell;
        fresh->active_streams.store(1, std::memory_order_release);
        fresh->last_used_ms.store(steady_now_ms(), std::memory_order_release);

        std::shared_ptr<InboundStream> stream;
        if (open_on_session(fresh, /*is_fresh=*/true, stream) == OpenResult::Ok) {
            return stream;
        }
        return nullptr;
    };
}

}  // namespace kerlico
