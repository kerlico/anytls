#include "anytls.hpp"
#include "byte_ring.hpp"
#include "shadowtls.hpp"
#include "wire.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

namespace kerlico {
namespace {

using namespace anytls_internal;

constexpr size_t kMaxStreamsPerSession = 64;
constexpr size_t kMaxIdlePooledSessions = 8;
constexpr auto kClientPoolIdleTimeout = std::chrono::seconds(60);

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

    // The reader borrows this session. Close the transport to unblock reads,
    // then serialize joins before destroying any state it can still access.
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
        finish(CloseMode::Retire);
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

    void close_write() override { finish(CloseMode::Write); }
    void abort() override { finish(CloseMode::Retire); }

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
                        if (dgram_len == 0) continue;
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
            if (length == 0 || length > 0xFFFF) return 0;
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
    enum class CloseMode { Write, Retire };

    void finish(CloseMode mode) {
        const bool stop_reading = mode == CloseMode::Retire || stream_->is_udp;
        bool send_fin;
        {
            // Reserve the single FIN under the receive lock. Never hold it
            // while removing the stream or waiting for the carrier writer.
            std::lock_guard<std::mutex> lock(stream_->rx_mutex);
            if (stop_reading) {
                stream_->local_closed = true;
                stream_->rx_ring.clear_and_release();
            }
            send_fin = !stream_->fin_sent && !stream_->session_eof && !stream_->stream_error;
            if (send_fin) stream_->fin_sent = true;
        }
        if (stop_reading) stream_->rx_cv.notify_all();
        if (mode == CloseMode::Retire) {
            std::lock_guard<std::mutex> lock(session_->streams_mutex);
            session_->erase_stream_if_same_locked(stream_->stream_id, stream_);
        }
        if (send_fin && !session_->dead.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lock(session_->tx_mutex);
            session_->transport->send_frame(CmdFin, stream_->stream_id, nullptr, 0);
        }
    }

    std::shared_ptr<PooledClientSession> session_;
    std::shared_ptr<ClientStreamState> stream_;
    std::weak_ptr<AnyTlsClientPool> pool_;
};

bool write_auth(TransportIo& transport, const PaddingScheme& scheme,
                const std::string& password) {
    auto pkt0_sizes = scheme.record_sizes(0);
    uint16_t pad0 = 30;
    if (!pkt0_sizes.empty() && pkt0_sizes[0] >= 0 && pkt0_sizes[0] <= 0xFFFF) {
        pad0 = static_cast<uint16_t>(pkt0_sizes[0]);
    }
    auto pw_hash = sha256_bytes(password.data(), password.size());
    std::vector<uint8_t> auth_wire;
    auth_wire.reserve(34 + pad0);
    auth_wire.insert(auth_wire.end(), pw_hash.begin(), pw_hash.end());
    auth_wire.push_back(static_cast<uint8_t>((pad0 >> 8) & 0xFF));
    auth_wire.push_back(static_cast<uint8_t>(pad0 & 0xFF));
    auth_wire.resize(34 + pad0, 0);
    return transport.write_all(auth_wire.data(), auth_wire.size());
}

// The caller holds tx_mutex. A fresh carrier uses one scheme snapshot for
// both authentication padding and the advertised settings digest.
bool send_open_locked(PooledClientSession& session, uint32_t sid,
                      const std::vector<uint8_t>& target, const std::string& password,
                      bool fresh) {
    std::shared_ptr<const PaddingScheme> scheme;
    std::vector<uint8_t> frames;
    if (fresh) {
        scheme = session.scheme_cell->load();
        if (!write_auth(*session.transport, *scheme, password)) return false;
        const std::string settings = "v=2\nclient=kerlico/2.0\npadding-md5=" + scheme->md5;
        frames.reserve(3 * kFrameHeaderSize + settings.size() + target.size());
        append_frame(frames, CmdSettings, 0, reinterpret_cast<const uint8_t*>(settings.data()),
                     settings.size());
    } else {
        frames.reserve(2 * kFrameHeaderSize + target.size());
    }
    append_frame(frames, CmdSyn, sid, nullptr, 0);
    append_frame(frames, CmdPsh, sid, target.data(), target.size());
    if (!fresh) return session.send_raw_packet_locked(frames.data(), frames.size());

    session.pkt_counter = 1;
    session.send_padding = 1 < scheme->stop;
    if (!session.send_padding) return session.transport->write_all(frames.data(), frames.size());
    return emit_padded_packet(*session.transport, frames.data(), frames.size(),
                              scheme->record_sizes(1));
}

struct OpenReply {
    bool timed_out;
    bool stream_error;
    bool unacknowledged_eof;
    bool unacknowledged_fin;
};

OpenReply wait_for_open(const PooledClientSession& session, ClientStreamState& stream) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(kHandshakeDeadlineMs);
    std::unique_lock<std::mutex> lock(stream.rx_mutex);
    const auto ready = [&] {
        // v1 peers may announce their version or send data without a SYN ACK.
        return stream.synack_seen || stream.stream_error || stream.remote_fin ||
               stream.session_eof ||
               (session.server_settings_seen.load(std::memory_order_acquire) &&
                session.peer_version.load(std::memory_order_acquire) < 2);
    };
    if (!stream.rx_cv.wait_until(lock, deadline, ready)) return {true, false, false, false};
    return {false, stream.stream_error, stream.session_eof && !stream.synack_seen,
            stream.remote_fin && !stream.synack_seen};
}

enum class OpenResult { Ok, RetryFresh, HardFail };

// The caller reserves one active stream. Success transfers it to the stream
// wrapper. Failure releases it here, preserving siblings on a stream-only error.
OpenResult open_on_session(const std::shared_ptr<PooledClientSession>& session, bool is_fresh,
                           const std::shared_ptr<AnyTlsClientPool>& pool,
                           const AnyTlsLandingConfig& cfg, bool is_udp,
                           const std::vector<uint8_t>& target_payload,
                           std::shared_ptr<InboundStream>& out_stream) {
    auto stream = std::make_shared<ClientStreamState>();
    stream->is_udp = is_udp;

    uint32_t sid = 0;
    bool write_ok = false;
    {
        // Register before sending so the reader can route an immediate reply.
        std::lock_guard<std::mutex> tx_lock(session->tx_mutex);
        if (session->dead.load(std::memory_order_acquire) || session->next_stream_id == 0) {
            session->dead.store(true, std::memory_order_release);
            session->active_streams.fetch_sub(1, std::memory_order_acq_rel);
            pool->remove_session(session);
            return OpenResult::RetryFresh;
        }
        sid = session->next_stream_id++;
        stream->stream_id = sid;
        {
            std::lock_guard<std::mutex> slock(session->streams_mutex);
            session->insert_stream_locked(sid, stream);
        }

        write_ok = send_open_locked(*session, sid, target_payload, cfg.password, is_fresh);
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

    const auto [timed_out, stream_err, got_eof, got_fin_no_ack] =
        wait_for_open(*session, *stream);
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
}

}  // namespace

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
            target_payload.push_back(0x01);  // UoT v2 connect mode
        }
        if (!encode_target_addr(destination.host, destination.port, AddrFamily::Socks,
                                target_payload)) {
            return nullptr;
        }

        if (auto reused = pool->try_acquire()) {
            std::shared_ptr<InboundStream> stream;
            const auto res = open_on_session(reused, false, pool, cfg, is_udp, target_payload, stream);
            if (res == OpenResult::Ok) return stream;
            if (res == OpenResult::HardFail) return nullptr;
        }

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
        if (open_on_session(fresh, true, pool, cfg, is_udp, target_payload, stream) ==
            OpenResult::Ok) {
            return stream;
        }
        return nullptr;
    };
}

}  // namespace kerlico
