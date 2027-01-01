#pragma once

#include "anytls.hpp"
#include "kerlico/core/fast_containers.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <openssl/aead.h>
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/ssl.h>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/uio.h>
#include <vector>

namespace kerlico::anytls_internal {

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

constexpr size_t kFrameHeaderSize = 7;
constexpr size_t kMaxFrameData = 0xFFFF;
constexpr size_t kMaxTlsPlain = 16384;
constexpr size_t kMaxBatchRecords = 4;
constexpr size_t kMaxCoalescedPshData = kMaxTlsPlain - kFrameHeaderSize;
constexpr size_t kTransportRxBufSize = 32 * 1024;
constexpr int kHandshakeTimeoutMs = 10000;
constexpr int kHandshakeDeadlineMs = 15000;
constexpr int kSessionIdleTimeoutMs = 300000;
constexpr int64_t kMaxPaddingSize = 1 << 20;            // 1 MiB cumulative cap per scheme
constexpr int64_t kMaxPaddingPacketBytes = 256 << 10;   // 256 KiB cap per padded packet
constexpr size_t kMaxPaddingSchemeBytes = 4096;         // 4 KiB max scheme payload
constexpr size_t kMaxPaddingSchemeLines = 64;           // max lines in scheme text
constexpr uint32_t kMaxPaddingStop = 64;                // max stop packet count
constexpr size_t kMaxPaddingIntervalsPerPacket = 16;    // max items per packet rule
constexpr size_t kMaxPaddingTotalIntervals = 128;       // max total items across scheme

constexpr std::string_view kUotV2Host = "sp.v2.udp-over-tcp.arpa";
constexpr std::string_view kUotV1Host = "sp.udp-over-tcp.arpa";
constexpr std::string_view kUotV1AltHost = "sp.v1.udp-over-tcp.arpa";

constexpr std::string_view kDefaultPaddingScheme =
    "stop=8\n"
    "0=30-30\n"
    "1=100-400\n"
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n"
    "4=500-1000\n"
    "5=500-1000\n"
    "6=500-1000\n"
    "7=500-1000";

constexpr std::string_view kDefaultPaddingMd5 = "75cff2ad89aadf5e257059ee571ebe11";

struct FrameHeader {
    uint8_t command{0};
    uint32_t stream_id{0};
    uint16_t length{0};
};

// Socket helpers.
void set_tcp_defaults(int fd);
void set_socket_timeouts(int fd, int timeout_ms);
void set_socket_rcv_timeout(int fd, int timeout_ms);
void set_session_idle_timeouts(int fd, int idle_ms = kSessionIdleTimeoutMs);
ssize_t fd_read_some(int fd, uint8_t* buf, size_t len);
ssize_t fd_read_some_deadline(int fd, uint8_t* buf, size_t len,
                              std::chrono::steady_clock::time_point deadline);
bool fd_read_exact(int fd, uint8_t* buf, size_t len);
bool fd_read_exact_deadline(int fd, uint8_t* buf, size_t len,
                            std::chrono::steady_clock::time_point deadline);
bool fd_write_all(int fd, const uint8_t* data, size_t len);
bool fd_writev_all(int fd, const uint8_t* hdr, size_t hdr_len, const uint8_t* body,
                   size_t body_len);
bool fd_writev_list_all(int fd, iovec* iov, int iov_cnt);
int bind_tcp_listener(const std::string& address, uint16_t port);
int dial_tcp_host(const std::string& host, uint16_t port, const DnsResolver* dns,
                  int timeout_ms = kHandshakeTimeoutMs);
std::string strip_ipv6_brackets(const std::string& host);

// SHA-256 helper.
std::array<uint8_t, 32> sha256_bytes(const void* data, size_t len);

// Frame encoding & key=value map helpers.
std::array<uint8_t, kFrameHeaderSize> encode_frame_header(uint8_t cmd, uint32_t sid, uint16_t len);
void append_frame(std::vector<uint8_t>& out, uint8_t cmd, uint32_t sid, const uint8_t* data,
                  size_t len);
void append_psh_frames(std::vector<uint8_t>& out, uint32_t sid, const uint8_t* data, size_t len);
std::map<std::string, std::string> parse_string_map(const uint8_t* data, size_t len);
std::optional<int64_t> parse_go_int(const std::string& text);

// SOCKS (1, 4, 3) and sing UoT AddrParser (0, 1, 2) target address codecs.
enum class AddrFamily { Socks, Uot };

enum class DecodeStatus { Ok, NeedMore, Invalid };

struct DecodedTarget {
    std::string host;
    uint16_t port{0};
    size_t consumed{0};
};

bool encode_target_addr(const std::string& host, uint16_t port, AddrFamily family,
                        std::vector<uint8_t>& out);
DecodeStatus decode_target_addr(const uint8_t* data, size_t len, AddrFamily family,
                                DecodedTarget& out);

// Padding scheme (compatible with anytls-go / mihomo padding.DefaultPaddingScheme).
constexpr int64_t kPaddingCheckMark = -1;

struct PaddingSizeEntry {
    bool is_check{false};
    int64_t min_val{0};
    int64_t max_val{0};
};

struct PaddingScheme {
    std::vector<uint8_t> raw;
    std::string md5;
    uint32_t stop{8};
    std::map<uint32_t, std::vector<PaddingSizeEntry>> packets;

    static std::optional<PaddingScheme> parse(const uint8_t* data, size_t len);
    static PaddingScheme default_scheme();
    std::vector<int64_t> record_sizes(uint32_t pkt) const;
};

class PaddingSchemeCell {
public:
    explicit PaddingSchemeCell(PaddingScheme initial = PaddingScheme::default_scheme());
    std::shared_ptr<const PaddingScheme> load() const;
    bool update(const uint8_t* data, size_t len);

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const PaddingScheme> current_;
};

// Abstract carrier stream underneath AnyTLS auth & session frames.
// Concurrent `read_*` (single reader thread) and `write_*` (multiple stream threads)
// are safe on all implementations.
class TransportIo {
public:
    virtual ~TransportIo() = default;

    virtual ssize_t read_some(uint8_t* buf, size_t cap) = 0;
    bool read_exact_deadline(uint8_t* buf, size_t len,
                             std::chrono::steady_clock::time_point deadline);

    bool write_all(const uint8_t* data, size_t len);
    virtual void close() = 0;
    virtual void clear_read_timeout() = 0;
    virtual void set_read_timeout_ms(int timeout_ms) = 0;

    bool send_frame(uint8_t cmd, uint32_t sid, const uint8_t* data, size_t len);
    bool send_psh_data(uint32_t sid, const uint8_t* data, size_t len);
    bool cork_psh_data(uint32_t sid, const uint8_t* data, size_t len, bool& added_dirty);
    bool cork_recv_tcp(uint32_t sid, int target_fd, int64_t& avail, size_t& out_bytes,
                       bool& got_eof, bool& added_dirty);
    bool cork_recv_udp(uint32_t sid, int target_fd, const uint8_t* prefix, size_t prefix_len,
                       int64_t& avail, AlignedRawBuf& fallback_scratch,
                       size_t& out_bytes, bool& added_dirty);
    bool flush_cork();
    void release_cork_buffer();
    void set_steady_idle_timeouts_for_test(int rcv_slice_ms, int idle_ms) {
        set_read_timeout_ms(rcv_slice_ms);
        idle_timeout_ms_.store(idle_ms, std::memory_order_relaxed);
        note_io_activity();
        steady_idle_mode_.store(true, std::memory_order_release);
    }

protected:
    // Only carriers that can batch multiple PSH frames into contiguous records set batch_psh.
    explicit TransportIo(bool batch_psh = false, size_t max_psh_data = kMaxCoalescedPshData)
        : batch_psh_(batch_psh), max_psh_data_(max_psh_data) {}

    // Invoked with `write_mutex_` held and `len > 0`.
    virtual bool write_locked(const uint8_t* data, size_t len) = 0;
    bool flush_cork_locked();

    static int64_t steady_now_ms() noexcept {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }
    void note_io_activity() noexcept {
        last_io_ms_.store(steady_now_ms(), std::memory_order_relaxed);
    }
    void enter_steady_idle_mode(int fd, int idle_ms = kSessionIdleTimeoutMs) noexcept {
        idle_timeout_ms_.store(idle_ms, std::memory_order_relaxed);
        note_io_activity();
        steady_idle_mode_.store(true, std::memory_order_release);
        set_session_idle_timeouts(fd, idle_ms);
    }
    bool should_retry_idle_eagain() const noexcept {
        if (!steady_idle_mode_.load(std::memory_order_acquire)) return false;
        return (steady_now_ms() - last_io_ms_.load(std::memory_order_relaxed)) <
               idle_timeout_ms_.load(std::memory_order_relaxed);
    }

    void reserve_tx(size_t needed) {
        // No previous frame survives a write. Grow to the aligned request
        // without doubling a three-record buffer to six records.
        if (needed > tx_scratch_.capacity()) tx_scratch_ = AlignedRawBuf(needed);
    }

    std::mutex write_mutex_;
    const bool batch_psh_;
    const size_t max_psh_data_;
    AlignedRawBuf tx_scratch_;
    AlignedRawBuf cork_buf_;
    size_t cork_used_{0};
    std::atomic<int64_t> last_io_ms_{steady_now_ms()};
    std::atomic<int> idle_timeout_ms_{kSessionIdleTimeoutMs};
    std::atomic<bool> steady_idle_mode_{false};
};

// Single reader. Payload views remain valid until the next read.
class FrameReader {
public:
    bool next(TransportIo& transport, FrameHeader& header, const uint8_t*& payload);

private:
    bool fill(TransportIo& transport, size_t needed);
    AlignedRawBuf bytes_{kMaxTlsPlain};
    size_t head_{0};
    size_t tail_{0};
};

// Emits a client packet sliced/padded into records according to `sizes`.
bool emit_padded_packet(TransportIo& transport, const uint8_t* packet, size_t len,
                        const std::vector<int64_t>& sizes);

// Raw TCP transport (used after ShadowTLS v1 handshake completes).
class PlainTcpTransport final : public TransportIo {
public:
    PlainTcpTransport(int fd, std::vector<uint8_t> initial_read = {});
    ~PlainTcpTransport() override;

    ssize_t read_some(uint8_t* buf, size_t cap) override;
    void close() override;
    void clear_read_timeout() override;
    void set_read_timeout_ms(int timeout_ms) override;

protected:
    bool write_locked(const uint8_t* data, size_t len) override;

private:
    int fd_{-1};
    std::atomic<bool> closed_{false};
    AlignedRawBuf rx_buf_;
    size_t rx_pos_{0};
    size_t rx_len_{0};
};

// Direct post-handshake TLS 1.3 record AEAD state (RFC 8446 §5.2/§5.3/§7.3).
struct Tls13Cipher {
    EVP_AEAD_CTX ctx{};
    const EVP_MD* md{nullptr};
    const EVP_AEAD* aead{nullptr};
    uint8_t secret[EVP_MAX_MD_SIZE]{};
    size_t hash_len{0};
    size_t key_len{0};
    uint8_t iv[12]{};
    uint32_t iv_lo{0};
    uint64_t iv_hi{0};
    uint64_t seq{0};
    bool active{false};

    Tls13Cipher() noexcept { EVP_AEAD_CTX_zero(&ctx); }
    ~Tls13Cipher() noexcept { cleanup(); }
    Tls13Cipher(const Tls13Cipher&) = delete;
    Tls13Cipher& operator=(const Tls13Cipher&) = delete;

    bool init(uint16_t suite_id, const uint8_t* traffic_secret, size_t secret_len,
              uint64_t initial_seq) noexcept;
    bool advance_key_update() noexcept;
    void cleanup() noexcept;
    size_t seal_record(uint8_t* __restrict dst, uint8_t content_type,
                       const uint8_t* __restrict payload, size_t len) noexcept;
    bool open_record_inplace(uint8_t* __restrict rec, size_t rec_len,
                             uint8_t& content_type, size_t& out_plain_len) noexcept;

private:
    bool derive_and_install_key() noexcept;
    void make_nonce(uint64_t s, uint8_t out[12]) const noexcept;
};

// BoringSSL TLS 1.2/1.3 transport backed by a memory BIO pair for handshake
// and TLS 1.2, transitioning completed TLS 1.3 connections to lock-split
// direct EVP_AEAD_CTX record I/O and freeing SSL*/BIO.
class TlsTransport final : public TransportIo {
public:
    ~TlsTransport() override;

    static std::shared_ptr<TlsTransport> accept_server(int fd, SSL_CTX* server_ctx);
    static SSL_CTX* build_client_ctx(const AnyTlsLandingConfig& cfg);
    static std::shared_ptr<TlsTransport> connect_client(int fd, const AnyTlsLandingConfig& cfg,
                                                        SSL_CTX* shared_ctx = nullptr);

    ssize_t read_some(uint8_t* buf, size_t cap) override;
    void close() override;
    void clear_read_timeout() override;
    void set_read_timeout_ms(int timeout_ms) override;

protected:
    bool write_locked(const uint8_t* data, size_t len) override;

private:
    TlsTransport(int fd, SSL* ssl, BIO* rbio, BIO* wbio, SSL_CTX* owned_ctx);
    bool run_handshake(bool is_server);
    bool try_enable_direct_tls13(bool is_server);
    bool handle_tls13_handshake_bytes(const uint8_t* data, size_t len);
    bool handle_tls13_alert(const uint8_t* data, size_t len, ssize_t& result);
    ssize_t read_some_tls13(uint8_t* buf, size_t cap);
    bool write_locked_tls13(const uint8_t* data, size_t len);
    bool flush_wbio_locked(AlignedRawBuf& out, size_t& out_len);

    int fd_{-1};
    SSL* ssl_{nullptr};
    BIO* rbio_{nullptr};
    BIO* wbio_{nullptr};
    SSL_CTX* owned_ctx_{nullptr};
    std::atomic<bool> closed_{false};
    bool direct_tls13_{false};
    bool is_server_{false};

    // Lock hierarchy: `write_mutex_` (in TransportIo) is ALWAYS acquired before `ssl_mutex_`
    // when both are needed; `tx_wire_` and `tx_tls13_` are protected by `write_mutex_`.
    std::mutex ssl_mutex_;
    alignas(64) Tls13Cipher tx_tls13_;
    AlignedRawBuf tx_wire_;

    // Single-reader-only TLS 1.3 RX state (zero mutex contention on steady-state reads).
    alignas(64) Tls13Cipher rx_tls13_;
    AlignedRawBuf rx_wire_;
    size_t rx_wire_pos_{0};
    size_t rx_wire_len_{0};
    size_t plain_pos_{0};
    size_t plain_end_{0};
    std::vector<uint8_t> hs_buf_;
    uint32_t consec_warnings_{0};
    uint32_t consec_key_updates_{0};
    uint32_t consec_empty_or_ctrl_{0};
};

}  // namespace kerlico::anytls_internal
