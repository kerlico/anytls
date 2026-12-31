#pragma once

#include "wire.hpp"

#include <openssl/sha.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kerlico::anytls_internal {

// Copyable zero-allocation HMAC-SHA1 backed by pre-keyed POD SHA_CTX states.
class HmacSha1 {
public:
    explicit HmacSha1(const std::string& password);
    HmacSha1(const std::string& password, const std::array<uint8_t, 32>& random,
             std::optional<uint8_t> direction = std::nullopt);
    HmacSha1(const HmacSha1&) = default;
    HmacSha1& operator=(const HmacSha1&) = default;
    ~HmacSha1() = default;

    void update(const uint8_t* data, size_t len);
    std::array<uint8_t, 4> tag4() const;
    std::array<uint8_t, 8> tag8() const;

private:
    SHA_CTX inner_{};
    SHA_CTX outer_base_{};
};

// Extracts SNI hostname from a full TLS ClientHello record (`5 + body` bytes).
std::optional<std::string> extract_client_hello_sni(const std::vector<uint8_t>& record);

// Matches ShadowTLS v3 4-byte HMAC-SHA1 tag in `ClientHello.session_id[28..32]`.
std::optional<std::string> find_shadowtls_v3_password(
    const std::vector<uint8_t>& record, const std::vector<std::string>& passwords);

// Word-at-a-time 32-byte repeating XOR used by ShadowTLS v3 handshake record obfuscation.
void apply_v3_xor(uint8_t* bytes, size_t len, const std::array<uint8_t, 32>& mask);

// ShadowTLS v2 post-handshake transport: TLS ApplicationData (type 23, version 0x0303)
// record framing, prepending the 8-byte transcript HMAC proof on the client's first write.
class ShadowTlsV2Transport final : public TransportIo {
public:
    ShadowTlsV2Transport(int fd, std::vector<uint8_t> initial_read = {},
                         std::optional<std::array<uint8_t, 8>> first_write_proof = std::nullopt);
    ~ShadowTlsV2Transport() override;

    ssize_t read_some(uint8_t* buf, size_t cap) override;
    void close() override;
    void clear_read_timeout() override;
    void set_read_timeout_ms(int timeout_ms) override;

protected:
    bool write_locked(const uint8_t* data, size_t len) override;

private:
    int fd_{-1};
    std::atomic<bool> closed_{false};
    std::vector<uint8_t> prebuf_;
    size_t prebuf_pos_{0};
    AlignedRawBuf rx_wire_;
    size_t rx_pos_{0};
    size_t rx_len_{0};
    uint8_t head_[5]{};
    size_t head_used_{0};
    size_t record_left_{0};

    std::optional<std::array<uint8_t, 8>> first_write_proof_;
};

// ShadowTLS v3 post-handshake transport: TLS ApplicationData record framing with
// directional ('S' / 'C') chained 4-byte HMAC-SHA1 authentication tags.
class ShadowTlsV3Transport final : public TransportIo {
public:
    ShadowTlsV3Transport(int fd, HmacSha1 read_mac, HmacSha1 write_mac,
                         std::optional<HmacSha1> ignore_mac = std::nullopt,
                         std::vector<uint8_t> initial_read = {});
    ~ShadowTlsV3Transport() override;

    ssize_t read_some(uint8_t* buf, size_t cap) override;
    void close() override;
    void clear_read_timeout() override;
    void set_read_timeout_ms(int timeout_ms) override;

protected:
    bool write_locked(const uint8_t* data, size_t len) override;

private:
    int fd_{-1};
    std::atomic<bool> closed_{false};
    HmacSha1 read_mac_;
    std::optional<HmacSha1> ignore_mac_;
    AlignedRawBuf rx_buf_;
    size_t rx_buf_pos_{0};
    size_t rx_buf_len_{0};
    AlignedRawBuf rx_wire_;
    bool active_in_rx_buf_{false};
    size_t active_pos_{0};
    size_t active_end_{0};

    HmacSha1 write_mac_;
};

using HasPasswordPrefixFn = std::function<bool(const uint8_t* prefix, size_t len)>;

// Bounded sliding-window replay cache on ShadowTLS v3 ClientHello random and
// session authentication token so captured handshakes fall back transparently.
class ShadowTlsReplayCache {
public:
    static constexpr size_t kDefaultMaxEntries = 16384;
    static constexpr int64_t kDefaultWindowMs = 3600 * 1000;  // 1 hour

    explicit ShadowTlsReplayCache(size_t max_entries = kDefaultMaxEntries,
                                  int64_t window_ms = kDefaultWindowMs);

    static int64_t default_now_ms() noexcept;

    bool check_and_insert_client_hello(const std::vector<uint8_t>& record,
                                       int64_t now_ms = default_now_ms());

private:
    struct DigestHash {
        size_t operator()(const std::array<uint8_t, 32>& d) const noexcept {
            uint64_t h = 0;
            std::memcpy(&h, d.data(), sizeof h);
            return static_cast<size_t>(h ^ (h >> 32));
        }
    };
    struct Entry {
        std::array<uint8_t, 32> digest;
        int64_t seen_ms{0};
    };

    size_t max_entries_;
    int64_t window_ms_;
    std::mutex mutex_;
    std::deque<Entry> order_;
    FlatHashMap<std::array<uint8_t, 32>, int64_t, DigestHash> seen_;
};

// Accepts an incoming TCP connection `client_fd` in ShadowTLS v1/v2/v3 mode.
//   - On ShadowTLS authentication success: returns established `TransportIo` (owning `client_fd`).
//   - On unauthenticated client or failure: transparently relays fallback if applicable,
//     closes the handshake target socket, leaves `client_fd` open for the caller to close
//     after untracking, and returns `nullptr`.
std::shared_ptr<TransportIo> accept_shadowtls_server(
    int client_fd, const ShadowTlsServerConfig& config,
    const std::vector<std::string>& passwords, const DnsResolver* dns,
    const HasPasswordPrefixFn& has_user_prefix,
    ShadowTlsReplayCache* replay_cache = nullptr);

// Connects a client TCP socket `fd` using ShadowTLS v1/v2/v3 outer carrier.
// Always takes ownership of `fd`: returns established `TransportIo` on success,
// or closes `fd` and returns `nullptr` on failure.
std::shared_ptr<TransportIo> connect_shadowtls_client(int fd, const AnyTlsLandingConfig& config);

}  // namespace kerlico::anytls_internal
