#pragma once

/// AnyTLS server inbound and landing client dialer, following the official
/// protocol specification (anytls-go / mihomo / sing-box) and ShadowTLS v1/v2/v3
/// outer carriers (docs/project.md §1.1 combinations #5 and #6):
///   Carrier: TLS 1.2/1.3 or ShadowTLS v1/v2/v3 (with transparent fallback)
///   Auth:    sha256(password)[32] | padding0-len(BE16) | zero_padding
///   Frames:  command(u8) | streamId(BE32) | length(BE16) | data[length]
///   TCP:     SOCKS target address on a stream's first PSH bytes
///   UDP:     sing udp-over-tcp v2 ("sp.v2.udp-over-tcp.arpa") and v1

#include "kerlico/core/domain.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <openssl/ssl.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct AnyTlsAccount {
    std::string email;
    std::string password;  // raw password; the wire carries sha256(password)
};

struct ShadowTlsServerConfig {
    uint8_t version{3};           // 1, 2, or 3
    std::string password;         // ShadowTLS handshake password (or multi-password list)
    std::vector<std::string> passwords;
    std::string handshake_host;   // e.g. "127.0.0.1" or domain name resolved via outbound_.dns()
    uint16_t handshake_port{443};
    std::vector<std::string> strict_sni;  // optional SNI allowlist
};

struct AnyTlsLandingConfig {
    std::string address;
    uint16_t port{};
    std::string password;          // AnyTLS user password
    std::string server_name;       // TLS SNI (defaults to address)
    bool insecure{false};          // skip cert verification when true
    std::string ca_pem;            // optional custom CA PEM
    std::vector<std::string> alpn; // optional ALPN list
    // Optional ShadowTLS outer carrier (when shadowtls_version in {1,2,3}):
    uint8_t shadowtls_version{0};  // 0 = standard TLS, 1/2/3 = ShadowTLS
    std::string shadowtls_password;
    std::string shadowtls_sni;     // handshake SNI for ShadowTLS
    std::shared_ptr<DnsResolver> dns;
};

LandFn make_anytls_landing(AnyTlsLandingConfig config);

namespace anytls_internal {
class TransportIo;
class AnyTlsRelayReactor;
class ShadowTlsReplayCache;
struct AccountMap;
struct InboundWorkerState;
struct PaddingScheme;
}  // namespace anytls_internal

class AnyTlsInbound {
public:
    AnyTlsInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~AnyTlsInbound();

    // `cert_pem` and `key_pem` are the TLS identity.
    bool listen(const std::string& address, uint16_t port, const std::string& cert_pem,
                const std::string& key_pem);

    // ShadowTLS v1/v2/v3 carrier mode with transparent fallback to handshake_host:handshake_port.
    bool listen_shadowtls(const std::string& address, uint16_t port,
                          const ShadowTlsServerConfig& shadow);

    bool add_user(const AnyTlsAccount& account);
    bool remove_user(const std::string& email);

    // Install before listen, when no workers can observe a partial update.
    void set_thread_start_hook_for_test(std::function<void()> hook) {
        before_start_ = std::move(hook);
    }

private:
    bool start_listener(const std::string& address, uint16_t port);
    void serve();
    void handle_connection(int fd);
    void handle_tls_connection(int fd);
    void handle_shadowtls_connection(int fd);
    bool authenticate(anytls_internal::TransportIo& transport,
                      std::shared_ptr<const std::string>& account,
                      std::array<uint8_t, 32>& user_hash, uint64_t& verified_epoch);
    bool is_current_user(const std::array<uint8_t, 32>& hash,
                         const std::shared_ptr<const std::string>& account,
                         uint64_t& verified_epoch);
    void session_loop(std::shared_ptr<anytls_internal::TransportIo> transport,
                      std::shared_ptr<const std::string> account,
                      const std::array<uint8_t, 32>& user_hash, uint64_t verified_epoch);
    template <typename Fn>
    bool start_worker(int fd, Fn&& task);
    void worker_loop(uint64_t worker_id);
    void untrack_connection(int fd);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    SSL_CTX* ctx_{nullptr};
    std::optional<ShadowTlsServerConfig> shadow_config_;
    std::vector<std::string> shadow_passwords_;
    std::unique_ptr<anytls_internal::ShadowTlsReplayCache> shadow_replay_cache_;
    int listen_fd_{-1};
    StopPipe stop_pipe_;
    std::shared_ptr<anytls_internal::AnyTlsRelayReactor> reactor_;
    std::thread accept_thread_;
    std::function<void()> before_start_;
    std::atomic<bool> stopping_{false};

    std::mutex conn_mutex_;
    std::set<int> active_fds_;
    std::condition_variable conn_cv_;
    size_t active_workers_{0};
    std::unique_ptr<anytls_internal::InboundWorkerState> workers_;

    std::mutex accounts_mutex_;
    std::atomic<uint64_t> accounts_epoch_{1};
    std::shared_ptr<anytls_internal::AccountMap> accounts_;
};

}  // namespace kerlico
