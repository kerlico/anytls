#pragma once

/// AnyTLS server inbound, following the official protocol spec
/// (anytls/anytls-go docs/protocol.md):
///   TLS handshake -> auth: sha256(password) | padding0-len(BE16) | padding0
///   session frames: command(u8) | streamId(BE32) | length(BE16) | data
///   TCP target in SOCKS address format on cmdSYN's first PSH.
///   UDP via udp-over-tcp v2 (target "sp.v2.udp-over-tcp.arpa").
///
/// This baseline implements the core: auth, session loop, SYN/PSH/FIN,
/// heartbeats, and single-stream-per-connection relay (no session reuse
/// pooling on the server side; the client controls reuse).

#include "../../core/domain.hpp"
#include "../../outbound/outbound.hpp"

#include <openssl/ssl.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace kerlico {

struct AnyTlsAccount {
    std::string email;
    std::string password;  // raw password; the wire carries sha256(password)
};

class AnyTlsInbound {
public:
    AnyTlsInbound(std::string tag, Outbound& outbound, Stats& stats);
    ~AnyTlsInbound();

    // `cert_pem` and `key_pem` are the TLS identity.
    bool listen(const std::string& address, uint16_t port, const std::string& cert_pem,
                const std::string& key_pem);
    bool add_user(const AnyTlsAccount& account);
    bool remove_user(const std::string& email);

private:
    void serve();
    void handle_connection(int fd);
    bool authenticate(SSL* ssl, std::string& email);
    void session_loop(SSL* ssl, const std::string& email);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    SSL_CTX* ctx_{nullptr};
    int listen_fd_{-1};
    std::thread accept_thread_;
    std::atomic<bool> stopping_{false};
    std::mutex accounts_mutex_;
    std::map<std::vector<uint8_t>, std::string> hashed_;  // sha256 -> email
};

}  // namespace kerlico
