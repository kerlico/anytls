#include "wire.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/md5.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

namespace kerlico::anytls_internal {

namespace {

int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

uint64_t uniform_random_below(uint64_t bound) {
    if (bound <= 1) return 0;
    const uint64_t zone = std::numeric_limits<uint64_t>::max() -
                          (std::numeric_limits<uint64_t>::max() % bound);
    for (;;) {
        uint8_t bytes[8];
        if (RAND_bytes(bytes, sizeof bytes) != 1) return 0;
        uint64_t val = 0;
        for (int i = 0; i < 8; ++i) {
            val |= (uint64_t(bytes[i]) << (i * 8));
        }
        if (val < zone) return val % bound;
    }
}

std::string hex_encode(const uint8_t* bytes, size_t len) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kDigits[(bytes[i] >> 4) & 0x0F]);
        out.push_back(kDigits[bytes[i] & 0x0F]);
    }
    return out;
}

std::vector<PaddingSizeEntry> parse_size_list(const std::string& text) {
    std::vector<PaddingSizeEntry> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t comma = text.find(',', pos);
        std::string item =
            (comma == std::string::npos) ? text.substr(pos) : text.substr(pos, comma - pos);
        if (item == "c") {
            out.push_back(PaddingSizeEntry{true, 0, 0});
        } else {
            size_t dash = item.find('-');
            if (dash != std::string::npos && item.find('-', dash + 1) == std::string::npos) {
                auto a = parse_go_int(item.substr(0, dash));
                auto b = parse_go_int(item.substr(dash + 1));
                if (a.has_value() && b.has_value() && *a > 0 && *b > 0) {
                    int64_t lo = std::min(*a, *b);
                    int64_t hi = std::max(*a, *b);
                    out.push_back(PaddingSizeEntry{false, lo, hi});
                }
            }
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

bool load_ca_pem_into_store(X509_STORE* store, const std::string& ca_pem) {
    if (!store || ca_pem.empty()) return false;
    BIO* bio = ::BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size()));
    if (!bio) return false;
    bool added = false;
    for (;;) {
        X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        if (!cert) break;
        if (X509_STORE_add_cert(store, cert) == 1) {
            added = true;
        }
        X509_free(cert);
    }
    ERR_clear_error();
    ::BIO_free(bio);
    return added;
}

}  // namespace

void set_tcp_defaults(int fd) {
    if (fd < 0) return;
    kerlico::tune_tcp_socket(fd);
    int keepalive = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof keepalive);
}

void set_socket_timeouts(int fd, int timeout_ms) {
    if (fd < 0) return;
    struct timeval tv{};
    if (timeout_ms > 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout_ms % 1000) * 1000);
    }
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

void set_socket_rcv_timeout(int fd, int timeout_ms) {
    if (fd < 0) return;
    struct timeval tv{};
    if (timeout_ms > 0) {
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout_ms % 1000) * 1000);
    }
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

void set_session_idle_timeouts(int fd, int idle_ms) {
    if (fd < 0) return;
    int keepalive = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof keepalive);
    // Use a 30s recv slice so steady-state reads check bidirectional (rx+tx)
    // activity every 30s without aborting pure-downlink mux streams at 300s.
    const int rcv_slice_ms = std::clamp(idle_ms / 10, 1000, 30000);
    set_socket_rcv_timeout(fd, rcv_slice_ms);
    struct timeval stv{};
    if (idle_ms > 0) {
        stv.tv_sec = idle_ms / 1000;
        stv.tv_usec = static_cast<decltype(stv.tv_usec)>((idle_ms % 1000) * 1000);
    }
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof stv);
}

ssize_t fd_read_some(int fd, uint8_t* buf, size_t len) {
    if (len == 0) return 0;
    for (;;) {
        ssize_t n = ::recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

ssize_t fd_read_some_deadline(int fd, uint8_t* buf, size_t len,
                              std::chrono::steady_clock::time_point deadline) {
    if (len == 0) return 0;
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            errno = ETIMEDOUT;
            return -1;
        }
        auto rem_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        int wait_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, 60000));
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int prc = ::poll(&pfd, 1, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (prc == 0) {
            if (std::chrono::steady_clock::now() >= deadline) {
                errno = ETIMEDOUT;
                return -1;
            }
            continue;
        }
        return fd_read_some(fd, buf, len);
    }
}

bool fd_read_exact(int fd, uint8_t* buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = fd_read_some(fd, buf + done, len - done);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool fd_read_exact_deadline(int fd, uint8_t* buf, size_t len,
                            std::chrono::steady_clock::time_point deadline) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = fd_read_some_deadline(fd, buf + done, len - done, deadline);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool fd_write_all(int fd, const uint8_t* data, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::send(fd, data + done, len - done, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool fd_writev_all(int fd, const uint8_t* hdr, size_t hdr_len, const uint8_t* body,
                   size_t body_len) {
    iovec iov[2]{};
    int iov_cnt = 0;
    if (hdr_len > 0) {
        iov[iov_cnt].iov_base = const_cast<uint8_t*>(hdr);
        iov[iov_cnt].iov_len = hdr_len;
        ++iov_cnt;
    }
    if (body_len > 0) {
        iov[iov_cnt].iov_base = const_cast<uint8_t*>(body);
        iov[iov_cnt].iov_len = body_len;
        ++iov_cnt;
    }
    int cur = 0;
    while (cur < iov_cnt) {
        msghdr msg{};
        msg.msg_iov = &iov[cur];
        msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(iov_cnt - cur);
        ssize_t n = ::sendmsg(fd, &msg, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        size_t written = static_cast<size_t>(n);
        while (cur < iov_cnt && written >= iov[cur].iov_len) {
            written -= iov[cur].iov_len;
            ++cur;
        }
        if (cur < iov_cnt && written > 0) {
            iov[cur].iov_base = static_cast<uint8_t*>(iov[cur].iov_base) + written;
            iov[cur].iov_len -= written;
        }
    }
    return true;
}

std::string strip_ipv6_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

int bind_tcp_listener(const std::string& address, uint16_t port) {
    std::string bare = strip_ipv6_brackets(address);
    in_addr v4{};
    if (::inet_pton(AF_INET, bare.c_str(), &v4) == 1) {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr = v4;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 128) < 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, bare.c_str(), &v6) == 1) {
        int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes);
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        addr.sin6_addr = v6;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) < 0 ||
            ::listen(fd, 128) < 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }
    return -1;
}

int dial_tcp_host(const std::string& host, uint16_t port, const DnsResolver* dns, int timeout_ms) {
    if (host.empty() || port == 0) return -1;
    std::string bare = strip_ipv6_brackets(host);
    std::vector<std::string> candidates;
    if (dns_wire::ip_literal_family(bare) != 0) {
        candidates.push_back(bare);
    } else if (dns) {
        candidates = dns->lookup(bare);
    } else {
        candidates = DnsConfig{}.lookup(bare);
    }
    if (candidates.empty()) return -1;

    for (const auto& ip : candidates) {
        sockaddr_storage ss{};
        socklen_t ss_len = 0;
        int family = 0;

        in_addr v4{};
        in6_addr v6{};
        if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
            family = AF_INET;
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_port = htons(port);
            sin->sin_addr = v4;
            ss_len = sizeof(sockaddr_in);
        } else if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
            family = AF_INET6;
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_port = htons(port);
            sin6->sin6_addr = v6;
            ss_len = sizeof(sockaddr_in6);
        } else {
            continue;
        }

        int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        set_tcp_defaults(fd);

        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
        bool connected = (rc == 0);
        if (!connected && errno == EINPROGRESS) {
            pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            int prc = 0;
            do {
                prc = ::poll(&pfd, 1, timeout_ms);
            } while (prc < 0 && errno == EINTR);
            if (prc > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP))) {
                int so_err = 0;
                socklen_t err_len = sizeof so_err;
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) == 0 &&
                    so_err == 0) {
                    connected = true;
                }
            }
        }

        if (!connected) {
            ::close(fd);
            continue;
        }

        if (flags >= 0) ::fcntl(fd, F_SETFL, flags);
        set_socket_timeouts(fd, timeout_ms);
        return fd;
    }
    return -1;
}

std::array<uint8_t, 32> sha256_bytes(const void* data, size_t len) {
    std::array<uint8_t, 32> out{};
    SHA256(static_cast<const uint8_t*>(data), len, out.data());
    return out;
}

std::array<uint8_t, kFrameHeaderSize> encode_frame_header(uint8_t cmd, uint32_t sid, uint16_t len) {
    return {cmd,
            static_cast<uint8_t>((sid >> 24) & 0xFF),
            static_cast<uint8_t>((sid >> 16) & 0xFF),
            static_cast<uint8_t>((sid >> 8) & 0xFF),
            static_cast<uint8_t>(sid & 0xFF),
            static_cast<uint8_t>((len >> 8) & 0xFF),
            static_cast<uint8_t>(len & 0xFF)};
}

void append_frame(std::vector<uint8_t>& out, uint8_t cmd, uint32_t sid, const uint8_t* data,
                  size_t len) {
    auto hdr = encode_frame_header(cmd, sid, static_cast<uint16_t>(len));
    out.insert(out.end(), hdr.begin(), hdr.end());
    if (len > 0 && data != nullptr) {
        out.insert(out.end(), data, data + len);
    }
}

void append_psh_frames(std::vector<uint8_t>& out, uint32_t sid, const uint8_t* data, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        size_t chunk = std::min(kMaxFrameData, len - offset);
        append_frame(out, CmdPsh, sid, data + offset, chunk);
        offset += chunk;
    }
}

std::map<std::string, std::string> parse_string_map(const uint8_t* data, size_t len) {
    std::map<std::string, std::string> out;
    std::string_view text(reinterpret_cast<const char*>(data), len);
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        size_t eq = line.find('=');
        if (eq != std::string_view::npos) {
            out[std::string(line.substr(0, eq))] = std::string(line.substr(eq + 1));
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return out;
}

std::optional<int64_t> parse_go_int(const std::string& text) {
    if (text.empty()) return std::nullopt;
    size_t idx = 0;
    bool negative = false;
    if (text[0] == '+') {
        idx = 1;
    } else if (text[0] == '-') {
        negative = true;
        idx = 1;
    }
    if (idx >= text.size()) return std::nullopt;
    for (size_t i = idx; i < text.size(); ++i) {
        if (text[i] < '0' || text[i] > '9') return std::nullopt;
    }
    int64_t value = 0;
    for (size_t i = idx; i < text.size(); ++i) {
        int64_t digit = text[i] - '0';
        if (negative) {
            if (value < (std::numeric_limits<int64_t>::min() + digit) / 10) return std::nullopt;
            value = value * 10 - digit;
        } else {
            if (value > (std::numeric_limits<int64_t>::max() - digit) / 10) return std::nullopt;
            value = value * 10 + digit;
        }
    }
    return value;
}

bool encode_target_addr(const std::string& host, uint16_t port, AddrFamily family,
                        std::vector<uint8_t>& out) {
    const uint8_t tag_v4 = (family == AddrFamily::Socks) ? 0x01 : 0x00;
    const uint8_t tag_v6 = (family == AddrFamily::Socks) ? 0x04 : 0x01;
    const uint8_t tag_name = (family == AddrFamily::Socks) ? 0x03 : 0x02;

    std::string bare = strip_ipv6_brackets(host);
    in_addr v4{};
    if (::inet_pton(AF_INET, bare.c_str(), &v4) == 1) {
        out.push_back(tag_v4);
        const auto* octets = reinterpret_cast<const uint8_t*>(&v4.s_addr);
        out.insert(out.end(), octets, octets + 4);
    } else {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, bare.c_str(), &v6) == 1) {
            out.push_back(tag_v6);
            out.insert(out.end(), v6.s6_addr, v6.s6_addr + 16);
        } else {
            if (host.empty() || host.size() > 255) return false;
            out.push_back(tag_name);
            out.push_back(static_cast<uint8_t>(host.size()));
            out.insert(out.end(), host.begin(), host.end());
        }
    }
    out.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    return true;
}

DecodeStatus decode_target_addr(const uint8_t* data, size_t len, AddrFamily family,
                                DecodedTarget& out) {
    if (len == 0) return DecodeStatus::NeedMore;

    const uint8_t tag_v4 = (family == AddrFamily::Socks) ? 0x01 : 0x00;
    const uint8_t tag_v6 = (family == AddrFamily::Socks) ? 0x04 : 0x01;
    const uint8_t tag_name = (family == AddrFamily::Socks) ? 0x03 : 0x02;

    uint8_t kind = data[0];
    size_t pos = 0;
    std::string host;

    if (kind == tag_v4) {
        if (len < 1 + 4 + 2) return DecodeStatus::NeedMore;
        char text[INET_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET, data + 1, text, sizeof text)) return DecodeStatus::Invalid;
        host = text;
        pos = 5;
    } else if (kind == tag_v6) {
        if (len < 1 + 16 + 2) return DecodeStatus::NeedMore;
        char text[INET6_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET6, data + 1, text, sizeof text)) return DecodeStatus::Invalid;
        host = text;
        pos = 17;
    } else if (kind == tag_name) {
        if (len < 2) return DecodeStatus::NeedMore;
        size_t name_len = data[1];
        if (name_len == 0) return DecodeStatus::Invalid;
        if (len < 2 + name_len + 2) return DecodeStatus::NeedMore;
        host.assign(reinterpret_cast<const char*>(data + 2), name_len);
        pos = 2 + name_len;
    } else {
        return DecodeStatus::Invalid;
    }

    uint16_t port = static_cast<uint16_t>((uint16_t(data[pos]) << 8) | uint16_t(data[pos + 1]));
    out.host = std::move(host);
    out.port = port;
    out.consumed = pos + 2;
    return DecodeStatus::Ok;
}

std::optional<PaddingScheme> PaddingScheme::parse(const uint8_t* data, size_t len) {
    if (len == 0 || len > kMaxFrameData) return std::nullopt;
    auto kv = parse_string_map(data, len);
    if (kv.empty()) return std::nullopt;
    auto stop_it = kv.find("stop");
    if (stop_it == kv.end()) return std::nullopt;
    auto stop_val = parse_go_int(stop_it->second);
    if (!stop_val.has_value()) return std::nullopt;

    PaddingScheme scheme;
    scheme.raw.assign(data, data + len);
    uint8_t digest[MD5_DIGEST_LENGTH];
    MD5(data, len, digest);
    scheme.md5 = hex_encode(digest, sizeof digest);
    scheme.stop = static_cast<uint32_t>(*stop_val);

    for (const auto& [k, v] : kv) {
        auto parsed_k = parse_go_int(k);
        if (!parsed_k.has_value() || *parsed_k < 0 ||
            *parsed_k > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            continue;
        }
        uint32_t pkt = static_cast<uint32_t>(*parsed_k);
        if (std::to_string(pkt) != k) continue;

        auto list = parse_size_list(v);
        if (pkt == 0 && !list.empty() && list.front().is_check) {
            return std::nullopt;
        }
        for (const auto& entry : list) {
            if (!entry.is_check) {
                int64_t largest =
                    (entry.min_val == entry.max_val) ? entry.max_val : (entry.max_val - 1);
                if (largest < 0 || largest > kMaxPaddingSize) return std::nullopt;
            }
        }
        scheme.packets[pkt] = std::move(list);
    }
    return scheme;
}

PaddingScheme PaddingScheme::default_scheme() {
    auto parsed = parse(reinterpret_cast<const uint8_t*>(kDefaultPaddingScheme.data()),
                        kDefaultPaddingScheme.size());
    return std::move(*parsed);
}

std::vector<int64_t> PaddingScheme::record_sizes(uint32_t pkt) const {
    std::vector<int64_t> out;
    auto it = packets.find(pkt);
    if (it == packets.end()) return out;
    out.reserve(it->second.size());
    for (const auto& entry : it->second) {
        if (entry.is_check) {
            out.push_back(kPaddingCheckMark);
        } else if (entry.min_val == entry.max_val) {
            out.push_back(entry.min_val);
        } else {
            uint64_t span = static_cast<uint64_t>(entry.max_val - entry.min_val);
            out.push_back(entry.min_val + static_cast<int64_t>(uniform_random_below(span)));
        }
    }
    return out;
}

PaddingSchemeCell::PaddingSchemeCell(PaddingScheme initial)
    : current_(std::make_shared<const PaddingScheme>(std::move(initial))) {}

std::shared_ptr<const PaddingScheme> PaddingSchemeCell::load() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return current_;
}

bool PaddingSchemeCell::update(const uint8_t* data, size_t len) {
    auto parsed = PaddingScheme::parse(data, len);
    if (!parsed.has_value()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    current_ = std::make_shared<const PaddingScheme>(std::move(*parsed));
    return true;
}

bool TransportIo::read_exact_deadline(uint8_t* buf, size_t len,
                                      std::chrono::steady_clock::time_point deadline) {
    size_t done = 0;
    while (done < len) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        auto rem_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        int timeout_ms = static_cast<int>(std::clamp<int64_t>(rem_ms, 1, kHandshakeDeadlineMs));
        set_read_timeout_ms(timeout_ms);
        ssize_t n = read_some(buf + done, len - done);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool TransportIo::write_all(const uint8_t* data, size_t len) {
    if (len == 0) return true;
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!flush_cork_locked()) return false;
    bool ok = write_locked(data, len);
    if (ok) note_io_activity();
    return ok;
}

bool FrameReader::fill(TransportIo& transport, size_t needed) {
    if (tail_ - head_ >= needed) return true;
    if (bytes_.capacity() - head_ < needed) {
        // Only an incomplete frame remains. Never grow for a consumed prefix.
        tail_ -= head_;
        if (head_ && tail_) std::memmove(bytes_.data(), bytes_.data() + head_, tail_);
        head_ = 0;
        if (needed > bytes_.capacity()) {
            bytes_.ensure_capacity(kFrameHeaderSize + kMaxFrameData, tail_);
        }
    }
    while (tail_ - head_ < needed) {
        ssize_t n = transport.read_some(bytes_.data() + tail_, bytes_.capacity() - tail_);
        if (n <= 0) return false;
        tail_ += static_cast<size_t>(n);
    }
    return true;
}

bool FrameReader::next(TransportIo& transport, FrameHeader& hdr, const uint8_t*& payload) {
    if (head_ == tail_) head_ = tail_ = 0;
    if (!fill(transport, kFrameHeaderSize)) return false;
    const uint8_t* raw = bytes_.data() + head_;
    hdr.command = raw[0];
    hdr.stream_id = (uint32_t(raw[1]) << 24) | (uint32_t(raw[2]) << 16) |
                    (uint32_t(raw[3]) << 8) | uint32_t(raw[4]);
    hdr.length = static_cast<uint16_t>((uint16_t(raw[5]) << 8) | uint16_t(raw[6]));
    const size_t total = kFrameHeaderSize + hdr.length;
    if (!fill(transport, total)) return false;
    payload = bytes_.data() + head_ + kFrameHeaderSize;
    head_ += total;
    return true;
}

bool TransportIo::flush_cork_locked() {
    if (cork_used_ == 0) return true;
    const size_t len = cork_used_;
    cork_used_ = 0;
    bool ok = write_locked(cork_buf_.data(), len);
    if (ok) note_io_activity();
    return ok;
}

bool TransportIo::flush_cork() {
    if (!batch_psh_) return true;
    std::lock_guard<std::mutex> lock(write_mutex_);
    return flush_cork_locked();
}

void TransportIo::release_cork_buffer() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    cork_used_ = 0;
    cork_buf_ = AlignedRawBuf{};
}

bool TransportIo::cork_psh_data(uint32_t sid, const uint8_t* data, size_t len,
                                bool& added_dirty) {
    added_dirty = false;
    if (len == 0) return true;
    if (!batch_psh_) {
        return send_psh_data(sid, data, len);
    }
    const size_t cap = kMaxBatchRecords * (kFrameHeaderSize + max_psh_data_);
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (cork_buf_.capacity() < cap) {
        cork_buf_.ensure_capacity(cap, cork_used_);
    }
    while (len > 0) {
        const size_t chunk = std::min(max_psh_data_, len);
        const size_t frame_sz = kFrameHeaderSize + chunk;
        if (cork_used_ + frame_sz > cap) {
            if (!flush_cork_locked()) return false;
        }
        auto hdr = encode_frame_header(CmdPsh, sid, static_cast<uint16_t>(chunk));
        std::memcpy(cork_buf_.data() + cork_used_, hdr.data(), kFrameHeaderSize);
        std::memcpy(cork_buf_.data() + cork_used_ + kFrameHeaderSize, data, chunk);
        cork_used_ += frame_sz;
        data += chunk;
        len -= chunk;
    }
    added_dirty = (cork_used_ > 0);
    return true;
}

bool TransportIo::cork_recv_tcp(uint32_t sid, int target_fd, int64_t& avail,
                                size_t& out_bytes, bool& got_eof, bool& added_dirty) {
    out_bytes = 0;
    got_eof = false;
    added_dirty = false;
    if (!batch_psh_) {
        uint8_t buf[16384];
        ssize_t n;
        do {
            n = ::recv(target_fd, buf, sizeof buf, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
            out_bytes = static_cast<size_t>(n);
            if (avail >= 0) avail -= static_cast<int64_t>(out_bytes);
            return send_psh_data(sid, buf, out_bytes);
        }
        if (n == 0) {
            got_eof = true;
            return true;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) got_eof = true;
        return true;
    }

    const size_t slot_stride = kFrameHeaderSize + max_psh_data_;
    const size_t cap = kMaxBatchRecords * slot_stride;
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (cork_buf_.capacity() < cap) {
        cork_buf_.ensure_capacity(cap, cork_used_);
    }
    if (cap - cork_used_ < 2 * slot_stride) {
        if (!flush_cork_locked()) return false;
    }

    // Reserve a 7-byte frame header gap before each payload slot so readv()
    // fills cork_buf_ directly without an intermediate scratch buffer or copy.
    iovec iov[kMaxBatchRecords];
    size_t offsets[kMaxBatchRecords];
    size_t pos = cork_used_;
    int nslots = 0;
    while (nslots < static_cast<int>(kMaxBatchRecords) && pos + slot_stride <= cap) {
        offsets[nslots] = pos;
        iov[nslots].iov_base = cork_buf_.data() + pos + kFrameHeaderSize;
        iov[nslots].iov_len = max_psh_data_;
        pos += slot_stride;
        ++nslots;
    }

    ssize_t n;
    do {
        n = ::readv(target_fd, iov, nslots);
    } while (n < 0 && errno == EINTR);
    if (n == 0) {
        got_eof = true;
        return true;
    }
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) got_eof = true;
        return true;
    }

    size_t rem = static_cast<size_t>(n);
    out_bytes = rem;
    if (avail >= 0) avail -= static_cast<int64_t>(rem);
    for (int i = 0; i < nslots && rem > 0; ++i) {
        const size_t chunk = std::min(rem, max_psh_data_);
        auto hdr = encode_frame_header(CmdPsh, sid, static_cast<uint16_t>(chunk));
        std::memcpy(cork_buf_.data() + offsets[i], hdr.data(), kFrameHeaderSize);
        cork_used_ = offsets[i] + kFrameHeaderSize + chunk;
        rem -= chunk;
    }
    added_dirty = (cork_used_ > 0);
    return true;
}

bool TransportIo::cork_recv_udp(uint32_t sid, int target_fd, const uint8_t* prefix,
                                size_t prefix_len, int64_t& avail,
                                AlignedRawBuf& fallback_scratch, size_t& out_bytes,
                                bool& added_dirty) {
    out_bytes = 0;
    added_dirty = false;
    const size_t hdr_len = prefix_len + 2;
    const size_t max_dgram = (max_psh_data_ > hdr_len) ? (max_psh_data_ - hdr_len) : 0;

    // Fast zero-copy path: when kqueue reports queued bytes <= max_dgram, the
    // next datagram cannot exceed max_dgram, so recv() writes straight into
    // cork_buf_ without touching fallback_scratch or risking truncation.
    if (batch_psh_ && avail >= 0 && static_cast<size_t>(avail) <= max_dgram) {
        const size_t cap = kMaxBatchRecords * (kFrameHeaderSize + max_psh_data_);
        std::lock_guard<std::mutex> lock(write_mutex_);
        if (cork_buf_.capacity() < cap) {
            cork_buf_.ensure_capacity(cap, cork_used_);
        }
        const size_t need = kFrameHeaderSize + hdr_len + static_cast<size_t>(avail);
        if (cork_used_ + need > cap) {
            if (!flush_cork_locked()) return false;
        }
        uint8_t* slot = cork_buf_.data() + cork_used_;
        ssize_t n;
        do {
            n = ::recv(target_fd, slot + kFrameHeaderSize + hdr_len, max_dgram, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return true;
        const size_t got = static_cast<size_t>(n);
        const size_t payload_len = hdr_len + got;
        auto fhdr = encode_frame_header(CmdPsh, sid, static_cast<uint16_t>(payload_len));
        std::memcpy(slot, fhdr.data(), kFrameHeaderSize);
        if (prefix_len > 0) {
            std::memcpy(slot + kFrameHeaderSize, prefix, prefix_len);
        }
        slot[kFrameHeaderSize + prefix_len] = static_cast<uint8_t>((got >> 8) & 0xFF);
        slot[kFrameHeaderSize + prefix_len + 1] = static_cast<uint8_t>(got & 0xFF);
        cork_used_ += kFrameHeaderSize + payload_len;
        out_bytes = got;
        avail -= static_cast<int64_t>(got);
        added_dirty = true;
        return true;
    }

    fallback_scratch.ensure_capacity(hdr_len + 65535);
    ssize_t n;
    do {
        n = ::recv(target_fd, fallback_scratch.data() + hdr_len, 65535, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) return true;
    const size_t got = static_cast<size_t>(n);
    if (prefix_len > 0) {
        std::memcpy(fallback_scratch.data(), prefix, prefix_len);
    }
    fallback_scratch.data()[prefix_len] = static_cast<uint8_t>((got >> 8) & 0xFF);
    fallback_scratch.data()[prefix_len + 1] = static_cast<uint8_t>(got & 0xFF);
    out_bytes = got;
    if (avail >= 0) avail -= static_cast<int64_t>(got);
    return cork_psh_data(sid, fallback_scratch.data(), hdr_len + got, added_dirty);
}

bool TransportIo::send_frame(uint8_t cmd, uint32_t sid, const uint8_t* data, size_t len) {
    if (len > kMaxFrameData) return false;
    auto hdr = encode_frame_header(cmd, sid, static_cast<uint16_t>(len));
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!flush_cork_locked()) return false;
    if (len == 0) {
        bool ok = write_locked(hdr.data(), hdr.size());
        if (ok) note_io_activity();
        return ok;
    }
    const size_t total = kFrameHeaderSize + len;
    reserve_tx(total);
    std::memcpy(tx_scratch_.data(), hdr.data(), kFrameHeaderSize);
    if (data != nullptr) {
        std::memcpy(tx_scratch_.data() + kFrameHeaderSize, data, len);
    } else {
        std::memset(tx_scratch_.data() + kFrameHeaderSize, 0, len);
    }
    bool ok = write_locked(tx_scratch_.data(), total);
    if (ok) note_io_activity();
    return ok;
}

bool TransportIo::send_psh_data(uint32_t sid, const uint8_t* data, size_t len) {
    if (len == 0) return true;
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!flush_cork_locked()) return false;
    // Never wait for more data or combine different callers. Each full
    // frame occupies one complete BoringSSL plaintext record.
    const size_t limit = batch_psh_ ? kMaxBatchRecords : 1;
    const size_t records = std::min(limit, 1 + (len - 1) / max_psh_data_);
    reserve_tx(records * (kFrameHeaderSize + max_psh_data_));
    while (len) {
        size_t used = 0;
        for (size_t i = 0; i < records && len; ++i) {
            const size_t chunk = std::min(max_psh_data_, len);
            auto hdr = encode_frame_header(CmdPsh, sid, static_cast<uint16_t>(chunk));
            std::memcpy(tx_scratch_.data() + used, hdr.data(), kFrameHeaderSize);
            std::memcpy(tx_scratch_.data() + used + kFrameHeaderSize, data, chunk);
            used += kFrameHeaderSize + chunk;
            data += chunk;
            len -= chunk;
        }
        if (!write_locked(tx_scratch_.data(), used)) return false;
        note_io_activity();
    }
    return true;
}

bool emit_padded_packet(TransportIo& transport, const uint8_t* packet, size_t len,
                        const std::vector<int64_t>& sizes) {
    const uint8_t* rest = packet;
    size_t rest_len = len;
    std::vector<uint8_t> rec;

    auto append_waste_chunk = [&](size_t waste_len) {
        auto hdr = encode_frame_header(CmdWaste, 0, static_cast<uint16_t>(waste_len));
        rec.insert(rec.end(), hdr.begin(), hdr.end());
        if (waste_len > 0) {
            rec.insert(rec.end(), waste_len, 0);
        }
    };

    for (int64_t s : sizes) {
        if (s == kPaddingCheckMark) {
            if (rest_len == 0) break;
            continue;
        }
        if (s < 0 || s > kMaxPaddingSize) return false;
        size_t size = static_cast<size_t>(s);

        if (rest_len > size) {
            if (!transport.write_all(rest, size)) return false;
            rest += size;
            rest_len -= size;
        } else if (rest_len > 0) {
            if (size > rest_len + kFrameHeaderSize) {
                size_t rem_wire = size - rest_len;
                rec.clear();
                rec.reserve(size);
                rec.insert(rec.end(), rest, rest + rest_len);
                while (rem_wire > kFrameHeaderSize) {
                    size_t pad_len = std::min<size_t>(kMaxFrameData, rem_wire - kFrameHeaderSize);
                    append_waste_chunk(pad_len);
                    rem_wire -= (kFrameHeaderSize + pad_len);
                }
                if (rem_wire == kFrameHeaderSize) {
                    append_waste_chunk(0);
                }
                if (!transport.write_all(rec.data(), rec.size())) return false;
            } else {
                if (!transport.write_all(rest, rest_len)) return false;
            }
            rest = nullptr;
            rest_len = 0;
        } else {
            rec.clear();
            if (size == 0) {
                append_waste_chunk(0);
            } else {
                size_t rem_pad = size;
                while (rem_pad > 0) {
                    size_t chunk = std::min<size_t>(kMaxFrameData, rem_pad);
                    append_waste_chunk(chunk);
                    rem_pad -= chunk;
                }
            }
            if (!transport.write_all(rec.data(), rec.size())) return false;
        }
    }

    if (rest_len > 0) {
        if (!transport.write_all(rest, rest_len)) return false;
    }
    return true;
}

// ------------------------------------------------------ PlainTcpTransport ---

PlainTcpTransport::PlainTcpTransport(int fd, std::vector<uint8_t> initial_read)
    : fd_(fd), rx_buf_(std::move(initial_read)), rx_pos_(0), rx_len_(rx_buf_.size()) {}

PlainTcpTransport::~PlainTcpTransport() {
    close();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

ssize_t PlainTcpTransport::read_some(uint8_t* buf, size_t cap) {
    if (cap == 0) return 0;
    if (rx_pos_ < rx_len_) {
        size_t n = std::min(cap, rx_len_ - rx_pos_);
        std::memcpy(buf, rx_buf_.data() + rx_pos_, n);
        rx_pos_ += n;
        return static_cast<ssize_t>(n);
    }
    for (;;) {
        if (closed_.load(std::memory_order_acquire)) return 0;
        if (cap >= kTransportRxBufSize) {
            ssize_t got = fd_read_some(fd_, buf, cap);
            if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                should_retry_idle_eagain()) {
                continue;
            }
            if (got > 0) note_io_activity();
            return got;
        }
        if (rx_buf_.size() < kTransportRxBufSize) {
            rx_buf_.resize(kTransportRxBufSize);
        }
        ssize_t got = fd_read_some(fd_, rx_buf_.data(), kTransportRxBufSize);
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
            should_retry_idle_eagain()) {
            continue;
        }
        if (got <= 0) return got;
        note_io_activity();
        size_t n = std::min(cap, static_cast<size_t>(got));
        std::memcpy(buf, rx_buf_.data(), n);
        rx_pos_ = n;
        rx_len_ = static_cast<size_t>(got);
        return static_cast<ssize_t>(n);
    }
}

bool PlainTcpTransport::write_locked(const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_acquire)) return false;
    return fd_write_all(fd_, data, len);
}

void PlainTcpTransport::close() {
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
}

void PlainTcpTransport::clear_read_timeout() {
    note_io_activity();
    steady_idle_mode_.store(true, std::memory_order_relaxed);
    set_session_idle_timeouts(fd_, kSessionIdleTimeoutMs);
}

void PlainTcpTransport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_relaxed);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

// ----------------------------------------------------------- TlsTransport ---

TlsTransport::TlsTransport(int fd, SSL* ssl, BIO* rbio, BIO* wbio, SSL_CTX* owned_ctx)
    : TransportIo(true), fd_(fd), ssl_(ssl), rbio_(rbio), wbio_(wbio), owned_ctx_(owned_ctx) {}

TlsTransport::~TlsTransport() {
    close();
    {
        std::lock_guard<std::mutex> lock(ssl_mutex_);
        if (ssl_) {
            SSL_free(ssl_);
            ssl_ = nullptr;
            rbio_ = nullptr;
            wbio_ = nullptr;
        }
        if (owned_ctx_) {
            SSL_CTX_free(owned_ctx_);
            owned_ctx_ = nullptr;
        }
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool TlsTransport::flush_wbio_locked(std::vector<uint8_t>& out, size_t& out_len) {
    out_len = 0;
    size_t pending = ::BIO_ctrl_pending(wbio_);
    if (pending == 0) return true;
    if (out.size() < pending) {
        out.resize(pending);
    }
    int got = ::BIO_read(wbio_, out.data(), static_cast<int>(pending));
    if (got <= 0) {
        return false;
    }
    out_len = static_cast<size_t>(got);
    return true;
}

bool TlsTransport::run_handshake(bool is_server) {
    uint8_t raw[16 * 1024];
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(kHandshakeDeadlineMs);

    for (;;) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        int rc = 0;
        int err = 0;
        size_t send_len = 0;
        {
            std::lock_guard<std::mutex> wlock(write_mutex_);
            {
                std::lock_guard<std::mutex> slock(ssl_mutex_);
                rc = is_server ? SSL_accept(ssl_) : SSL_connect(ssl_);
                if (rc != 1) err = SSL_get_error(ssl_, rc);
                if (!flush_wbio_locked(tx_sealed_, send_len)) return false;
            }
            if (send_len > 0 && !fd_write_all(fd_, tx_sealed_.data(), send_len)) {
                return false;
            }
        }
        if (rc == 1) return true;

        if (err == SSL_ERROR_WANT_READ) {
            ssize_t n = fd_read_some_deadline(fd_, raw, sizeof raw, deadline);
            if (n <= 0) return false;
            std::lock_guard<std::mutex> slock(ssl_mutex_);
            if (::BIO_write(rbio_, raw, static_cast<int>(n)) != static_cast<int>(n)) {
                return false;
            }
        } else if (err == SSL_ERROR_WANT_WRITE) {
            continue;
        } else {
            ERR_clear_error();
            return false;
        }
    }
}

std::shared_ptr<TlsTransport> TlsTransport::accept_server(int fd, SSL_CTX* server_ctx) {
    if (fd < 0 || !server_ctx) {
        return nullptr;
    }
    set_tcp_defaults(fd);
    set_socket_timeouts(fd, kHandshakeTimeoutMs);

    SSL* ssl = SSL_new(server_ctx);
    if (!ssl) {
        return nullptr;
    }
    BIO* rbio = ::BIO_new(::BIO_s_mem());
    BIO* wbio = ::BIO_new(::BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) ::BIO_free(rbio);
        if (wbio) ::BIO_free(wbio);
        SSL_free(ssl);
        return nullptr;
    }
    SSL_set_bio(ssl, rbio, wbio);

    auto transport =
        std::shared_ptr<TlsTransport>(new TlsTransport(fd, ssl, rbio, wbio, nullptr));
    if (!transport->run_handshake(/*is_server=*/true)) {
        transport->closed_.store(true, std::memory_order_release);
        transport->fd_ = -1;  // Caller closes `fd` after untracking it.
        return nullptr;
    }
    return transport;
}

std::shared_ptr<TlsTransport> TlsTransport::connect_client(int fd,
                                                           const AnyTlsLandingConfig& cfg) {
    if (fd < 0) return nullptr;
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ::close(fd);
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (!cfg.alpn.empty()) {
        std::vector<uint8_t> alpn_wire;
        for (const auto& proto : cfg.alpn) {
            if (proto.empty() || proto.size() > 255) {
                SSL_CTX_free(ctx);
                ::close(fd);
                return nullptr;
            }
            alpn_wire.push_back(static_cast<uint8_t>(proto.size()));
            alpn_wire.insert(alpn_wire.end(), proto.begin(), proto.end());
        }
        if (SSL_CTX_set_alpn_protos(ctx, alpn_wire.data(),
                                    static_cast<unsigned>(alpn_wire.size())) != 0) {
            SSL_CTX_free(ctx);
            ::close(fd);
            return nullptr;
        }
    }

    if (cfg.insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        if (!cfg.ca_pem.empty()) {
            if (!load_ca_pem_into_store(SSL_CTX_get_cert_store(ctx), cfg.ca_pem)) {
                SSL_CTX_free(ctx);
                ::close(fd);
                return nullptr;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ctx);
        }
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        ::close(fd);
        return nullptr;
    }

    std::string sni =
        strip_ipv6_brackets(cfg.server_name.empty() ? cfg.address : cfg.server_name);
    if (!sni.empty()) {
        int fam = dns_wire::ip_literal_family(sni);
        if (fam == 0) {
            SSL_set_tlsext_host_name(ssl, sni.c_str());
        }
        if (!cfg.insecure) {
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
            if (fam != 0) {
                X509_VERIFY_PARAM_set1_ip_asc(param, sni.c_str());
            } else {
                X509_VERIFY_PARAM_set1_host(param, sni.c_str(), sni.size());
            }
        }
    }

    BIO* rbio = ::BIO_new(::BIO_s_mem());
    BIO* wbio = ::BIO_new(::BIO_s_mem());
    if (!rbio || !wbio) {
        if (rbio) ::BIO_free(rbio);
        if (wbio) ::BIO_free(wbio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        ::close(fd);
        return nullptr;
    }
    SSL_set_bio(ssl, rbio, wbio);

    auto transport = std::shared_ptr<TlsTransport>(new TlsTransport(fd, ssl, rbio, wbio, ctx));
    if (!transport->run_handshake(/*is_server=*/false)) {
        return nullptr;
    }
    return transport;
}

ssize_t TlsTransport::read_some(uint8_t* buf, size_t cap) {
    if (cap == 0) return 0;
    const int capped = static_cast<int>(std::min<size_t>(cap, 1 << 20));
    uint8_t raw[32 * 1024];

    for (;;) {
        if (closed_.load(std::memory_order_acquire)) return 0;

        int n = 0;
        int err = 0;
        bool has_control_tx = false;
        {
            std::lock_guard<std::mutex> slock(ssl_mutex_);
            if (!ssl_) return 0;
            n = SSL_read(ssl_, buf, capped);
            if (n <= 0) {
                err = SSL_get_error(ssl_, n);
            }
            has_control_tx = (::BIO_ctrl_pending(wbio_) > 0);
        }

        if (has_control_tx) {
            std::lock_guard<std::mutex> wlock(write_mutex_);
            size_t control_len = 0;
            {
                std::lock_guard<std::mutex> slock(ssl_mutex_);
                if (ssl_) flush_wbio_locked(tx_sealed_, control_len);
            }
            if (control_len > 0 && !fd_write_all(fd_, tx_sealed_.data(), control_len)) {
                close();
                return -1;
            }
        }

        if (n > 0) return static_cast<ssize_t>(n);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        if (err != SSL_ERROR_WANT_READ) {
            ERR_clear_error();
            return -1;
        }

        ssize_t got = fd_read_some(fd_, raw, sizeof raw);
        if (got == 0) return 0;
        if (got < 0) {
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && should_retry_idle_eagain()) {
                continue;
            }
            return -1;
        }
        note_io_activity();

        {
            std::lock_guard<std::mutex> slock(ssl_mutex_);
            if (!ssl_ || ::BIO_write(rbio_, raw, static_cast<int>(got)) != static_cast<int>(got)) {
                return -1;
            }
        }
    }
}

bool TlsTransport::write_locked(const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_acquire)) return false;

    size_t offset = 0;
    while (offset < len) {
        size_t chunk = std::min<size_t>(kMaxBatchRecords * kMaxTlsPlain, len - offset);
        size_t sealed_len = 0;
        {
            std::lock_guard<std::mutex> slock(ssl_mutex_);
            if (!ssl_) return false;
            int w = SSL_write(ssl_, data + offset, static_cast<int>(chunk));
            if (w <= 0) {
                ERR_clear_error();
                return false;
            }
            offset += static_cast<size_t>(w);
            if (!flush_wbio_locked(tx_sealed_, sealed_len)) return false;
        }
        if (sealed_len > 0 && !fd_write_all(fd_, tx_sealed_.data(), sealed_len)) {
            close();
            return false;
        }
    }
    return true;
}

void TlsTransport::close() {
    if (!closed_.exchange(true, std::memory_order_acq_rel)) {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
        }
    }
}

void TlsTransport::clear_read_timeout() {
    note_io_activity();
    steady_idle_mode_.store(true, std::memory_order_relaxed);
    set_session_idle_timeouts(fd_, kSessionIdleTimeoutMs);
}

void TlsTransport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_relaxed);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

}  // namespace kerlico::anytls_internal
