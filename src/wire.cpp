#include "wire.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/bio.h>
#include <openssl/chacha.h>
#include <openssl/crypto.h>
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
    struct ChaChaRng {
        uint8_t key[32]{};
        uint8_t nonce[12]{};
        uint8_t buf[256]{};
        size_t pos{sizeof buf};
        uint32_t counter{0};
        bool seeded{false};

        bool next_u64(uint64_t& out) {
            if (!seeded) {
                if (RAND_bytes(key, sizeof key) != 1 || RAND_bytes(nonce, sizeof nonce) != 1) {
                    return false;
                }
                seeded = true;
            }
            if (pos + 8 > sizeof buf) {
                static constexpr uint8_t kZeros[256]{};
                CRYPTO_chacha_20(buf, kZeros, sizeof buf, key, nonce, counter);
                counter += static_cast<uint32_t>(sizeof buf / 64);
                pos = 0;
            }
            std::memcpy(&out, buf + pos, 8);
            pos += 8;
            return true;
        }
    };
    thread_local ChaChaRng rng;
    const uint64_t zone = std::numeric_limits<uint64_t>::max() -
                          (std::numeric_limits<uint64_t>::max() % bound);
    for (;;) {
        uint64_t val = 0;
        if (!rng.next_u64(val)) return 0;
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

std::optional<std::vector<PaddingSizeEntry>> parse_size_list(std::string_view text) {
    if (text.empty()) return std::nullopt;
    std::vector<PaddingSizeEntry> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        if (out.size() >= kMaxPaddingIntervalsPerPacket) return std::nullopt;
        size_t comma = text.find(',', pos);
        std::string_view item =
            (comma == std::string_view::npos) ? text.substr(pos) : text.substr(pos, comma - pos);
        while (!item.empty() && (item.back() == '\r' || item.back() == ' ')) {
            item.remove_suffix(1);
        }
        while (!item.empty() && item.front() == ' ') {
            item.remove_prefix(1);
        }
        if (item.empty()) return std::nullopt;
        if (item == "c") {
            out.push_back(PaddingSizeEntry{true, 0, 0});
        } else {
            size_t dash = item.find('-');
            if (dash == std::string_view::npos ||
                item.find('-', dash + 1) != std::string_view::npos) {
                return std::nullopt;
            }
            auto a = parse_go_int(std::string(item.substr(0, dash)));
            auto b = parse_go_int(std::string(item.substr(dash + 1)));
            if (!a.has_value() || !b.has_value() || *a <= 0 || *b <= 0) {
                return std::nullopt;
            }
            int64_t lo = std::min(*a, *b);
            int64_t hi = std::max(*a, *b);
            if (hi > kMaxPaddingPacketBytes) return std::nullopt;
            out.push_back(PaddingSizeEntry{false, lo, hi});
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    if (out.empty()) return std::nullopt;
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

bool fd_writev_list_all(int fd, iovec* iov, int iov_cnt) {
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
    return fd_writev_list_all(fd, iov, iov_cnt);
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
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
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
    if (!data || len == 0 || len > kMaxPaddingSchemeBytes) return std::nullopt;
    size_t line_count = 1;
    for (size_t i = 0; i < len; ++i) {
        if (data[i] == '\n' && ++line_count > kMaxPaddingSchemeLines) {
            return std::nullopt;
        }
    }

    auto kv = parse_string_map(data, len);
    if (kv.empty() || kv.size() > kMaxPaddingSchemeLines) return std::nullopt;
    auto stop_it = kv.find("stop");
    if (stop_it == kv.end()) return std::nullopt;
    auto stop_val = parse_go_int(stop_it->second);
    if (!stop_val.has_value() || *stop_val < 0 ||
        *stop_val > static_cast<int64_t>(kMaxPaddingStop)) {
        return std::nullopt;
    }

    PaddingScheme scheme;
    scheme.raw.assign(data, data + len);
    uint8_t digest[MD5_DIGEST_LENGTH];
    MD5(data, len, digest);
    scheme.md5 = hex_encode(digest, sizeof digest);
    scheme.stop = static_cast<uint32_t>(*stop_val);

    size_t total_intervals = 0;
    int64_t scheme_total_bytes = 0;
    for (const auto& [k, v] : kv) {
        if (k == "stop") continue;
        auto parsed_k = parse_go_int(k);
        if (!parsed_k.has_value()) continue;
        if (*parsed_k < 0 || *parsed_k > static_cast<int64_t>(kMaxPaddingStop)) {
            return std::nullopt;
        }
        uint32_t pkt = static_cast<uint32_t>(*parsed_k);
        if (std::to_string(pkt) != k) return std::nullopt;

        auto list_opt = parse_size_list(v);
        if (!list_opt.has_value()) return std::nullopt;
        auto& list = *list_opt;
        if (pkt == 0 && !list.empty() && list.front().is_check) {
            return std::nullopt;
        }
        total_intervals += list.size();
        if (total_intervals > kMaxPaddingTotalIntervals) return std::nullopt;

        int64_t pkt_total_bytes = 0;
        for (const auto& entry : list) {
            if (!entry.is_check) {
                int64_t largest =
                    (entry.min_val == entry.max_val) ? entry.max_val : (entry.max_val - 1);
                if (largest <= 0 || largest > kMaxPaddingPacketBytes) return std::nullopt;
                if (pkt_total_bytes > kMaxPaddingPacketBytes - largest) return std::nullopt;
                pkt_total_bytes += largest;
            }
        }
        if (scheme_total_bytes > kMaxPaddingSize - pkt_total_bytes) return std::nullopt;
        scheme_total_bytes += pkt_total_bytes;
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
    : fd_(fd), rx_pos_(0), rx_len_(initial_read.size()) {
    if (!initial_read.empty()) {
        rx_buf_.ensure_capacity(initial_read.size());
        std::memcpy(rx_buf_.data(), initial_read.data(), initial_read.size());
    }
}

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
        rx_buf_.ensure_capacity(kTransportRxBufSize);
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
    enter_steady_idle_mode(fd_, kSessionIdleTimeoutMs);
}

void PlainTcpTransport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_release);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

// ------------------------------------------------------------ Tls13Cipher ---

namespace {

bool tls13_hkdf_expand_label_stack(const EVP_MD* md, const uint8_t* secret, size_t secret_len,
                                   const char* label, size_t label_len, uint8_t* out,
                                   size_t out_len) noexcept {
    // RFC 8446 §7.1: length(2) | len("tls13 " + label)(1) | "tls13 " | label | ctx_len(1)=0
    uint8_t info[64];
    const size_t full_label_len = 6 + label_len;
    if (full_label_len > 255 || 4 + full_label_len > sizeof info) return false;
    info[0] = static_cast<uint8_t>((out_len >> 8) & 0xFF);
    info[1] = static_cast<uint8_t>(out_len & 0xFF);
    info[2] = static_cast<uint8_t>(full_label_len);
    std::memcpy(info + 3, "tls13 ", 6);
    std::memcpy(info + 9, label, label_len);
    info[3 + full_label_len] = 0;
    return HKDF_expand(out, out_len, md, secret, secret_len, info, 4 + full_label_len) == 1;
}

}  // namespace

bool Tls13Cipher::init(uint16_t suite_id, const uint8_t* traffic_secret, size_t secret_len,
                       uint64_t initial_seq) noexcept {
    cleanup();
    switch (suite_id) {
        case 0x1301:  // TLS_AES_128_GCM_SHA256
            md = EVP_sha256();
            aead = EVP_aead_aes_128_gcm();
            hash_len = 32;
            key_len = 16;
            break;
        case 0x1302:  // TLS_AES_256_GCM_SHA384
            md = EVP_sha384();
            aead = EVP_aead_aes_256_gcm();
            hash_len = 48;
            key_len = 32;
            break;
        case 0x1303:  // TLS_CHACHA20_POLY1305_SHA256
            md = EVP_sha256();
            aead = EVP_aead_chacha20_poly1305();
            hash_len = 32;
            key_len = 32;
            break;
        default:
            return false;
    }
    if (!traffic_secret || secret_len != hash_len) return false;
    std::memcpy(secret, traffic_secret, hash_len);
    seq = initial_seq;
    if (!derive_and_install_key()) {
        cleanup();
        return false;
    }
    return true;
}

bool Tls13Cipher::derive_and_install_key() noexcept {
    uint8_t key[32]{};
    if (!tls13_hkdf_expand_label_stack(md, secret, hash_len, "key", 3, key, key_len) ||
        !tls13_hkdf_expand_label_stack(md, secret, hash_len, "iv", 2, iv, 12)) {
        OPENSSL_cleanse(key, sizeof key);
        return false;
    }
    if (active) {
        EVP_AEAD_CTX_cleanup(&ctx);
        active = false;
    }
    const bool ok = EVP_AEAD_CTX_init(&ctx, aead, key, key_len, 16, nullptr) == 1;
    OPENSSL_cleanse(key, sizeof key);
    if (!ok) return false;
    std::memcpy(&iv_lo, iv, 4);
    std::memcpy(&iv_hi, iv + 4, 8);
    active = true;
    return true;
}

bool Tls13Cipher::advance_key_update() noexcept {
    if (!active) return false;
    uint8_t next[EVP_MAX_MD_SIZE]{};
    if (!tls13_hkdf_expand_label_stack(md, secret, hash_len, "traffic upd", 11, next,
                                       hash_len)) {
        OPENSSL_cleanse(next, sizeof next);
        return false;
    }
    std::memcpy(secret, next, hash_len);
    OPENSSL_cleanse(next, sizeof next);
    seq = 0;
    return derive_and_install_key();
}

void Tls13Cipher::cleanup() noexcept {
    if (active) {
        EVP_AEAD_CTX_cleanup(&ctx);
        active = false;
    }
    OPENSSL_cleanse(secret, sizeof secret);
    OPENSSL_cleanse(iv, sizeof iv);
    iv_lo = 0;
    iv_hi = 0;
    seq = 0;
}

void Tls13Cipher::make_nonce(uint64_t s, uint8_t out[12]) const noexcept {
    std::memcpy(out, &iv_lo, 4);
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    const uint64_t hi = iv_hi ^ __builtin_bswap64(s);
    std::memcpy(out + 4, &hi, 8);
#else
    for (int i = 0; i < 8; ++i) {
        out[4 + i] = iv[4 + i] ^ static_cast<uint8_t>(s >> (56 - i * 8));
    }
#endif
}

size_t Tls13Cipher::seal_record(uint8_t* __restrict dst, uint8_t content_type,
                                const uint8_t* __restrict payload, size_t len) noexcept {
    if (!active || len > kMaxTlsPlain || seq == UINT64_MAX) return 0;
    const size_t sealed_len = len + 1 + 16;
    dst[0] = 23;
    dst[1] = 0x03;
    dst[2] = 0x03;
    dst[3] = static_cast<uint8_t>((sealed_len >> 8) & 0xFF);
    dst[4] = static_cast<uint8_t>(sealed_len & 0xFF);

    uint8_t nonce[12];
    make_nonce(seq, nonce);
    size_t extra_len = 0;
    if (EVP_AEAD_CTX_seal_scatter(&ctx, dst + 5, dst + 5 + len, &extra_len, 17, nonce, 12,
                                  payload, len, &content_type, 1, dst, 5) != 1 ||
        extra_len != 17) {
        return 0;
    }
    ++seq;
    return 5 + sealed_len;
}

bool Tls13Cipher::open_record_inplace(uint8_t* __restrict rec, size_t rec_len,
                                      uint8_t& content_type, size_t& out_plain_len) noexcept {
    if (!active || rec_len < 5 + 17 || seq == UINT64_MAX) return false;
    const size_t sealed_len = rec_len - 5;
    if (sealed_len > 16640) return false;
    const size_t inner_len = sealed_len - 16;
    uint8_t nonce[12];
    make_nonce(seq, nonce);
    uint8_t* pt = rec + 5;
    if (EVP_AEAD_CTX_open_gather(&ctx, pt, nonce, 12, pt, inner_len, pt + inner_len, 16,
                                 rec, 5) != 1) {
        return false;
    }
    ++seq;
    size_t pos = inner_len;
    if (pt[pos - 1] != 0) [[likely]] {
        content_type = pt[pos - 1];
        out_plain_len = pos - 1;
        return true;
    }
    while (pos > 0 && pt[pos - 1] == 0) {
        --pos;
    }
    if (pos == 0) return false;
    content_type = pt[pos - 1];
    out_plain_len = pos - 1;
    return true;
}

// ----------------------------------------------------------- TlsTransport ---

TlsTransport::TlsTransport(int fd, SSL* ssl, BIO* rbio, BIO* wbio, SSL_CTX* owned_ctx)
    : TransportIo(true), fd_(fd), ssl_(ssl), rbio_(rbio), wbio_(wbio), owned_ctx_(owned_ctx) {}

TlsTransport::~TlsTransport() {
    close();
    rx_tls13_.cleanup();
    tx_tls13_.cleanup();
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

bool TlsTransport::flush_wbio_locked(AlignedRawBuf& out, size_t& out_len) {
    out_len = 0;
    size_t pending = ::BIO_ctrl_pending(wbio_);
    if (pending == 0) return true;
    out.ensure_capacity(pending);
    int got = ::BIO_read(wbio_, out.data(), static_cast<int>(pending));
    if (got <= 0) {
        return false;
    }
    out_len = static_cast<size_t>(got);
    return true;
}

bool TlsTransport::try_enable_direct_tls13(bool is_server) {
    if (!ssl_ || SSL_version(ssl_) != TLS1_3_VERSION) return false;
    if (::BIO_ctrl_pending(wbio_) != 0 || SSL_pending(ssl_) != 0) return false;
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl_);
    const uint16_t suite_id = cipher ? SSL_CIPHER_get_protocol_id(cipher) : 0;
    if (suite_id != 0x1301 && suite_id != 0x1302 && suite_id != 0x1303) return false;

    bssl::Span<const uint8_t> rsec;
    bssl::Span<const uint8_t> wsec;
    if (!bssl::SSL_get_traffic_secrets(ssl_, &rsec, &wsec)) return false;

    const uint64_t rseq = SSL_get_read_sequence(ssl_);
    const uint64_t wseq = SSL_get_write_sequence(ssl_);
    if (!rx_tls13_.init(suite_id, rsec.data(), rsec.size(), rseq) ||
        !tx_tls13_.init(suite_id, wsec.data(), wsec.size(), wseq)) {
        rx_tls13_.cleanup();
        tx_tls13_.cleanup();
        return false;
    }

    const uint8_t* leftover = nullptr;
    size_t leftover_len = 0;
    if (::BIO_mem_contents(rbio_, &leftover, &leftover_len) == 1 && leftover_len > 0) {
        rx_wire_.ensure_capacity(std::max<size_t>(65664, leftover_len));
        std::memcpy(rx_wire_.data(), leftover, leftover_len);
        rx_wire_pos_ = 0;
        rx_wire_len_ = leftover_len;
    }

    is_server_ = is_server;
    direct_tls13_ = true;
    SSL_free(ssl_);
    ssl_ = nullptr;
    rbio_ = nullptr;
    wbio_ = nullptr;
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
                if (rc == 1 && is_server && SSL_version(ssl_) == TLS1_3_VERSION) {
                    // Flush deferred post-handshake NewSessionTicket records into wbio_
                    // before switching to direct TLS 1.3 record AEAD and freeing SSL*.
                    SSL_write(ssl_, nullptr, 0);
                }
                if (rc != 1) err = SSL_get_error(ssl_, rc);
                if (!flush_wbio_locked(tx_wire_, send_len)) return false;
            }
            if (send_len > 0 && !fd_write_all(fd_, tx_wire_.data(), send_len)) {
                return false;
            }
            if (rc == 1) {
                std::lock_guard<std::mutex> slock(ssl_mutex_);
                try_enable_direct_tls13(is_server);
                return true;
            }
        }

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

SSL_CTX* TlsTransport::build_client_ctx(const AnyTlsLandingConfig& cfg) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (!cfg.alpn.empty()) {
        std::vector<uint8_t> alpn_wire;
        for (const auto& proto : cfg.alpn) {
            if (proto.empty() || proto.size() > 255) {
                SSL_CTX_free(ctx);
                return nullptr;
            }
            alpn_wire.push_back(static_cast<uint8_t>(proto.size()));
            alpn_wire.insert(alpn_wire.end(), proto.begin(), proto.end());
        }
        if (SSL_CTX_set_alpn_protos(ctx, alpn_wire.data(),
                                    static_cast<unsigned>(alpn_wire.size())) != 0) {
            SSL_CTX_free(ctx);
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
                return nullptr;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ctx);
        }
    }
    return ctx;
}

std::shared_ptr<TlsTransport> TlsTransport::connect_client(int fd,
                                                           const AnyTlsLandingConfig& cfg,
                                                           SSL_CTX* shared_ctx) {
    if (fd < 0) return nullptr;
    SSL_CTX* owned_ctx = nullptr;
    SSL_CTX* ctx = shared_ctx;
    if (!ctx) {
        owned_ctx = build_client_ctx(cfg);
        ctx = owned_ctx;
    }
    if (!ctx) {
        ::close(fd);
        return nullptr;
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        if (owned_ctx) SSL_CTX_free(owned_ctx);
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
        if (owned_ctx) SSL_CTX_free(owned_ctx);
        ::close(fd);
        return nullptr;
    }
    SSL_set_bio(ssl, rbio, wbio);

    auto transport = std::shared_ptr<TlsTransport>(new TlsTransport(fd, ssl, rbio, wbio, owned_ctx));
    if (!transport->run_handshake(/*is_server=*/false)) {
        return nullptr;
    }
    return transport;
}

bool TlsTransport::handle_tls13_alert(const uint8_t* data, size_t len, ssize_t& result) {
    if (len != 2 || !hs_buf_.empty()) {
        result = -1;
        return true;
    }
    const uint8_t level = data[0];
    const uint8_t desc = data[1];
    if (level == 1 && desc == 0) {  // warning close_notify
        result = 0;
        return true;
    }
    if (level == 1 && desc == 90) {  // warning user_canceled (RFC 8446 interop)
        if (++consec_warnings_ > 4) {
            result = -1;
            return true;
        }
        return false;
    }
    result = -1;
    return true;
}

bool TlsTransport::handle_tls13_handshake_bytes(const uint8_t* data, size_t len) {
    if (len == 0 || hs_buf_.size() + len > 65536) return false;
    hs_buf_.insert(hs_buf_.end(), data, data + len);

    while (hs_buf_.size() >= 4) {
        const uint8_t msg_type = hs_buf_[0];
        const size_t msg_len =
            (size_t(hs_buf_[1]) << 16) | (size_t(hs_buf_[2]) << 8) | size_t(hs_buf_[3]);
        if (msg_len > 65532) return false;
        const size_t total = 4 + msg_len;
        if (hs_buf_.size() < total) break;
        const uint8_t* body = hs_buf_.data() + 4;

        if (msg_type == 4) {  // NewSessionTicket (client-only)
            if (is_server_ || msg_len < 9) return false;
            size_t p = 8;  // lifetime(4) + age_add(4)
            const size_t nonce_len = body[p++];
            if (p + nonce_len + 2 > msg_len) return false;
            p += nonce_len;
            const size_t ticket_len = (size_t(body[p]) << 8) | body[p + 1];
            p += 2;
            if (p + ticket_len + 2 > msg_len) return false;
            p += ticket_len;
            const size_t ext_len = (size_t(body[p]) << 8) | body[p + 1];
            p += 2;
            if (p + ext_len != msg_len) return false;
            hs_buf_.erase(hs_buf_.begin(), hs_buf_.begin() + static_cast<long>(total));
            continue;
        }

        if (msg_type == 24) {  // KeyUpdate (RFC 8446 §4.6.3)
            if (msg_len != 1 || hs_buf_.size() != total) return false;
            const uint8_t flag = body[0];
            if (flag != 0 && flag != 1) return false;
            hs_buf_.clear();
            if (++consec_key_updates_ > 32) return false;
            if (!rx_tls13_.advance_key_update()) return false;
            if (flag == 1) {  // SSL_KEY_UPDATE_REQUESTED
                std::lock_guard<std::mutex> wlock(write_mutex_);
                if (closed_.load(std::memory_order_acquire)) return false;
                if (!flush_cork_locked()) {
                    close();
                    return false;
                }
                static constexpr uint8_t kReply[5] = {24, 0, 0, 1, 0};
                uint8_t rec[5 + 5 + 1 + 16];
                const size_t rec_len = tx_tls13_.seal_record(rec, 22, kReply, sizeof kReply);
                if (rec_len == 0 || !tx_tls13_.advance_key_update() ||
                    !fd_write_all(fd_, rec, rec_len)) {
                    close();
                    return false;
                }
                note_io_activity();
            }
            return true;
        }

        return false;
    }
    return true;
}

ssize_t TlsTransport::read_some_tls13(uint8_t* buf, size_t cap) {
    if (plain_pos_ < plain_end_) {
        const size_t n = std::min(cap, plain_end_ - plain_pos_);
        std::memcpy(buf, rx_wire_.data() + plain_pos_, n);
        plain_pos_ += n;
        if (plain_pos_ == plain_end_) plain_pos_ = plain_end_ = 0;
        return static_cast<ssize_t>(n);
    }

    for (;;) {
        if (closed_.load(std::memory_order_acquire)) return 0;

        while (rx_wire_len_ - rx_wire_pos_ >= 5) {
            uint8_t* rec = rx_wire_.data() + rx_wire_pos_;
            const size_t avail = rx_wire_len_ - rx_wire_pos_;
            const uint8_t outer_type = rec[0];
            const size_t body_len = (size_t(rec[3]) << 8) | size_t(rec[4]);
            if (outer_type == 20 && rec[1] == 0x03 && rec[2] == 0x03 && body_len == 1) {
                if (!hs_buf_.empty()) return -1;
                if (avail < 6) break;
                if (rec[5] != 0x01 || ++consec_empty_or_ctrl_ > 32) return -1;
                rx_wire_pos_ += 6;
                continue;
            }
            if (outer_type != 23 || rec[1] != 0x03 || rec[2] != 0x03 || body_len < 17 ||
                body_len > 16640) {
                return -1;
            }
            const size_t rec_len = 5 + body_len;
            if (avail < rec_len) break;

            uint8_t inner_ct = 0;
            size_t plain_len = 0;
            if (!rx_tls13_.open_record_inplace(rec, rec_len, inner_ct, plain_len)) {
                return -1;
            }
            rx_wire_pos_ += rec_len;

            if (inner_ct != 22 && !hs_buf_.empty()) {
                return -1;
            }
            if (inner_ct == 23) {  // ApplicationData
                if (plain_len == 0) {
                    if (++consec_empty_or_ctrl_ > 32) return -1;
                    continue;
                }
                consec_warnings_ = 0;
                consec_key_updates_ = 0;
                consec_empty_or_ctrl_ = 0;
                const size_t n = std::min(cap, plain_len);
                std::memcpy(buf, rec + 5, n);
                if (n < plain_len) {
                    plain_pos_ = static_cast<size_t>((rec + 5 + n) - rx_wire_.data());
                    plain_end_ = static_cast<size_t>((rec + 5 + plain_len) - rx_wire_.data());
                }
                return static_cast<ssize_t>(n);
            }
            if (++consec_empty_or_ctrl_ > 32) return -1;
            if (inner_ct == 21) {  // Alert
                ssize_t res = 0;
                if (handle_tls13_alert(rec + 5, plain_len, res)) return res;
                continue;
            }
            if (inner_ct == 22) {  // Handshake
                if (!handle_tls13_handshake_bytes(rec + 5, plain_len)) return -1;
                continue;
            }
            return -1;
        }

        const size_t rem = rx_wire_len_ - rx_wire_pos_;
        if (rx_wire_pos_ > 0) {
            if (rem > 0) std::memmove(rx_wire_.data(), rx_wire_.data() + rx_wire_pos_, rem);
            rx_wire_pos_ = 0;
            rx_wire_len_ = rem;
        }
        const size_t want_cap = std::max<size_t>(kTransportRxBufSize + 16645, rem + 16645);
        rx_wire_.ensure_capacity(want_cap, rem);
        ssize_t got = fd_read_some(fd_, rx_wire_.data() + rx_wire_len_,
                                   rx_wire_.capacity() - rx_wire_len_);
        if (got == 0) {
            return (rx_wire_len_ == 0 && hs_buf_.empty()) ? 0 : -1;
        }
        if (got < 0) {
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && should_retry_idle_eagain()) {
                continue;
            }
            return -1;
        }
        note_io_activity();
        rx_wire_len_ += static_cast<size_t>(got);
    }
}

bool TlsTransport::write_locked_tls13(const uint8_t* data, size_t len) {
    if (closed_.load(std::memory_order_acquire)) return false;
    constexpr size_t kMaxRecWire = 5 + kMaxTlsPlain + 1 + 16;
    const size_t max_batch = std::min<size_t>(kMaxBatchRecords, 1 + (len - 1) / kMaxTlsPlain);
    tx_wire_.ensure_capacity(max_batch * kMaxRecWire);

    size_t offset = 0;
    while (offset < len) {
        size_t used = 0;
        for (size_t i = 0; i < kMaxBatchRecords && offset < len; ++i) {
            const size_t chunk = std::min<size_t>(kMaxTlsPlain, len - offset);
            const size_t n =
                tx_tls13_.seal_record(tx_wire_.data() + used, 23, data + offset, chunk);
            if (n == 0) {
                close();
                return false;
            }
            used += n;
            offset += chunk;
        }
        if (!fd_write_all(fd_, tx_wire_.data(), used)) {
            close();
            return false;
        }
    }
    return true;
}

ssize_t TlsTransport::read_some(uint8_t* buf, size_t cap) {
    if (cap == 0) return 0;
    if (direct_tls13_) return read_some_tls13(buf, cap);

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
                if (ssl_) flush_wbio_locked(tx_wire_, control_len);
            }
            if (control_len > 0 && !fd_write_all(fd_, tx_wire_.data(), control_len)) {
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
    if (direct_tls13_) return write_locked_tls13(data, len);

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
            if (!flush_wbio_locked(tx_wire_, sealed_len)) return false;
        }
        if (sealed_len > 0 && !fd_write_all(fd_, tx_wire_.data(), sealed_len)) {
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
    enter_steady_idle_mode(fd_, kSessionIdleTimeoutMs);
}

void TlsTransport::set_read_timeout_ms(int timeout_ms) {
    steady_idle_mode_.store(false, std::memory_order_release);
    set_socket_rcv_timeout(fd_, timeout_ms);
}

}  // namespace kerlico::anytls_internal
