#pragma once

#include "wire.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <fcntl.h>
#include <functional>
#include <memory>
#include <mutex>
#include <system_error>
#include <unistd.h>
#include <vector>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico::anytls_internal {

struct AnyTlsTrafficCounters {
    TrafficCounters handles;
    void add_up(size_t n) const noexcept { credit(handles.uplink, n); }
    void add_down(size_t n) const noexcept { credit(handles.downlink, n); }

private:
    static void credit(const std::shared_ptr<std::atomic<uint64_t>> (&arr)[3],
                       size_t n) noexcept {
        for (const auto& h : arr) {
            if (h) h->fetch_add(n, std::memory_order_relaxed);
        }
    }
};

// Reference-counted event loop shared by live AnyTlsInbound instances.
// All substreams and UoT legs belonging to one carrier session (`owner`) pin
// to the same shard so their downlink writes coalesce into one corked batch.
class AnyTlsRelayReactor {
public:
    enum EventMask : int {
        kEvRead = 1,
        kEvWrite = 2,
        kEvErr = 4,
        kRetire = -1,
    };

    using CorkList = SmallVec<std::shared_ptr<TransportIo>, 8>;

    static void mark_cork_dirty(CorkList& dirty, const std::shared_ptr<TransportIo>& t) {
        if (!t) return;
        for (size_t i = 0; i < dirty.size(); ++i) {
            if (dirty[i].get() == t.get()) return;
        }
        dirty.push_back(t);
    }

    struct Flow {
        virtual ~Flow() = default;
        // Returns updated interest mask (kEvRead | kEvWrite), or kRetire to close.
        virtual int on_event(int events, int64_t available, int64_t now_sec,
                             AlignedRawBuf& scratch, CorkList& dirty) = 0;
        virtual bool expired(int64_t now_sec) const = 0;
        // Called on the shard thread after removing `fd` from the poller.
        virtual void retire(bool send_fin) = 0;
    };

    static std::shared_ptr<AnyTlsRelayReactor> acquire() {
        static std::mutex mu;
        static std::weak_ptr<AnyTlsRelayReactor> weak;
        std::lock_guard<std::mutex> lock(mu);
        auto r = weak.lock();
        if (!r) weak = r = std::make_shared<AnyTlsRelayReactor>();
        return r;
    }

    static int64_t now_sec() noexcept {
        using namespace std::chrono;
        return duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
    }

    static bool set_nonblocking(int fd) noexcept {
        int flags = ::fcntl(fd, F_GETFL, 0);
        return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    struct Shard {
        Shard() {
#ifdef __linux__
            poll_ = ::epoll_create1(EPOLL_CLOEXEC);
#else
            poll_ = ::kqueue();
#endif
            try {
                if (poll_ < 0 || ::pipe(wake_) != 0 || !set_nonblocking(wake_[0]) ||
                    !set_nonblocking(wake_[1]) || !watch(wake_[0], 0, 0, kEvRead)) {
                    throw std::system_error(errno, std::generic_category());
                }
                thread_ = CompactThread([this] { run(); });
            } catch (...) {
                close_poll();
                throw;
            }
        }

        ~Shard() {
            post([this] { stopping_ = true; });
            if (thread_.joinable()) thread_.join();
            close_poll();
        }

        uint64_t add(const void* owner, int fd, std::shared_ptr<Flow> flow, bool want_write) {
            const uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
            post([this, owner, id, fd, flow = std::move(flow), want_write] {
                if (stopping_ || flow->expired(now_sec())) {
                    flow->retire(false);
                    return;
                }
                const int mask = kEvRead | (want_write ? kEvWrite : 0);
                if (watch(fd, id, 0, mask)) {
                    entries_.try_emplace(id, Entry{owner, fd, mask, std::move(flow)});
                } else {
                    flow->retire(false);
                }
            });
            return id;
        }

        void update_interest(uint64_t id, int mask) {
            if (id == 0) return;
            post([this, id, mask] {
                auto* entry = entries_.find(id);
                if (!entry) return;
                if (mask == kRetire) {
                    retire(id, *entry, false);
                    return;
                }
                if (!watch(entry->fd, id, entry->mask, mask)) {
                    retire(id, *entry, false);
                    return;
                }
                entry->mask = mask;
            });
        }

        void enable_write(uint64_t id) {
            if (id == 0) return;
            post([this, id] {
                auto* entry = entries_.find(id);
                if (!entry || (entry->mask & kEvWrite)) return;
                const int next = entry->mask | kEvWrite;
                if (!watch(entry->fd, id, entry->mask, next)) {
                    retire(id, *entry, false);
                    return;
                }
                entry->mask = next;
            });
        }

        void close_owner_sync(const void* owner) {
            if (thread_.is_current_thread()) {
                prune(owner, 0);
                return;
            }
            std::mutex done_mu;
            std::condition_variable done_cv;
            bool done = false;
            post([&] {
                prune(owner, 0);
                std::lock_guard<std::mutex> lock(done_mu);
                done = true;
                done_cv.notify_all();
            });
            std::unique_lock<std::mutex> lock(done_mu);
            done_cv.wait(lock, [&] { return done; });
        }

    private:
        struct Entry {
            const void* owner;
            int fd;
            int mask;
            std::shared_ptr<Flow> flow;
        };

        int poll_{-1};
        int wake_[2]{-1, -1};
        CompactThread thread_;
        std::atomic<uint64_t> next_id_{1};
        std::mutex mu_;
        std::vector<std::function<void()>> pending_;
        FlatHashMap<uint64_t, Entry> entries_;
        AlignedRawBuf scratch_;
        bool stopping_{false};

        void close_poll() {
            for (int fd : {wake_[0], wake_[1], poll_}) {
                if (fd >= 0) ::close(fd);
            }
        }

        void post(std::function<void()> task) {
            bool wake = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                wake = pending_.empty();
                pending_.push_back(std::move(task));
            }
            if (wake) {
                while (::write(wake_[1], "x", 1) < 0 && errno == EINTR) {}
            }
        }

        bool watch(int fd, uint64_t id, int old_mask, int new_mask) {
            if (old_mask == new_mask) return true;
            int rc;
#ifdef __linux__
            epoll_event ev{};
            ev.data.u64 = id;
            if (new_mask & kEvRead) ev.events |= EPOLLIN;
            if (new_mask & kEvWrite) ev.events |= EPOLLOUT;
            int op = (new_mask == 0) ? EPOLL_CTL_DEL
                   : (old_mask == 0) ? EPOLL_CTL_ADD
                                     : EPOLL_CTL_MOD;
            do {
                rc = ::epoll_ctl(poll_, op, fd, &ev);
            } while (rc < 0 && errno == EINTR);
#else
            struct kevent changes[2];
            int n = 0;
            if ((old_mask ^ new_mask) & kEvRead) {
                EV_SET(&changes[n++], fd, EVFILT_READ,
                       (new_mask & kEvRead) ? EV_ADD : EV_DELETE, 0, 0,
                       reinterpret_cast<void*>(id));
            }
            if ((old_mask ^ new_mask) & kEvWrite) {
                EV_SET(&changes[n++], fd, EVFILT_WRITE,
                       (new_mask & kEvWrite) ? EV_ADD : EV_DELETE, 0, 0,
                       reinterpret_cast<void*>(id));
            }
            do {
                rc = ::kevent(poll_, changes, n, nullptr, 0, nullptr);
            } while (rc < 0 && errno == EINTR);
#endif
            return rc == 0;
        }

        void retire(uint64_t id, Entry& entry, bool send_fin) {
            watch(entry.fd, id, entry.mask, 0);
            auto flow = std::move(entry.flow);
            entries_.erase(id);
            if (flow) flow->retire(send_fin);
        }

        void prune(const void* owner, int64_t now) {
            SmallVec<uint64_t, 32> remove;
            entries_.for_each([&](uint64_t id, const Entry& e) {
                if (owner ? (owner == e.owner) : e.flow->expired(now)) {
                    remove.push_back(id);
                }
            });
            for (uint64_t id : remove) {
                if (auto* entry = entries_.find(id)) {
                    retire(id, *entry, false);
                }
            }
        }

        void run() {
            std::vector<std::function<void()>> work;
            int64_t last_check = 0;
            while (!stopping_) {
#ifdef __linux__
                epoll_event events[64];
                int count = ::epoll_wait(poll_, events, 64, entries_.empty() ? -1 : 1000);
#else
                struct kevent events[64];
                timespec timeout{1, 0};
                int count = ::kevent(poll_, nullptr, 0, events, 64,
                                     entries_.empty() ? nullptr : &timeout);
#endif
                if (count < 0 && errno == EINTR) continue;
                const int64_t now = now_sec();
                CorkList dirty;
                bool woke = false;
                for (int i = 0; i < count; ++i) {
#ifdef __linux__
                    const uint64_t id = events[i].data.u64;
                    const uint32_t f = events[i].events;
                    int ev = ((f & EPOLLIN) ? kEvRead : 0) |
                             ((f & EPOLLOUT) ? kEvWrite : 0) |
                             ((f & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) ? kEvErr : 0);
                    const int64_t avail = -1;
#else
                    const uint64_t id = reinterpret_cast<uintptr_t>(events[i].udata);
                    int ev = (events[i].filter == EVFILT_READ ? kEvRead : kEvWrite) |
                             ((events[i].flags & (EV_ERROR | EV_EOF)) ? kEvErr : 0);
                    const int64_t avail = events[i].data;
#endif
                    if (id == 0) {
                        woke = true;
                        continue;
                    }
                    auto* entry = entries_.find(id);
                    if (!entry) continue;
                    int next = entry->flow->on_event(ev, avail, now, scratch_, dirty);
                    if (next == kRetire) {
                        for (size_t k = 0; k < dirty.size(); ++k) {
                            dirty[k]->flush_cork();
                        }
                        dirty.clear();
                        if (auto* still = entries_.find(id)) {
                            retire(id, *still, true);
                        }
                    } else if (next != entry->mask) {
                        if (!watch(entry->fd, id, entry->mask, next)) {
                            retire(id, *entry, false);
                        } else {
                            entry->mask = next;
                        }
                    }
                }
                for (size_t k = 0; k < dirty.size(); ++k) {
                    dirty[k]->flush_cork();
                }
                if (woke) {
                    char buf[128];
                    while (::read(wake_[0], buf, sizeof(buf)) > 0) {}
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        work.swap(pending_);
                    }
                    for (auto& task : work) {
                        task();
                        task = {};
                    }
                    work.clear();
                }
                if (now != last_check) {
                    prune(nullptr, now);
                    last_check = now;
                }
            }
            SmallVec<uint64_t, 32> rest;
            entries_.for_each([&](uint64_t id, const Entry&) { rest.push_back(id); });
            for (uint64_t id : rest) {
                if (auto* entry = entries_.find(id)) {
                    retire(id, *entry, false);
                }
            }
            {
                std::lock_guard<std::mutex> lock(mu_);
                work.swap(pending_);
            }
            for (auto& task : work) {
                task();
                task = {};
            }
            work.clear();
            rest.clear();
            entries_.for_each([&](uint64_t id, const Entry&) { rest.push_back(id); });
            for (uint64_t id : rest) {
                if (auto* entry = entries_.find(id)) {
                    retire(id, *entry, false);
                }
            }
        }
    };

    Shard& shard(const void* owner) {
        std::lock_guard<std::mutex> lock(mu_);
        auto& ptr = shards_[(reinterpret_cast<uintptr_t>(owner) >> 6) % shards_.size()];
        if (!ptr) ptr = std::make_unique<Shard>();
        return *ptr;
    }

    void close_owner_sync(const void* owner) {
        Shard* s = nullptr;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto& ptr = shards_[(reinterpret_cast<uintptr_t>(owner) >> 6) % shards_.size()];
            s = ptr.get();
        }
        if (s) s->close_owner_sync(owner);
    }

private:
    std::mutex mu_;
    std::array<std::unique_ptr<Shard>, 4> shards_;
};

}  // namespace kerlico::anytls_internal
