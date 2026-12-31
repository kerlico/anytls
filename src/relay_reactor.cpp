#include "relay_reactor.hpp"

#include <cerrno>
#include <condition_variable>
#include <fcntl.h>
#include <system_error>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico::anytls_internal {

using Shard = AnyTlsRelayReactor::Shard;

// Token zero always denotes the command pipe. Ready events carry a
// registration token so a recycled descriptor cannot address a new flow.
struct Shard::Poller {
    struct Event {
        uint64_t id;
        int mask;
        int64_t available;
    };

    Poller() {
#ifdef __linux__
        poll_ = ::epoll_create1(EPOLL_CLOEXEC);
#else
        poll_ = ::kqueue();
#endif
        if (poll_ < 0 || ::pipe(wake_) != 0 || !set_nonblocking(wake_[0]) ||
            !set_nonblocking(wake_[1]) || !watch(wake_[0], 0, 0, kEvRead)) {
            const int error = errno;
            close_poll();
            throw std::system_error(error, std::generic_category());
        }
    }

    Poller(const Poller&) = delete;
    Poller& operator=(const Poller&) = delete;
    ~Poller() { close_poll(); }

    void notify() const {
        while (::write(wake_[1], "x", 1) < 0 && errno == EINTR) {}
    }

    void drain() const {
        char buf[128];
        while (::read(wake_[0], buf, sizeof(buf)) > 0) {}
    }

    int wait(bool idle) {
#ifdef __linux__
        return ::epoll_wait(poll_, events_, kBatch, idle ? -1 : 1000);
#else
        timespec timeout{1, 0};
        return ::kevent(poll_, nullptr, 0, events_, kBatch, idle ? nullptr : &timeout);
#endif
    }

    Event event(int i) const {
        const auto& ev = events_[i];
#ifdef __linux__
        const int mask = ((ev.events & EPOLLIN) ? kEvRead : 0) |
                         ((ev.events & EPOLLOUT) ? kEvWrite : 0) |
                         ((ev.events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) ? kEvErr : 0);
        return {ev.data.u64, mask, -1};
#else
        const int mask = (ev.filter == EVFILT_READ ? kEvRead : kEvWrite) |
                         ((ev.flags & (EV_ERROR | EV_EOF)) ? kEvErr : 0);
        return {reinterpret_cast<uintptr_t>(ev.udata), mask, ev.data};
#endif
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

private:
    static constexpr int kBatch = 64;
#ifdef __linux__
    epoll_event events_[kBatch];
#else
    struct kevent events_[kBatch];
#endif
    int poll_{-1};
    int wake_[2]{-1, -1};

    static bool set_nonblocking(int fd) noexcept {
        int flags = ::fcntl(fd, F_GETFL, 0);
        return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    void close_poll() {
        for (int fd : {wake_[0], wake_[1], poll_}) {
            if (fd >= 0) ::close(fd);
        }
    }
};

Shard::Shard() : poller_(std::make_unique<Poller>()) {
    thread_ = CompactThread([this] { run(); });
}

Shard::~Shard() {
    post([this] { stopping_ = true; });
    if (thread_.joinable()) thread_.join();
}

uint64_t Shard::add(const void* owner, int fd, std::shared_ptr<Flow> flow, bool want_write) {
    const uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
    post([this, owner, id, fd, flow = std::move(flow), want_write] {
        if (stopping_ || flow->expired(now_sec())) {
            flow->retire(false);
            return;
        }
        const int mask = kEvRead | (want_write ? kEvWrite : 0);
        if (poller_->watch(fd, id, 0, mask)) {
            entries_.try_emplace(id, Entry{owner, fd, mask, std::move(flow)});
        } else {
            flow->retire(false);
        }
    });
    return id;
}

void Shard::update_interest(uint64_t id, int mask) {
    if (id == 0) return;
    post([this, id, mask] {
        auto* entry = entries_.find(id);
        if (!entry) return;
        apply_interest(id, *entry, mask);
    });
}

void Shard::enable_write(uint64_t id) {
    if (id == 0) return;
    post([this, id] {
        auto* entry = entries_.find(id);
        if (entry) apply_interest(id, *entry, entry->mask | kEvWrite);
    });
}

void Shard::apply_interest(uint64_t id, Entry& entry, int mask) {
    if (entry.mask == mask) return;
    if (mask == kRetire || !poller_->watch(entry.fd, id, entry.mask, mask)) {
        retire(id, entry, false);
        return;
    }
    entry.mask = mask;
}

void Shard::close_owner_sync(const void* owner) {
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

void Shard::post(std::function<void()> task) {
    bool wake = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        wake = pending_.empty();
        pending_.push_back(std::move(task));
    }
    if (wake) poller_->notify();
}

void Shard::run_pending(Tasks& work) {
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

void Shard::retire(uint64_t id, Entry& entry, bool send_fin) {
    poller_->watch(entry.fd, id, entry.mask, 0);
    auto flow = std::move(entry.flow);
    entries_.erase(id);
    if (flow) flow->retire(send_fin);
}

void Shard::prune(const void* owner, int64_t now) {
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

void Shard::retire_all() {
    SmallVec<uint64_t, 32> ids;
    entries_.for_each([&](uint64_t id, const Entry&) { ids.push_back(id); });
    for (uint64_t id : ids) {
        if (auto* entry = entries_.find(id)) retire(id, *entry, false);
    }
}

static void flush_batch(AnyTlsRelayReactor::CorkList& dirty) {
    for (size_t i = 0; i < dirty.size(); ++i) dirty[i]->flush_cork();
    dirty.clear();
}

void Shard::run() {
    Tasks work;
    int64_t last_check = 0;
    while (!stopping_) {
        const int count = poller_->wait(entries_.empty());
        if (count < 0 && errno == EINTR) continue;
        const int64_t now = now_sec();
        CorkList dirty;
        bool woke = false;
        for (int i = 0; i < count; ++i) {
            const auto [id, mask, available] = poller_->event(i);
            if (id == 0) {
                woke = true;
                continue;
            }
            auto* entry = entries_.find(id);
            if (!entry) continue;
            const int current = entry->mask;
            const int next = entry->flow->on_event(mask, available, now, scratch_, dirty);
            if (next == kRetire) {
                // Flush the final payload before retire() can send CmdFin.
                flush_batch(dirty);
                if (auto* live = entries_.find(id)) retire(id, *live, true);
            } else if (next != current) {
                if (auto* live = entries_.find(id)) apply_interest(id, *live, next);
            }
        }
        flush_batch(dirty);
        if (woke) {
            poller_->drain();
            run_pending(work);
        }
        if (now != last_check) {
            prune(nullptr, now);
            last_check = now;
        }
    }

    retire_all();
    run_pending(work);
    retire_all();
}

}  // namespace kerlico::anytls_internal
