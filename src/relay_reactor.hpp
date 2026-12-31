#pragma once

#include "wire.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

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

    struct Shard {
        Shard();
        ~Shard();

        uint64_t add(const void* owner, int fd, std::shared_ptr<Flow> flow, bool want_write);
        void update_interest(uint64_t id, int mask);
        void enable_write(uint64_t id);
        void close_owner_sync(const void* owner);

    private:
        struct Poller;
        struct Entry {
            const void* owner;
            int fd;
            int mask;
            std::shared_ptr<Flow> flow;
        };
        using Tasks = std::vector<std::function<void()>>;

        void post(std::function<void()> task);
        void run_pending(Tasks& work);
        void apply_interest(uint64_t id, Entry& entry, int mask);
        void retire(uint64_t id, Entry& entry, bool send_fin);
        void prune(const void* owner, int64_t now);
        void retire_all();
        void run();

        std::unique_ptr<Poller> poller_;
        CompactThread thread_;
        std::atomic<uint64_t> next_id_{1};
        std::mutex mu_;
        Tasks pending_;

        // Only the shard thread touches the flow table and scratch storage.
        FlatHashMap<uint64_t, Entry> entries_;
        AlignedRawBuf scratch_;
        bool stopping_{false};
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
