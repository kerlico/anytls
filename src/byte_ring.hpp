#pragma once

#include "kerlico/core/fast_containers.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>

namespace kerlico::anytls_internal {

inline constexpr size_t kStreamRxLimit = 4 << 20;     // 4 MiB per TCP stream

// Both ends guard this ring with their stream mutex. Callers retain any
// unwritten tail when the per-stream limit prevents a complete push.
class BoundedByteRing {
public:
    explicit BoundedByteRing(size_t max_cap = kStreamRxLimit) : max_cap_(max_cap) {}

    bool empty() const { return size_ == 0; }
    size_t size() const { return size_; }
    size_t free_space() const { return max_cap_ - size_; }

    uint8_t byte_at(size_t offset) const {
        return buf_[(head_ + offset) % buf_.capacity()];
    }

    size_t push_up_to(const uint8_t* data, size_t len) {
        size_t take = std::min(len, max_cap_ - size_);
        if (take == 0) return 0;
        if (size_ + take > buf_.capacity()) {
            grow(size_ + take);
        }
        const size_t cap = buf_.capacity();
        const size_t tail = (head_ + size_) % cap;
        const size_t first = std::min(take, cap - tail);
        std::memcpy(buf_.data() + tail, data, first);
        if (take > first) {
            std::memcpy(buf_.data(), data + first, take - first);
        }
        size_ += take;
        return take;
    }

    size_t pop(uint8_t* dst, size_t capacity) {
        if (size_ == 0 || capacity == 0) return 0;
        const size_t cap = buf_.capacity();
        const size_t take = std::min(capacity, size_);
        const size_t first = std::min(take, cap - head_);
        std::memcpy(dst, buf_.data() + head_, first);
        if (take > first) {
            std::memcpy(dst + first, buf_.data(), take - first);
        }
        consume(take);
        return take;
    }

    void consume(size_t n) {
        if (n >= size_) {
            size_ = 0;
            head_ = 0;
        } else {
            head_ = (head_ + n) % buf_.capacity();
            size_ -= n;
        }
    }

    void clear_and_release() {
        buf_.release();
        head_ = 0;
        size_ = 0;
    }

private:
    void grow(size_t min_cap) {
        const size_t old_cap = buf_.capacity();
        size_t new_cap = (old_cap == 0) ? 4096 : old_cap;
        while (new_cap < min_cap && new_cap < max_cap_) {
            new_cap = std::min(max_cap_, new_cap * 2);
        }
        AlignedRawBuf next(new_cap);
        if (size_ > 0) {
            const size_t first = std::min(size_, old_cap - head_);
            std::memcpy(next.data(), buf_.data() + head_, first);
            if (size_ > first) {
                std::memcpy(next.data() + first, buf_.data(), size_ - first);
            }
        }
        buf_ = std::move(next);
        head_ = 0;
    }

    size_t max_cap_;
    AlignedRawBuf buf_;
    size_t head_{0};
    size_t size_{0};
};

}  // namespace kerlico::anytls_internal
