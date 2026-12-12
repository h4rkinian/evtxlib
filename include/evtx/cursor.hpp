// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/error.hpp"
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <type_traits>

namespace evtx {

/// Zero-copy, bounds-checked little-endian reader over a byte range.
///
/// Every read is checked against the end of the range before any byte is
/// touched, so a truncated or hostile file can only ever produce a
/// parse_error -- never an out-of-bounds read. `base_offset` lets errors be
/// reported in whole-file coordinates while the span itself is chunk-local.
class cursor {
public:
    cursor() = default;

    explicit cursor(std::span<const std::uint8_t> data, std::uint64_t base_offset = 0) noexcept
        : data_(data), base_(base_offset) {}

    std::size_t position() const noexcept { return pos_; }
    std::size_t size() const noexcept { return data_.size(); }
    std::size_t remaining() const noexcept { return data_.size() - pos_; }
    bool eof() const noexcept { return pos_ >= data_.size(); }
    std::uint64_t file_offset() const noexcept { return base_ + pos_; }
    std::span<const std::uint8_t> all() const noexcept { return data_; }

    void seek(std::size_t p) {
        if (p > data_.size()) fail(errc::out_of_bounds, "seek past end");
        pos_ = p;
    }

    void skip(std::size_t n) {
        require(n);
        pos_ += n;
    }

    /// True if `n` more bytes are available.
    bool has(std::size_t n) const noexcept { return n <= data_.size() - pos_; }

    void require(std::size_t n) const {
        if (!has(n)) fail(errc::truncated, "need " + std::to_string(n) + " byte(s), have " + std::to_string(remaining()));
    }

    /// Read a trivially-copyable little-endian scalar.
    template <class T>
    T read() {
        static_assert(std::is_trivially_copyable_v<T>, "scalar must be trivially copyable");
        require(sizeof(T));
        T v{};
        std::memcpy(&v, data_.data() + pos_, sizeof(T));
        pos_ += sizeof(T);
        return v;  // little-endian host assumed; see note in structs.hpp
    }

    /// Peek a scalar without advancing.
    template <class T>
    T peek() const {
        static_assert(std::is_trivially_copyable_v<T>, "scalar must be trivially copyable");
        require(sizeof(T));
        T v{};
        std::memcpy(&v, data_.data() + pos_, sizeof(T));
        return v;
    }

    std::uint8_t  u8()  { return read<std::uint8_t>(); }
    std::uint16_t u16() { return read<std::uint16_t>(); }
    std::uint32_t u32() { return read<std::uint32_t>(); }
    std::uint64_t u64() { return read<std::uint64_t>(); }
    std::int8_t   i8()  { return read<std::int8_t>(); }
    std::int16_t  i16() { return read<std::int16_t>(); }
    std::int32_t  i32() { return read<std::int32_t>(); }
    std::int64_t  i64() { return read<std::int64_t>(); }

    /// Borrow `n` raw bytes and advance.
    std::span<const std::uint8_t> bytes(std::size_t n) {
        require(n);
        auto s = data_.subspan(pos_, n);
        pos_ += n;
        return s;
    }

    /// Borrow a sub-range without advancing. Used for structures that are
    /// referenced by absolute chunk offset rather than read sequentially.
    std::span<const std::uint8_t> at(std::size_t offset, std::size_t n) const {
        if (offset > data_.size() || n > data_.size() - offset)
            fail(errc::out_of_bounds, "range [" + std::to_string(offset) + "+" + std::to_string(n) + "] outside span");
        return data_.subspan(offset, n);
    }

    [[noreturn]] void fail(errc code, const std::string& msg) const {
        throw parse_error(code, base_ + pos_, std::string(to_string(code)) + " at 0x" + hex(base_ + pos_) + ": " + msg);
    }

private:
    static std::string hex(std::uint64_t v);

    std::span<const std::uint8_t> data_{};
    std::size_t pos_ = 0;
    std::uint64_t base_ = 0;
};

} // namespace evtx
