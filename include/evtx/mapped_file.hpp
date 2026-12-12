// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/error.hpp"
#include <cstdint>
#include <filesystem>
#include <span>

namespace evtx {

/// Read-only memory map of a file. On Windows the file is opened with full
/// share flags so a live log under C:\Windows\System32\winevt\Logs can be read
/// while the Event Log service holds it open.
class mapped_file {
public:
    mapped_file() = default;
    explicit mapped_file(const std::filesystem::path& p) { open(p); }
    ~mapped_file() { close(); }

    mapped_file(const mapped_file&) = delete;
    mapped_file& operator=(const mapped_file&) = delete;
    mapped_file(mapped_file&& other) noexcept { steal(other); }
    mapped_file& operator=(mapped_file&& other) noexcept {
        if (this != &other) { close(); steal(other); }
        return *this;
    }

    void open(const std::filesystem::path& p);
    void close() noexcept;

    bool is_open() const noexcept { return data_ != nullptr; }
    std::size_t size() const noexcept { return size_; }
    std::span<const std::uint8_t> bytes() const noexcept { return {data_, size_}; }

private:
    void steal(mapped_file& o) noexcept {
        data_ = o.data_; size_ = o.size_; handle_ = o.handle_; mapping_ = o.mapping_; owned_ = o.owned_;
        o.data_ = nullptr; o.size_ = 0; o.handle_ = nullptr; o.mapping_ = nullptr; o.owned_ = nullptr;
    }

    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    void* handle_ = nullptr;   // HANDLE to the file (Windows)
    void* mapping_ = nullptr;  // HANDLE to the section (Windows)
    void* owned_ = nullptr;    // heap buffer when mapping is unavailable
};

} // namespace evtx
