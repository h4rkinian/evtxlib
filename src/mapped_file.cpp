// SPDX-License-Identifier: MIT
#include "evtx/mapped_file.hpp"

#include <cstdio>
#include <cstdlib>
#include <vector>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/mman.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace evtx {

#ifdef _WIN32

void mapped_file::open(const std::filesystem::path& p) {
    close();

    // FILE_SHARE_* with all three flags lets us read a log the Event Log
    // service currently holds open.
    HANDLE h = ::CreateFileW(p.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        throw io_error("cannot open " + p.string() + ": win32 error " + std::to_string(::GetLastError()));

    LARGE_INTEGER li{};
    if (!::GetFileSizeEx(h, &li)) {
        const auto err = ::GetLastError();
        ::CloseHandle(h);
        throw io_error("cannot size " + p.string() + ": win32 error " + std::to_string(err));
    }
    if (li.QuadPart == 0) {
        ::CloseHandle(h);
        throw io_error("file is empty: " + p.string());
    }

    HANDLE m = ::CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (m == nullptr) {
        const auto err = ::GetLastError();
        ::CloseHandle(h);
        throw io_error("cannot map " + p.string() + ": win32 error " + std::to_string(err));
    }

    void* view = ::MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    if (view == nullptr) {
        const auto err = ::GetLastError();
        ::CloseHandle(m);
        ::CloseHandle(h);
        throw io_error("cannot view " + p.string() + ": win32 error " + std::to_string(err));
    }

    data_    = static_cast<const std::uint8_t*>(view);
    size_    = static_cast<std::size_t>(li.QuadPart);
    handle_  = h;
    mapping_ = m;
}

void mapped_file::close() noexcept {
    if (data_ != nullptr && owned_ == nullptr) ::UnmapViewOfFile(data_);
    if (owned_ != nullptr) std::free(owned_);
    if (mapping_ != nullptr) ::CloseHandle(static_cast<HANDLE>(mapping_));
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) ::CloseHandle(static_cast<HANDLE>(handle_));
    data_ = nullptr; size_ = 0; handle_ = nullptr; mapping_ = nullptr; owned_ = nullptr;
}

#else // POSIX

void mapped_file::open(const std::filesystem::path& p) {
    close();

    int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) throw io_error("cannot open " + p.string());

    struct stat st{};
    if (::fstat(fd, &st) != 0) { ::close(fd); throw io_error("cannot stat " + p.string()); }
    if (st.st_size == 0)       { ::close(fd); throw io_error("file is empty: " + p.string()); }

    void* view = ::mmap(nullptr, static_cast<std::size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (view == MAP_FAILED) throw io_error("cannot map " + p.string());

    data_ = static_cast<const std::uint8_t*>(view);
    size_ = static_cast<std::size_t>(st.st_size);
}

void mapped_file::close() noexcept {
    if (data_ != nullptr && owned_ == nullptr) ::munmap(const_cast<std::uint8_t*>(data_), size_);
    if (owned_ != nullptr) std::free(owned_);
    data_ = nullptr; size_ = 0; handle_ = nullptr; mapping_ = nullptr; owned_ = nullptr;
}

#endif

} // namespace evtx
