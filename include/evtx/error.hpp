// SPDX-License-Identifier: MIT
#pragma once
#include <stdexcept>
#include <string>
#include <cstdint>

namespace evtx {

enum class errc {
    ok = 0,
    io_error,
    too_small,
    bad_file_signature,
    bad_chunk_signature,
    bad_record_signature,
    truncated,
    out_of_bounds,
    bad_header_size,
    chunk_count_mismatch,
    bad_record_size,
    unsupported_version,
    bad_token,
    bad_value_type,
    template_not_found,
    string_not_found,
    recursion_limit,
    /// A template's substitutions disagree with the record's values: the
    /// template does not belong to this record. Nothing decoded with it can
    /// be trusted, so lenient decoding returns an empty tree for this one.
    template_mismatch,
};

const char* to_string(errc e) noexcept;

/// Thrown on malformed input. Carries the byte offset so a caller can isolate
/// the damage to a single record and keep going.
class parse_error : public std::runtime_error {
public:
    parse_error(errc code, std::uint64_t offset, const std::string& what_arg)
        : std::runtime_error(what_arg), code_(code), offset_(offset) {}

    errc code() const noexcept { return code_; }
    std::uint64_t offset() const noexcept { return offset_; }

private:
    errc code_;
    std::uint64_t offset_;
};

/// Thrown for host/OS failures (file cannot be opened or mapped).
class io_error : public std::runtime_error {
public:
    explicit io_error(const std::string& what_arg) : std::runtime_error(what_arg) {}
};

} // namespace evtx
