// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <span>
#include <string>

namespace evtx {

/// Decode UTF-16LE into UTF-8. Unpaired surrogates and truncated trailing
/// bytes are replaced with U+FFFD rather than rejected: event data from a
/// damaged file should still render.
std::string utf16le_to_utf8(std::span<const std::uint8_t> bytes);

/// Decode UTF-16LE, stopping at the first NUL code unit.
///
/// Providers routinely emit a StringType value out of a fixed-size buffer, so
/// the declared value size covers the terminator and whatever uninitialised
/// bytes follow it. Windows renders such a value up to the first NUL, and
/// matching that is what makes output comparable with Event Viewer and
/// wevtutil.
std::string utf16le_to_utf8_z(std::span<const std::uint8_t> bytes);

/// Decode `char_count` UTF-16LE code units starting at `bytes`.
std::string utf16le_to_utf8(std::span<const std::uint8_t> bytes, std::size_t char_count);

/// The same two decodings into an existing string, replacing its contents
/// and reusing its capacity -- for a caller that converts value after value.
void utf16le_to_utf8_into(std::string& out, std::span<const std::uint8_t> bytes);
void utf16le_to_utf8_z_into(std::string& out, std::span<const std::uint8_t> bytes);

/// Append one code point as UTF-8.
void append_utf8(std::string& out, std::uint32_t code_point);

/// Trim one trailing NUL code unit, if present. Name structures are stored
/// with a terminator that must not reach the output.
std::span<const std::uint8_t> drop_utf16_terminator(std::span<const std::uint8_t> bytes);

} // namespace evtx
