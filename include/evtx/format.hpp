// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <cstddef>

// On-disk layout constants for the Windows XML Event Log (EVTX) format.
// Field offsets follow the format documentation in docs/FORMAT.md.
// All multi-byte values are little-endian.

namespace evtx {

// ---------------------------------------------------------------- file header
inline constexpr std::size_t   kFileHeaderSize      = 4096;  // whole header block
inline constexpr std::uint32_t kFileHeaderDeclSize  = 128;   // value of the header_size field
inline constexpr std::uint8_t  kFileSignature[8]    = {'E','l','f','F','i','l','e','\0'};
inline constexpr std::size_t   kFileChecksumRange   = 120;   // CRC32 covers bytes [0,120)

namespace file_offsets {
inline constexpr std::size_t signature              = 0;    // 8
inline constexpr std::size_t first_chunk_number     = 8;    // 8
inline constexpr std::size_t last_chunk_number      = 16;   // 8
inline constexpr std::size_t next_record_identifier = 24;   // 8
inline constexpr std::size_t header_size            = 32;   // 4
inline constexpr std::size_t minor_version          = 36;   // 2
inline constexpr std::size_t major_version          = 38;   // 2
inline constexpr std::size_t header_block_size      = 40;   // 2
inline constexpr std::size_t number_of_chunks       = 42;   // 4
// 46..119 unknown (74 bytes)
inline constexpr std::size_t file_flags             = 120;  // 4
inline constexpr std::size_t checksum               = 124;  // 4
} // namespace file_offsets

enum class file_flags : std::uint32_t {
    none     = 0x0000,
    is_dirty = 0x0001,  ///< records were written but the header was not updated
    is_full  = 0x0002,  ///< the log reached its configured maximum size
};

// --------------------------------------------------------------------- chunk
inline constexpr std::size_t   kChunkSize           = 65536;
inline constexpr std::size_t   kChunkHeaderSize     = 512;
inline constexpr std::uint32_t kChunkHeaderDeclSize = 128;
inline constexpr std::uint8_t  kChunkSignature[8]   = {'E','l','f','C','h','n','k','\0'};
inline constexpr std::size_t   kChunkDataOffset     = kChunkHeaderSize;  // first record

// The chunk header CRC32 covers bytes [0,120) and [128,512) -- it deliberately
// skips the 8 bytes holding the unknown/flags field and the checksum itself.
inline constexpr std::size_t kChunkChecksumPart1Begin = 0;
inline constexpr std::size_t kChunkChecksumPart1End   = 120;
inline constexpr std::size_t kChunkChecksumPart2Begin = 128;
inline constexpr std::size_t kChunkChecksumPart2End   = 512;

inline constexpr std::size_t kChunkStringTableCount   = 64;  // 64 x u32 at 128
inline constexpr std::size_t kChunkTemplateTableCount = 32;  // 32 x u32 at 384

namespace chunk_offsets {
inline constexpr std::size_t signature                    = 0;   // 8
inline constexpr std::size_t first_event_record_number     = 8;   // 8
inline constexpr std::size_t last_event_record_number      = 16;  // 8
inline constexpr std::size_t first_event_record_identifier = 24;  // 8
inline constexpr std::size_t last_event_record_identifier  = 32;  // 8
inline constexpr std::size_t header_size                   = 40;  // 4
inline constexpr std::size_t last_event_record_data_offset  = 44; // 4
inline constexpr std::size_t free_space_offset             = 48;  // 4
inline constexpr std::size_t event_records_checksum        = 52;  // 4
// 56..119 unknown (64 bytes)
inline constexpr std::size_t unknown_flags                = 120; // 4
inline constexpr std::size_t checksum                     = 124; // 4
inline constexpr std::size_t string_offsets                = 128; // 64 x 4
inline constexpr std::size_t template_offsets              = 384; // 32 x 4
} // namespace chunk_offsets

// -------------------------------------------------------------- event record
inline constexpr std::uint32_t kRecordSignature  = 0x0000'2a2a;  // "**\0\0"
inline constexpr std::size_t   kRecordHeaderSize = 24;  // signature..written_time
inline constexpr std::size_t   kRecordTrailerSize = 4;  // copy of size
inline constexpr std::size_t   kRecordMinSize    = kRecordHeaderSize + kRecordTrailerSize;

namespace record_offsets {
inline constexpr std::size_t signature  = 0;   // 4
inline constexpr std::size_t size       = 4;   // 4  (includes signature and trailer)
inline constexpr std::size_t identifier = 8;   // 8
inline constexpr std::size_t written_time = 16; // 8  FILETIME, UTC
inline constexpr std::size_t payload    = 24;  // binary XML
} // namespace record_offsets

// A record cannot be larger than the chunk that holds it.
inline constexpr std::uint32_t kRecordMaxSize = kChunkSize - kChunkHeaderSize;

// ------------------------------------------------------------ binary XML
enum class bxml_token : std::uint8_t {
    end_of_file             = 0x00,
    open_start_element      = 0x01,
    close_start_element     = 0x02,
    close_empty_element     = 0x03,
    end_element             = 0x04,
    value                   = 0x05,
    attribute               = 0x06,
    cdata_section           = 0x07,
    char_reference          = 0x08,
    entity_reference        = 0x09,
    pi_target               = 0x0a,
    pi_data                 = 0x0b,
    template_instance       = 0x0c,
    normal_substitution     = 0x0d,
    optional_substitution   = 0x0e,
    fragment_header         = 0x0f,
};

/// Set on a token byte to mean "more data follows" -- an attribute list for
/// open_start_element, another list entry for attribute, more content for the
/// rest.
inline constexpr std::uint8_t kTokenMoreDataFlag = 0x40;
inline constexpr std::uint8_t kTokenMask         = 0x0f;

inline constexpr bxml_token token_of(std::uint8_t b) noexcept {
    return static_cast<bxml_token>(b & kTokenMask);
}
inline constexpr bool token_has_more(std::uint8_t b) noexcept {
    return (b & kTokenMoreDataFlag) != 0;
}

// --------------------------------------------------------------- value types
inline constexpr std::uint8_t kValueArrayFlag = 0x80;

enum class value_type : std::uint8_t {
    null_type       = 0x00,
    string_type     = 0x01,  ///< UTF-16LE, no terminator
    ansi_string     = 0x02,  ///< codepage string, no terminator
    int8_type       = 0x03,
    uint8_type      = 0x04,
    int16_type      = 0x05,
    uint16_type     = 0x06,
    int32_type      = 0x07,
    uint32_type     = 0x08,
    int64_type      = 0x09,
    uint64_type     = 0x0a,
    real32_type     = 0x0b,
    real64_type     = 0x0c,
    bool_type       = 0x0d,  ///< 32-bit, 0 or 1
    binary_type     = 0x0e,
    guid_type       = 0x0f,
    size_type       = 0x10,  ///< 32- or 64-bit, decided by data size
    filetime_type   = 0x11,
    systemtime_type = 0x12,  ///< 16-byte SYSTEMTIME
    sid_type        = 0x13,
    hex_int32_type  = 0x14,
    hex_int64_type  = 0x15,
    evt_handle      = 0x20,
    bin_xml_type    = 0x21,  ///< nested binary XML fragment
    evt_xml         = 0x23,
};

inline constexpr bool is_array(std::uint8_t t) noexcept { return (t & kValueArrayFlag) != 0; }
inline constexpr value_type base_type(std::uint8_t t) noexcept {
    return static_cast<value_type>(t & static_cast<std::uint8_t>(~kValueArrayFlag));
}

const char* to_string(value_type t) noexcept;
const char* to_string(bxml_token t) noexcept;

} // namespace evtx
