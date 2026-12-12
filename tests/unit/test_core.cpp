// SPDX-License-Identifier: MIT
// Building blocks: checksums, times, text, values, parsing of user input.
#include "framework.hpp"

#include "evtx/crc32.hpp"
#include "evtx/csv.hpp"
#include "evtx/cursor.hpp"
#include "evtx/filter.hpp"
#include "evtx/pe.hpp"
#include "evtx/record.hpp"
#include "evtx/unicode.hpp"
#include "evtx/value.hpp"

#include <cstring>
#include <string>
#include <vector>

TEST(crc32_known_vector) {
    const char* s = "123456789";
    CHECK_EQ(evtx::crc32(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s), 9)), 0xCBF43926u);
    // Incremental equals one-shot.
    std::uint32_t st = evtx::crc32_begin();
    st = evtx::crc32_update(st, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s), 4));
    st = evtx::crc32_update(st, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s) + 4, 5));
    CHECK_EQ(evtx::crc32_final(st), 0xCBF43926u);
}

TEST(crc32_matches_bytewise_reference_at_every_length_and_offset) {
    // The 8-bytes-at-a-time loop and its byte tail must agree with the plain
    // definition for every length and starting alignment, and when a range
    // is fed in two pieces split anywhere (as the chunk header CRC is).
    std::vector<std::uint8_t> data(300);
    std::uint32_t seed = 0x12345678u;
    for (auto& b : data) {
        seed = seed * 1103515245u + 12345u;
        b = static_cast<std::uint8_t>(seed >> 24);
    }
    const auto reference = [](const std::uint8_t* p, std::size_t n) {
        std::uint32_t c = 0xFFFFFFFFu;
        for (std::size_t i = 0; i < n; ++i) {
            c ^= p[i];
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        return c ^ 0xFFFFFFFFu;
    };
    for (std::size_t offset = 0; offset < 8; ++offset) {
        for (std::size_t length = 0; length + offset <= 140; ++length) {
            const std::uint8_t* p = data.data() + offset;
            const std::uint32_t want = reference(p, length);
            CHECK_EQ(evtx::crc32(std::span<const std::uint8_t>(p, length)), want);
            const std::size_t split = length / 3;
            std::uint32_t st = evtx::crc32_begin();
            st = evtx::crc32_update(st, std::span<const std::uint8_t>(p, split));
            st = evtx::crc32_update(st, std::span<const std::uint8_t>(p + split, length - split));
            CHECK_EQ(evtx::crc32_final(st), want);
        }
    }
}

TEST(deferred_values_read_exactly_as_decoded_ones) {
    // Every type that can be deferred, edge cases included: a deferred value
    // must write out, copy and decode to exactly what decoding at once gives.
    const auto utf16 = [](const char* s) {
        std::vector<std::uint8_t> b;
        for (; *s; ++s) { b.push_back(static_cast<std::uint8_t>(*s)); b.push_back(0); }
        return b;
    };
    const std::vector<std::pair<std::uint8_t, std::vector<std::uint8_t>>> cases = {
        {0x01, {'A', 0, 'b', 0, 0, 0, 'x', 0}},          // ends at the first NUL
        {0x01, {0xE9, 0x00, 'z', 0}},                    // not ASCII
        {0x01, {0x00, 0xD8, 'a', 0}},                    // lone high surrogate
        {0x01, {'a', 0, 'b'}},                           // odd trailing byte
        {0x01, {}},
        {0x01, utf16("C:\\Windows\\System32\\wevtutil.exe")},
        {0x0F, {0x5f, 0x38, 0x70, 0x57, 0x2a, 0xc2, 0xe0, 0x43, 0xbf, 0x4c, 0x06, 0xf5, 0x69, 0x8f, 0xfb, 0xd9}},
        {0x0F, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},    // one byte short
        {0x13, {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}},
        {0x13, {1, 2, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}},  // declares two sub-authorities
        {0x13, {1, 0, 1, 2, 3, 4, 5, 6}},                // authority past 32 bits
        {0x11, {0x00, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01}},
        {0x11, {1, 2, 3}},                               // too short: reads as 0
    };
    for (const auto& [type, bytes] : cases) {
        CHECK(evtx::value::can_defer(type));
        const evtx::value eager = evtx::value::decode(type, bytes);
        const evtx::value lazy = evtx::value::deferred(type, bytes);
        CHECK(lazy.is_deferred());
        CHECK(lazy.type() == eager.type());
        CHECK(!lazy.is_null());
        CHECK(!lazy.is_array());
        std::string scratch = "left over from an earlier value";
        CHECK_EQ(std::string(lazy.deferred_text(scratch)), eager.to_string());
        CHECK(lazy.is_deferred());  // writing it out does not decode it
        const evtx::value copy = lazy;
        CHECK_EQ(copy.to_string(), eager.to_string());
        CHECK_EQ(std::get<std::string>(lazy.data()), std::get<std::string>(eager.data()));
        CHECK(!lazy.is_deferred());  // reading it does
    }
    CHECK_EQ(evtx::value::decode(0x0F, cases[6].second).to_string(),
             std::string("{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"));
    CHECK_EQ(evtx::value::decode(0x13, cases[8].second).to_string(), std::string("S-1-5-18"));
    CHECK(!evtx::value::can_defer(0x81));  // arrays decode as before
    CHECK(!evtx::value::can_defer(0x08));  // and so do numbers
}

TEST(cursor_refuses_to_read_past_the_end) {
    const std::uint8_t data[6] = {1, 2, 3, 4, 5, 6};
    evtx::cursor c(std::span<const std::uint8_t>(data, 6));
    CHECK_EQ(c.u32(), 0x04030201u);
    bool threw = false;
    try {
        c.u32();
    } catch (const evtx::parse_error&) {
        threw = true;
    }
    CHECK(threw);
    CHECK_EQ(c.position(), std::size_t{4});  // a failed read does not move
}

TEST(filetime_formatting) {
    CHECK_EQ(evtx::filetime_to_iso8601(0), std::string("1601-01-01T00:00:00.0000000Z"));
    CHECK_EQ(evtx::filetime_to_iso8601(133'801'632'000'000'000ULL), std::string("2025-01-01T00:00:00.0000000Z"));
    CHECK_EQ(evtx::filetime_to_iso8601(133'801'632'012'345'670ULL), std::string("2025-01-01T00:00:01.2345670Z"));
}

TEST(parse_time_accepts_the_documented_forms) {
    CHECK_EQ(evtx::parse_time("2025-01-01").value_or(0), 133'801'632'000'000'000ULL);
    CHECK_EQ(evtx::parse_time("2025-01-01T00:00:01Z").value_or(0), 133'801'632'010'000'000ULL);
    CHECK_EQ(evtx::parse_time("2025-01-01 00:00:01.5").value_or(0), 133'801'632'015'000'000ULL);
    CHECK_EQ(evtx::parse_time("2025-01-01T00:01").value_or(0), 133'801'632'600'000'000ULL);
    CHECK(!evtx::parse_time("yesterday"));
    CHECK(!evtx::parse_time("2025-13-01"));
    CHECK(!evtx::parse_time("2025-01-01X"));
}

TEST(parse_ranges_and_levels) {
    const auto r = evtx::parse_ranges("4624,4625, 4634-4647");
    REQUIRE(r.has_value());
    CHECK_EQ(r->size(), std::size_t{3});
    CHECK_EQ((*r)[2].first, std::uint64_t{4634});
    CHECK_EQ((*r)[2].second, std::uint64_t{4647});
    CHECK(!evtx::parse_ranges("9-3"));
    CHECK(!evtx::parse_ranges("abc"));
    const auto l = evtx::parse_levels("error,Warning");
    REQUIRE(l.has_value());
    CHECK_EQ(*l, (std::vector<std::uint8_t>{2, 3}));
    // Event Viewer shows level 0 as information, so "information" means both.
    CHECK_EQ(evtx::parse_levels("information").value(), (std::vector<std::uint8_t>{4, 0}));
    CHECK(!evtx::parse_levels("loud"));
    const auto c = evtx::parse_data_condition("TargetUserName~adm");
    REQUIRE(c.has_value());
    CHECK_EQ(c->name, std::string("TargetUserName"));
    CHECK(!c->equals);
    CHECK(!evtx::parse_data_condition("=x"));
}

TEST(utf16_conversion) {
    // "aé" + U+1F600 as a surrogate pair
    const std::uint8_t text[] = {'a', 0, 0xE9, 0, 0x3D, 0xD8, 0x00, 0xDE};
    CHECK_EQ(evtx::utf16le_to_utf8(std::span<const std::uint8_t>(text, sizeof(text))),
             std::string("a\xC3\xA9\xF0\x9F\x98\x80"));
    // Stops at the first NUL.
    const std::uint8_t z[] = {'x', 0, 0, 0, 'y', 0};
    CHECK_EQ(evtx::utf16le_to_utf8_z(std::span<const std::uint8_t>(z, sizeof(z))), std::string("x"));
}

TEST(value_formatting) {
    const std::uint8_t sid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    CHECK_EQ(evtx::value::format_sid(sid), std::string("S-1-5-18"));
    const std::uint8_t guid[] = {0x3c, 0x4f, 0x6c, 0xc2, 0x66, 0x3f, 0x99, 0x4e,
                                 0x8f, 0x9f, 0x39, 0x40, 0x5c, 0xfe, 0xd2, 0x20};
    CHECK_EQ(evtx::value::format_guid(guid), std::string("{c26c4f3c-3f66-4e99-8f9f-39405cfed220}"));
    const std::uint8_t dw[] = {0x10, 0x27, 0, 0};
    CHECK_EQ(evtx::value::decode(0x08, dw).to_string(), std::string("10000"));
    CHECK_EQ(evtx::value::decode(0x14, dw).to_string(), std::string("0x2710"));
    const std::uint8_t bin[] = {0xDE, 0xAD, 0x01};
    CHECK_EQ(evtx::value::decode(0x0e, bin).to_string(), std::string("DEAD01"));
}

TEST(csv_quoting) {
    std::string out;
    evtx::write_csv_field(out, "plain");
    out += '|';
    evtx::write_csv_field(out, "a,b");
    out += '|';
    evtx::write_csv_field(out, "say \"hi\"");
    out += '|';
    evtx::write_csv_field(out, "two\r\nlines");
    CHECK_EQ(out, std::string("plain|\"a,b\"|\"say \"\"hi\"\"\"|\"two\r\nlines\""));
}

TEST(format_message_matches_windows) {
    // Each case as FormatMessageW(FROM_STRING | IGNORE_INSERTS) returned it on
    // Windows 10 (the probe in docs/RESOURCES.md); "" means it failed.
    struct c {
        const char* in;
        const char* out;
    };
    const c cases[] = {
        {"a%%b", "a%%b"},          {"a%nb", "a\r\nb"},        {"a%0b", "a"},
        {"a%.b", "a%.b"},          {"a%!b", "a%!b"},          {"a%rb", "a\rb"},
        {"a%tb", "a\tb"},          {"a%bb", "a b"},           {"a%1b", "a%1b"},
        {"a%1!s!b", "a%1b"},       {"a%1!-10s!b", "a%1!-10s!b"}, {"a%2!s!%3!s!", "a%2%3"},
        {"a%1!s", ""},             {"a%1!b", ""},             {"a%1!!b", "a%1!!b"},
        {"a%", ""},                {"%%%n", "%%\r\n"},        {"%01x", ""},
        {"x\ny", "x\r\ny"},        {"x\ry", "x\r\ny"},        {"%n%0", "\r\n"},
        {"0x%08lx", "0x"},         {"a%1!s!!b", "a%1!b"},
    };
    for (const c& t : cases) {
        const auto got = evtx::format_ignore_inserts(t.in);
        const std::string shown = got ? *got : std::string();
        if (shown != t.out) unit::fail(__FILE__, __LINE__, std::string("format_ignore_inserts(\"") + t.in + "\")");
    }
}
