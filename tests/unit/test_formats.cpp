// SPDX-License-Identifier: MIT
// The other formats evtxlib reads: legacy .evt logs, registry hives, PE
// resources -- each built byte by byte.
#include "builder.hpp"
#include "framework.hpp"

#include "evtx/evt.hpp"
#include "evtx/integrity.hpp"
#include "evtx/pe.hpp"
#include "evtx/registry.hpp"
#include "evtx/xml.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

using unit::bytes;
using unit::put16;
using unit::put32;
using unit::set32;

// ---------------------------------------------------------------------------
// .evt
// ---------------------------------------------------------------------------

TEST(evt_record_renders_as_windows_does) {
    bytes rec;
    const std::u16string source = u"Service Control Manager", computer = u"XPBOX";
    bytes body;
    unit::put_utf16(body, source);
    put16(body, 0);
    unit::put_utf16(body, computer);
    put16(body, 0);
    while ((0x38 + body.size()) % 4 != 0) body.push_back(0);
    const std::uint32_t sid_off = static_cast<std::uint32_t>(0x38 + body.size());
    const std::uint8_t sid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    body.insert(body.end(), sid, sid + sizeof(sid));
    const std::uint32_t str_off = static_cast<std::uint32_t>(0x38 + body.size());
    unit::put_utf16(body, u"one");
    put16(body, 0);
    put16(body, 0);  // an empty string
    const std::uint32_t data_off = static_cast<std::uint32_t>(0x38 + body.size());
    body.push_back(0xDE);
    body.push_back(0xAD);
    while ((0x38 + body.size() + 4) % 4 != 0) body.push_back(0);
    const std::uint32_t length = static_cast<std::uint32_t>(0x38 + body.size() + 4);
    put32(rec, length);
    put32(rec, 0x654C664C);
    put32(rec, 1);                       // record number
    put32(rec, 1'100'000'000);           // generated
    put32(rec, 1'100'000'001);           // written
    put32(rec, 7036 | (0x4000u << 16));  // event id with qualifiers
    put16(rec, 4);                       // information
    put16(rec, 2);                       // strings
    put16(rec, 3);                       // category
    put16(rec, 0);
    put32(rec, 0);
    put32(rec, str_off);
    put32(rec, sizeof(sid));
    put32(rec, sid_off);
    put32(rec, 2);
    put32(rec, data_off);
    rec.insert(rec.end(), body.begin(), body.end());
    put32(rec, length);

    bytes file;
    for (std::uint32_t v : {0x30u, 0x654C664Cu, 1u, 1u, 0x30u, 0x30u + length, 2u, 1u, 0x30u + length + 40, 0u, 0u,
                            0x30u})
        put32(file, v);
    file.insert(file.end(), rec.begin(), rec.end());
    for (std::uint32_t v : {0x28u, 0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u, 0x30u, 0x30u + length, 2u,
                            1u, 0x28u})
        put32(file, v);

    evtx::evt_file f;
    f.adopt(file);
    std::size_t n = 0;
    std::string xml;
    f.for_each_record([&](const evtx::evt_record& r) {
        ++n;
        evtx::write_xml(xml, evtx::to_dom(r, "test.evt"));
    });
    CHECK_EQ(n, std::size_t{1});
    CHECK(f.defects().empty());
    CHECK_EQ(xml, std::string("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                              "<Provider Name='Service Control Manager'/><EventID Qualifiers='16384'>7036</EventID>"
                              "<Version>0</Version><Level>4</Level><Task>3</Task><Opcode>0</Opcode>"
                              "<Keywords>0x80000000000000</Keywords>"
                              "<TimeCreated SystemTime='2004-11-09T11:33:20.0000000Z'/><EventRecordID>1</EventRecordID>"
                              "<Correlation/><Execution ProcessID='0' ThreadID='0'/><Channel>test.evt</Channel>"
                              "<Computer>XPBOX</Computer><Security UserID='S-1-5-18'/></System>"
                              "<EventData><Data>one</Data><Data></Data><Binary>DEAD</Binary></EventData></Event>"));
}

// ---------------------------------------------------------------------------
// registry hive
// ---------------------------------------------------------------------------

namespace {

/// Hive bins under construction: cells appended in order, offsets relative
/// to the first bin, as in the format.
struct bins {
    bytes b = bytes(32, 0);  // the "hbin" header, filled in at the end
    std::uint32_t cell(const bytes& content) {
        const auto at = static_cast<std::uint32_t>(b.size());
        std::size_t size = content.size() + 4;
        size = (size + 7) & ~std::size_t{7};
        put32(b, static_cast<std::uint32_t>(-static_cast<std::int32_t>(size)));
        b.insert(b.end(), content.begin(), content.end());
        b.resize(at + size, 0);
        return at;
    }
};

bytes key_node(const std::string& name, std::uint16_t flags, std::uint32_t subkeys, std::uint32_t subkey_list,
               std::uint32_t values, std::uint32_t value_list) {
    bytes k = {'n', 'k'};
    put16(k, flags);
    k.resize(76, 0);
    set32(k, 20, subkeys);
    set32(k, 28, subkey_list);
    set32(k, 32, 0xFFFFFFFF);
    set32(k, 36, values);
    set32(k, 40, value_list);
    set32(k, 44, 0xFFFFFFFF);
    set32(k, 48, 0xFFFFFFFF);
    k[72] = static_cast<std::uint8_t>(name.size());
    k.insert(k.end(), name.begin(), name.end());
    return k;
}

bytes value_key(const std::string& name, std::uint32_t size, std::uint32_t data, std::uint32_t type) {
    bytes v = {'v', 'k'};
    put16(v, static_cast<std::uint16_t>(name.size()));
    put32(v, size);
    put32(v, data);
    put32(v, type);
    put16(v, 1);  // ASCII name
    put16(v, 0);
    v.insert(v.end(), name.begin(), name.end());
    return v;
}

} // namespace

TEST(registry_hive_keys_and_values) {
    bins hb;
    const std::uint32_t child = hb.cell(key_node("Child", 0x20, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF));
    bytes lf = {'l', 'f'};
    put16(lf, 1);
    put32(lf, child);
    lf.insert(lf.end(), {'C', 'h', 'i', 'l'});
    const std::uint32_t list = hb.cell(lf);
    bytes text;
    unit::put_utf16(text, u"hello");
    put16(text, 0);
    const std::uint32_t text_cell = hb.cell(text);
    const std::uint32_t v1 = hb.cell(value_key("Text", static_cast<std::uint32_t>(text.size()), text_cell, 1));
    const std::uint32_t v2 = hb.cell(value_key("Number", 0x80000004u, 0x1234, 4));  // inline DWORD
    bytes vlist;
    put32(vlist, v1);
    put32(vlist, v2);
    const std::uint32_t values = hb.cell(vlist);
    const std::uint32_t root = hb.cell(key_node("ROOT", 0x2C, 1, list, 2, values));
    hb.b.resize(4096, 0);
    std::memcpy(hb.b.data(), "hbin", 4);
    set32(hb.b, 8, 4096);

    bytes hive(4096, 0);
    std::memcpy(hive.data(), "regf", 4);
    set32(hive, 4, 1);
    set32(hive, 8, 1);
    set32(hive, 20, 1);
    set32(hive, 24, 5);
    set32(hive, 32, 1);
    set32(hive, 36, root);
    set32(hive, 40, 4096);
    hive.insert(hive.end(), hb.b.begin(), hb.b.end());

    evtx::registry_hive h;
    h.adopt(hive);
    CHECK(!h.dirty());
    const auto r = h.root();
    CHECK_EQ(r.name(), std::string("ROOT"));
    REQUIRE(r.subkeys().size() == 1);
    CHECK_EQ(r.subkeys()[0].name(), std::string("Child"));
    CHECK(r.find("cHiLd").has_value());  // names compare without regard to case
    CHECK(!r.find("Child\\Missing").has_value());
    CHECK_EQ(r.value("text")->as_string().value_or(""), std::string("hello"));
    CHECK_EQ(r.value("Number")->as_dword().value_or(0), std::uint32_t{0x1234});
    CHECK_EQ(r.value_names(), (std::vector<std::string>{"Text", "Number"}));
}

// ---------------------------------------------------------------------------
// PE resources
// ---------------------------------------------------------------------------

namespace {

/// A PE32+ file with one .rsrc section holding a message table (type 11,
/// name 1, US English) and a WEVT_TEMPLATE resource (named type, name 1).
bytes build_pe(const bytes& messages, const bytes& wevt) {
    constexpr std::uint32_t rva = 0x1000, raw = 0x400;
    bytes rs;
    const auto dir = [&](std::uint16_t named, std::uint16_t ids) {
        const auto at = static_cast<std::uint32_t>(rs.size());
        rs.resize(rs.size() + 16, 0);
        rs[at + 12] = static_cast<std::uint8_t>(named);
        rs[at + 14] = static_cast<std::uint8_t>(ids);
        return at;
    };
    const auto entries = [&](std::size_t n) {
        const auto at = static_cast<std::uint32_t>(rs.size());
        rs.resize(rs.size() + 8 * n, 0);
        return at;
    };
    const std::uint32_t root = dir(1, 1);
    const std::uint32_t root_entries = entries(2);
    const std::uint32_t wevt_names = dir(0, 1), wevt_names_e = entries(1);
    const std::uint32_t wevt_langs = dir(0, 1), wevt_langs_e = entries(1);
    const std::uint32_t msg_names = dir(0, 1), msg_names_e = entries(1);
    const std::uint32_t msg_langs = dir(0, 1), msg_langs_e = entries(1);
    const std::uint32_t wevt_data_entry = entries(2), msg_data_entry = entries(2);
    const auto name_at = static_cast<std::uint32_t>(rs.size());
    put16(rs, 13);
    unit::put_utf16(rs, u"WEVT_TEMPLATE");
    while (rs.size() % 8) rs.push_back(0);
    const auto wevt_at = static_cast<std::uint32_t>(rs.size());
    rs.insert(rs.end(), wevt.begin(), wevt.end());
    while (rs.size() % 8) rs.push_back(0);
    const auto msg_at = static_cast<std::uint32_t>(rs.size());
    rs.insert(rs.end(), messages.begin(), messages.end());
    (void)root;

    set32(rs, root_entries, name_at | 0x80000000u);  // named type first
    set32(rs, root_entries + 4, wevt_names | 0x80000000u);
    set32(rs, root_entries + 8, 11);
    set32(rs, root_entries + 12, msg_names | 0x80000000u);
    set32(rs, wevt_names_e, 1);
    set32(rs, wevt_names_e + 4, wevt_langs | 0x80000000u);
    set32(rs, wevt_langs_e, 0);
    set32(rs, wevt_langs_e + 4, wevt_data_entry);
    set32(rs, msg_names_e, 1);
    set32(rs, msg_names_e + 4, msg_langs | 0x80000000u);
    set32(rs, msg_langs_e, 0x0409);
    set32(rs, msg_langs_e + 4, msg_data_entry);
    set32(rs, wevt_data_entry, rva + wevt_at);
    set32(rs, wevt_data_entry + 4, static_cast<std::uint32_t>(wevt.size()));
    set32(rs, msg_data_entry, rva + msg_at);
    set32(rs, msg_data_entry + 4, static_cast<std::uint32_t>(messages.size()));

    bytes pe(raw, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    set32(pe, 0x3c, 0x40);
    std::memcpy(pe.data() + 0x40, "PE\0\0", 4);
    const std::size_t coff = 0x44, opt = coff + 20;
    pe[coff] = 0x64;
    pe[coff + 1] = 0x86;  // x64
    pe[coff + 2] = 1;     // one section
    pe[coff + 16] = 0xF0; // optional header size
    pe[opt] = 0x0B;
    pe[opt + 1] = 0x02;   // PE32+
    set32(pe, opt + 108, 16);
    set32(pe, opt + 112 + 16, rva);
    set32(pe, opt + 112 + 20, static_cast<std::uint32_t>(rs.size()));
    const std::size_t sec = opt + 0xF0;
    std::memcpy(pe.data() + sec, ".rsrc", 5);
    set32(pe, sec + 8, static_cast<std::uint32_t>(rs.size()));
    set32(pe, sec + 12, rva);
    set32(pe, sec + 16, static_cast<std::uint32_t>(rs.size()));
    set32(pe, sec + 20, raw);
    pe.insert(pe.end(), rs.begin(), rs.end());
    return pe;
}

bytes message_table() {
    // One block, ids 1..3: Unicode, ANSI (Windows-1252), Unicode.
    const auto unicode = [](const std::u16string& s) {
        bytes e;
        bytes t;
        unit::put_utf16(t, s);
        put16(t, 0);
        while ((t.size() + 4) % 4) t.push_back(0);
        put16(e, static_cast<std::uint16_t>(t.size() + 4));
        put16(e, 1);
        e.insert(e.end(), t.begin(), t.end());
        return e;
    };
    bytes ansi;
    bytes at = {'C', 'a', 'f', 0xE9, ' ', '%', '0', 0};
    put16(ansi, static_cast<std::uint16_t>(at.size() + 4));
    put16(ansi, 0);
    ansi.insert(ansi.end(), at.begin(), at.end());
    bytes m;
    put32(m, 1);
    put32(m, 1);
    put32(m, 3);
    put32(m, 16);
    for (const bytes& e : {unicode(u"Hello %1%n\r\n"), ansi, unicode(u"100%% done")}) m.insert(m.end(), e.begin(), e.end());
    return m;
}

} // namespace

TEST(pe_resources_and_message_tables) {
    const bytes wevt = {'C', 'R', 'I', 'M', 1, 2, 3, 4};
    const bytes pe = build_pe(message_table(), wevt);
    evtx::pe_resources r(pe);
    const auto tables = r.find(evtx::resource_key::number(11), evtx::resource_key::number(1));
    REQUIRE(tables.size() == 1);
    CHECK_EQ(tables[0].language, std::uint16_t{0x0409});
    CHECK_EQ(evtx::message_table_text(tables[0].data, 2).value_or(""), std::string("Caf\xC3\xA9 %0"));
    std::size_t n = 0;
    evtx::for_each_message(tables[0].data, [&](std::uint32_t, std::string_view) { ++n; });
    CHECK_EQ(n, std::size_t{3});
    CHECK_EQ(r.find(evtx::resource_key::named(u"wevt_template"), evtx::resource_key::number(1)).size(), std::size_t{1});

    // Through the library, as message resolution uses it: FormatMessage's
    // processing applied, trailing line breaks trimmed.
    const auto path = std::filesystem::temp_directory_path() / "evtxlib-unit-pe.dll";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(pe.data()), static_cast<std::streamsize>(pe.size()));
    }
    {
        evtx::resource_library lib({"en-US"}, /*this_machine=*/false);
        const std::string p = path.string();
        CHECK_EQ(lib.message(p, 1).value_or("?"), std::string("Hello %1"));
        CHECK_EQ(lib.message(p, 2).value_or("?"), std::string("Caf\xC3\xA9"));
        CHECK_EQ(lib.message(p, 3).value_or("?"), std::string("100%% done"));
        CHECK(!lib.message(p, 4).has_value());
        CHECK(lib.wevt_template(p) == wevt);
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(pe_reader_refuses_garbage) {
    const bytes junk(512, 0x41);
    bool threw = false;
    try {
        evtx::pe_resources r(junk);
    } catch (const evtx::parse_error&) {
        threw = true;
    }
    CHECK(threw);
}

TEST(integrity_reports_a_cleared_log) {
    // Event 104 of Microsoft-Windows-Eventlog: "the log was cleared".
    unit::chunk_builder cb;
    for (std::uint64_t i = 1; i <= 8; ++i) {
        unit::event_values v;
        v.record_id = i;
        v.time += i * 10'000'000ULL;
        if (i == 5) {
            v.provider = "Microsoft-Windows-Eventlog";
            v.event_id = 104;
        }
        cb.add(v);
    }
    const bytes data = unit::build_file({cb.finish()}, 9);
    evtx::file f;
    f.adopt(data);
    const evtx::integrity_report r = evtx::check_integrity(f);
    bool cleared = false;
    for (const evtx::finding& x : r.findings)
        if (x.check == "log_cleared" && x.level == evtx::finding_level::alert && x.record_id == 5) cleared = true;
    CHECK(cleared);
    CHECK_EQ(std::string(evtx::to_string(evtx::finding_level::alert)), std::string("alert"));
}
