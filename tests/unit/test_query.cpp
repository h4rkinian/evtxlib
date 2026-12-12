// SPDX-License-Identifier: MIT
// The filter language, Windows XPath and query XML, the quick filters and
// custom ones -- on built events whose values are known: record i has
// EventRecordID i, TimeCreated 2025-01-01T00:00:00Z + i seconds, Computer
// TESTBOX, and data A = "value i", B = 3 * i.
#include "builder.hpp"
#include "framework.hpp"

#include "evtx/events.hpp"
#include "evtx/file.hpp"
#include "evtx/filter.hpp"
#include "evtx/query.hpp"
#include "evtx/writer.hpp"

#include <filesystem>
#include <functional>
#include <string>
#include <system_error>

namespace {

constexpr std::size_t kEvents = 30;

/// How many of the 30 built events `keep` accepts.
std::size_t count(const std::function<bool(const evtx::event&)>& keep) {
    static const unit::bytes data = unit::simple_file(kEvents, 10);
    evtx::file f;
    f.adopt(data);
    std::size_t n = 0;
    for (const evtx::event& e : evtx::events(f))
        if (keep(e)) ++n;
    return n;
}

std::size_t where(const char* text) {
    const evtx::filter_expression expr(text);
    return count([&](const evtx::event& e) { return expr.matches(e.root); });
}

std::size_t xpath(const char* text) {
    const evtx::xpath_query q(text);
    return count([&](const evtx::event& e) { return q.matches(e.root); });
}

std::size_t filtered(const evtx::event_filter& f) {
    return count([&](const evtx::event& e) {
        evtx::filter_context ctx;
        ctx.rec = e.rec;
        return f.matches(e.root, ctx);
    });
}

template <class Parse>
bool refused(Parse parse) {
    try {
        parse();
    } catch (const evtx::query_error&) {
        return true;
    }
    return false;
}

} // namespace

TEST(where_compares_text_numbers_and_times) {
    CHECK_EQ(where("EventID = 4242"), kEvents);
    CHECK_EQ(where("B = 6"), std::size_t{1});
    CHECK_EQ(where("B > 10 and B < 20"), std::size_t{3});                // 12, 15, 18
    CHECK_EQ(where("A = 'VALUE 1'"), std::size_t{1});                    // = ignores case
    CHECK_EQ(where("A == 'VALUE 1'"), std::size_t{0});                   // == does not
    CHECK_EQ(where("A == 'value 1'"), std::size_t{1});
    CHECK_EQ(where("A ~ 'VALUE 1'"), std::size_t{11});                   // 1, 10-19
    CHECK_EQ(where("A ^= 'value 2'"), std::size_t{11});                  // 2, 20-29
    CHECK_EQ(where("A $= ' 7'"), std::size_t{1});
    CHECK_EQ(where("A matches '^value [0-9]$'"), std::size_t{9});
    CHECK_EQ(where("A !~ 'value 1'"), kEvents - 11);
    CHECK_EQ(where("B in (3, 6, 9)"), std::size_t{3});
    CHECK_EQ(where("B in (3..9)"), std::size_t{3});
    CHECK_EQ(where("B not in (3, 6, 9)"), kEvents - 3);
    CHECK_EQ(where("TimeCreated >= 2025-01-01T00:00:10Z"), std::size_t{21});
    CHECK_EQ(where("TimeCreated >= '2025-01-01 00:00:10'"), std::size_t{21});
    CHECK_EQ(where("TimeCreated > now"), std::size_t{0});
    CHECK_EQ(where("TimeCreated < now-1d"), kEvents);
}

TEST(where_combines_with_and_or_not_and_parentheses) {
    // and binds tighter than or.
    CHECK_EQ(where("EventRecordID in (1..5) or Computer = testbox and B > 60"), std::size_t{15});
    CHECK_EQ(where("(EventRecordID in (1..5) or Computer = testbox) and B > 60"), std::size_t{10});
    CHECK_EQ(where("not B > 60"), std::size_t{20});
    CHECK_EQ(where("! (B > 60) && B < 10 || EventRecordID = 30"), std::size_t{4});  // 1, 2, 3, 30
}

TEST(where_finds_fields_by_name_path_or_anywhere) {
    CHECK_EQ(where("Provider = unit-test-provider"), kEvents);
    CHECK_EQ(where("System.EventID = 4242"), kEvents);
    CHECK_EQ(where("Data.A = 'value 3'"), std::size_t{1});
    CHECK_EQ(where("System/Provider/@Name = 'Unit-Test-Provider'"), kEvents);
    CHECK_EQ(where("Event/EventData/Data = 'value 3'"), std::size_t{1});
    CHECK_EQ(where("* ~ testbox"), kEvents);
    CHECK_EQ(where("A exists"), kEvents);
    CHECK_EQ(where("Missing exists"), std::size_t{0});
    CHECK_EQ(where("Missing missing"), kEvents);
    CHECK_EQ(where("Missing != x"), kEvents);  // a negative form holds when the field is absent
}

TEST(where_asks_for_the_message_only_when_it_mentions_it) {
    const evtx::filter_expression plain("B > 3");
    const evtx::filter_expression message("Message ~ 'even'");
    CHECK(!plain.uses_message());
    CHECK(message.uses_message());
    const std::size_t even = count([&](const evtx::event& e) {
        evtx::filter_context ctx;
        ctx.message = [&]() -> std::optional<std::string> {
            return e.rec->identifier % 2 == 0 ? "an even event" : "an odd one";
        };
        return message.matches(e.root, ctx);
    });
    CHECK_EQ(even, std::size_t{15});
    CHECK_EQ(where("Message ~ 'even'"), std::size_t{0});  // no message to look at
}

TEST(where_explains_what_does_not_parse) {
    CHECK(refused([] { evtx::filter_expression("EventID ="); }));
    CHECK(refused([] { evtx::filter_expression("(EventID = 1"); }));
    CHECK(refused([] { evtx::filter_expression("EventID 1"); }));
    CHECK(refused([] { evtx::filter_expression("A matches '('"); }));
    CHECK(refused([] { evtx::filter_expression("Keywords has lots"); }));
    CHECK(refused([] { evtx::filter_expression("System.Nonsense = 1"); }));
    CHECK(refused([] { evtx::filter_expression("A = 'open"); }));
    CHECK(refused([] { evtx::filter_expression(""); }));
    try {
        evtx::filter_expression("EventID = 1 and (B > 2");
    } catch (const evtx::query_error& e) {
        CHECK_EQ(e.position(), std::size_t{22});  // the end (0-based), where ')' is missing
    }
}

TEST(xpath_follows_windows_rules) {
    CHECK_EQ(xpath("*[System[EventID=4242]]"), kEvents);
    CHECK_EQ(xpath("*[System[EventID='4242']]"), kEvents);
    CHECK_EQ(xpath("*[System[EventID=4242.0]]"), kEvents);
    CHECK_EQ(xpath("Event/System/EventID=4242"), kEvents);
    CHECK_EQ(xpath("*[system[EventID=4242]]"), std::size_t{0});                 // names keep their case
    CHECK_EQ(xpath("*[EventData[Data[@Name='a']='VALUE 1']]"), std::size_t{1});  // values do not
    CHECK_EQ(xpath("*[EventData[Data[@Name='B']>=60]]"), std::size_t{11});
    CHECK_EQ(xpath("*[EventData[Data='value 3']]"), std::size_t{1});
    CHECK_EQ(xpath("*[System[TimeCreated[@SystemTime>='2025-01-01T00:00:10Z']]]"), std::size_t{21});
    CHECK_EQ(xpath("*[System[TimeCreated[@SystemTime>='2025-01-01T00:00:10.0000000Z']]]"), std::size_t{21});
    CHECK_EQ(xpath("*[System[TimeCreated[@SystemTime>='2025-01-01T00:00:10']]]"), std::size_t{21});  // UTC
    CHECK_EQ(xpath("*[System[TimeCreated[@SystemTime>='2025-01-01']]]"), std::size_t{0});  // not a time to Windows
    CHECK_EQ(xpath("*[System[TimeCreated[@SystemTime>='2025-01-01T00:00:10.0']]]"), std::size_t{0});  // nor this
    CHECK_EQ(xpath("*[System[Computer>'A']]"), std::size_t{0});                 // text does not order
    CHECK_EQ(xpath("*[System[EventRecordID<=5 or EventRecordID>25]]"), std::size_t{10});
    CHECK_EQ(xpath("*"), kEvents);
}

TEST(xpath_refuses_what_windows_refuses) {
    CHECK(refused([] { evtx::xpath_query("*[System[not(EventID=1)]]"); }));
    CHECK(refused([] { evtx::xpath_query("*[EventData[contains(Data,'x')]]"); }));
    CHECK(refused([] { evtx::xpath_query("*[//EventID=1]"); }));
    CHECK(refused([] { evtx::xpath_query("*[System[band(Keywords,1)=1]]"); }));
    CHECK(refused([] { evtx::xpath_query("*[1]"); }));
    CHECK(refused([] { evtx::xpath_query("*[System[position()=1]]"); }));
    CHECK(refused([] { evtx::xpath_query("*[System[EventID=1]"); }));
}

TEST(query_xml_selects_and_suppresses_by_channel) {
    const auto matches = [](std::string_view xml) {
        const evtx::query_list q(xml);
        return count([&](const evtx::event& e) { return q.matches(e.root); });
    };
    CHECK_EQ(matches("<QueryList><Query Id='0' Path='Application'>"
                     "<Select Path='Application'>*</Select>"
                     "<Suppress Path='Application'>*[EventData[Data[@Name='B']&lt;30]]</Suppress>"
                     "</Query></QueryList>"),
             std::size_t{21});
    CHECK_EQ(matches("<QueryList><Query Path='Security'><Select Path='Security'>*</Select></Query></QueryList>"),
             std::size_t{0});  // another channel's query
    CHECK_EQ(matches("<?xml version='1.0'?><QueryList><Query Path='file://C:\\x.evtx'>"
                     "<Select><![CDATA[*[System[EventRecordID<=3]]]]></Select></Query></QueryList>"),
             std::size_t{3});
    CHECK(refused([] { evtx::query_list("<QueryList><Query/></QueryList>"); }));
    CHECK(refused([] { evtx::query_list("<QueryList><Query><Select>*[</Select></Query></QueryList>"); }));

    // A custom view exported from Event Viewer keeps its QueryList inside.
    CHECK_EQ(matches("<ViewerConfig><QueryConfig><QueryParams><Simple><Channel>Application</Channel></Simple>"
                     "</QueryParams><QueryNode><Name>v</Name><QueryList><Query Id='0' Path='Application'>"
                     "<Select Path='Application'>*[System[EventRecordID&gt;25]]</Select></Query></QueryList>"
                     "</QueryNode></QueryConfig></ViewerConfig>"),
             std::size_t{5});
    CHECK(refused([] { evtx::query_list("<ViewerConfig><QueryConfig/></ViewerConfig>"); }));

    // Saved as UTF-16 -- Windows PowerShell's `>` -- with a byte order mark,
    // little- or big-endian.
    const std::string_view ascii = "<QueryList><Query><Select>*[System[EventRecordID=7]]</Select></Query></QueryList>";
    std::string le = "\xFF\xFE", be = "\xFE\xFF";
    for (const char c : ascii) {
        le += c;
        le += '\0';
        be += '\0';
        be += c;
    }
    CHECK_EQ(matches(le), std::size_t{1});
    CHECK_EQ(matches(be), std::size_t{1});
    const auto keep = evtx::parse_windows_query(le);
    CHECK_EQ(count([&](const evtx::event& e) { return keep(e.root); }), std::size_t{1});
    const auto bare = evtx::parse_windows_query("\xEF\xBB\xBF*[System[EventRecordID<=2]]\r\n");
    CHECK_EQ(count([&](const evtx::event& e) { return bare(e.root); }), std::size_t{2});
}

TEST(event_filter_quick_fields_and_custom_test) {
    evtx::event_filter f;
    f.computers = {"testbox"};
    CHECK_EQ(filtered(f), kEvents);
    f.text = {"VALUE 2"};
    CHECK_EQ(filtered(f), std::size_t{11});
    f.exclude_event_ids = {{4242, 4242}};
    CHECK_EQ(filtered(f), std::size_t{0});

    evtx::event_filter custom;
    custom.custom = [](const evtx::dom_node&, const evtx::filter_context& ctx) {
        return ctx.rec != nullptr && ctx.rec->identifier % 3 == 0;
    };
    CHECK_EQ(filtered(custom), std::size_t{10});
    custom.where.emplace_back("B > 45");                                    // 18, 21, 24, 27, 30
    custom.windows_queries.push_back(evtx::parse_windows_query("*[System[EventRecordID!=21]]"));
    CHECK_EQ(filtered(custom), std::size_t{4});
}

TEST(matching_ignores_case_for_accented_letters_too) {
    // An event with one data field, X. Text as UTF-8 bytes, so the test does
    // not depend on the compiler's source encoding.
    const auto event_with = [](const char* text) {
        evtx::dom_node data;
        data.name = "Data";
        data.attributes.emplace_back("Name", evtx::value(evtx::value_type::string_type, std::string("X")));
        data.text = evtx::value(evtx::value_type::string_type, std::string(text));
        data.has_text = true;
        evtx::dom_node event_data;
        event_data.name = "EventData";
        event_data.children.push_back(std::move(data));
        evtx::dom_node event;
        event.name = "Event";
        event.children.push_back(std::move(event_data));
        evtx::dom_node root;
        root.name = "#document";
        root.children.push_back(std::move(event));
        return root;
    };
    // "Serviço de Ação, Ελληνικά, Привет"
    const auto root = event_with("Servi\xC3\xA7o de A\xC3\xA7\xC3\xA3o, \xCE\x95\xCE\xBB\xCE\xBB\xCE\xB7\xCE\xBD\xCE\xB9"
                                 "\xCE\xBA\xCE\xAC, \xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82");
    CHECK(evtx::filter_expression("X ~ 'SERVI\xC3\x87O DE A\xC3\x87\xC3\x83O'").matches(root));       // SERVIÇO DE AÇÃO
    CHECK(evtx::filter_expression("X ~ '\xCE\x95\xCE\x9B\xCE\x9B\xCE\x97\xCE\x9D\xCE\x99\xCE\x9A\xCE\x86'")
              .matches(root));  // ΕΛΛΗΝΙΚΆ
    CHECK(evtx::filter_expression("X matches 'SERVI\xC3\x87O DE A\xC3\x87\xC3\x83O'").matches(root));  // SERVIÇO DE AÇÃO
    CHECK(evtx::filter_expression("X matches '^\\D+$'").matches(root));  // \D still means "not a digit"
    CHECK(!evtx::filter_expression("X matches '\\d'").matches(root));
    CHECK(evtx::filter_expression("X $= '\xD0\x9F\xD0\xA0\xD0\x98\xD0\x92\xD0\x95\xD0\xA2'").matches(root));  // ПРИВЕТ
    CHECK(!evtx::filter_expression("X ~ 'SERVICO'").matches(root));  // ç is not c
    CHECK(!evtx::filter_expression("X == 'servi\xC3\xA7o de a\xC3\xA7\xC3\xA3o'").matches(root));  // == keeps case

    // Windows' XPath -- and so xpath_query -- ignores the case of A-Z only.
    const auto word = event_with("Servi\xC3\xA7o");
    CHECK(evtx::xpath_query("*[EventData[Data[@Name='X']='SERVI\xC3\xA7O']]").matches(word));   // SERVIçO
    CHECK(!evtx::xpath_query("*[EventData[Data[@Name='X']='SERVI\xC3\x87O']]").matches(word));  // SERVIÇO
    evtx::event_filter text;
    text.text = {"SERVI\xC3\x87O"};
    CHECK(text.matches(word));
}

TEST(writer_takes_events_chosen_one_by_one) {
    const unit::bytes data = unit::simple_file(60, 25);
    evtx::file source;
    source.adopt(data);
    const auto path = std::filesystem::temp_directory_path() / "evtxlib-unit-chosen.evtx";
    std::error_code ec;
    std::filesystem::remove(path, ec);
    {
        evtx::evtx_writer out(path);
        for (const evtx::event& e : evtx::events(source))
            if (e.rec->identifier % 7 == 0) out.add(source, *e.rec);
        CHECK_EQ(out.finish(), std::size_t{8});
    }
    {
        evtx::file copy(path);
        std::size_t n = 0;
        for (const evtx::event& e : evtx::events(copy)) {
            const evtx::filter_expression multiple_of_7("EventRecordID in (7, 14, 21, 28, 35, 42, 49, 56)");
            CHECK(multiple_of_7.matches(e.root));
            ++n;
        }
        CHECK_EQ(n, std::size_t{8});
    }
    std::filesystem::remove(path, ec);
}
