// SPDX-License-Identifier: MIT
// evtxdump -- decode an EVTX file to JSON or XML, one record per line.
#include "evtx/binxml.hpp"
#include "evtx/carve.hpp"
#include "evtx/csv.hpp"
#include "evtx/evt.hpp"
#include "evtx/file.hpp"
#include "evtx/filter.hpp"
#include "evtx/json.hpp"
#include "evtx/mapped_file.hpp"
#include "evtx/messages.hpp"
#include "evtx/parallel.hpp"
#include "evtx/pe.hpp"
#include "evtx/registry.hpp"
#include "evtx/writer.hpp"
#include "evtx/xml.hpp"

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#  include <fcntl.h>
#  include <io.h>
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace {

/// A path from an argument. Arguments are UTF-8 here on every platform (see
/// wmain), so a name with accents opens the file it names.
std::filesystem::path utf8_path(const std::string& s) { return std::filesystem::path(std::u8string(s.begin(), s.end())); }

void usage() {
    std::puts(
        "usage: evtxdump [options] <file> ...\n"
        "\n"
        "<file> is an .evtx log or a legacy .evt log (told apart by its header);\n"
        "with --carve, any data at all.\n"
        "\n"
        "output\n"
        "  -x, --xml             emit Windows-form XML instead of JSON, one record per\n"
        "                        line, byte-identical to Get-WinEvent's ToXml()\n"
        "  -p, --pretty          indent the output instead of one record per line\n"
        "  -m, --meta            include an _evtx object (record id, time, origin, offset)\n"
        "      --no-flatten      keep <Data Name=\"X\"> as-is instead of folding to \"X\":\n"
        "      --csv             one row per event: fixed System columns, then\n"
        "                        --csv-fields, Message (with --message) and Data (the\n"
        "                        event data as one JSON object)\n"
        "      --csv-fields A,B  also give data fields A and B columns of their own\n"
        "  -c, --count           print only a summary, no records\n"
        "  -n, --limit N         stop after N records (forces a single thread)\n"
        "  -q, --quiet           do not report per-record decode failures on stderr\n"
        "      --write-evtx PATH write the events that pass the filters to a new .evtx\n"
        "                        log at PATH instead of printing them -- a file Event\n"
        "                        Viewer opens like any exported log, each event exactly\n"
        "                        as it was. Several inputs go into the one file. Never\n"
        "                        replaces a file that exists.\n"
        "\n"
        "filtering (all given must hold; a list matches any of its items)\n"
        "      --id LIST         event IDs, e.g. 4624,4625,4634-4647\n"
        "      --provider NAME   provider (or classic source) name; repeatable\n"
        "      --channel NAME    channel name; repeatable\n"
        "      --level LIST      critical, error, warning, information, verbose, or 0-5\n"
        "      --since TIME      TimeCreated at or after TIME (UTC), e.g. 2026-12-10 or\n"
        "                        2026-12-10T21:05:30Z\n"
        "      --until TIME      TimeCreated before TIME (UTC)\n"
        "      --record LIST     EventRecordIDs, e.g. 1000-2000\n"
        "      --data COND       Name=text (equals) or Name~text (contains, any case);\n"
        "                        repeatable\n"
        "      --computer NAME   computer name; repeatable\n"
        "      --user SID        Security/@UserID, e.g. S-1-5-18; repeatable\n"
        "      --task LIST       task numbers, e.g. 12544,12800-12810\n"
        "      --opcode LIST     opcode numbers\n"
        "      --keywords MASK   any of these keyword bits, e.g. 0x8020000000000000\n"
        "      --text TEXT       TEXT anywhere in the event, any case; repeatable (all\n"
        "                        must appear)\n"
        "      --exclude-id LIST leave out these event IDs\n"
        "      --exclude-provider NAME  leave out this provider; repeatable\n"
        "      --where EXPR      evtxlib's filter language: any field, many operators,\n"
        "                        and/or/not, e.g.\n"
        "                          \"EventID in (4624,4625) and TargetUserName ~ admin\"\n"
        "                          \"Level <= 3 and TimeCreated > now-24h\"\n"
        "                          \"CommandLine ~ '-enc' or Message ~ denied\"\n"
        "                        repeatable; see docs/FILTERS.md\n"
        "      --xpath QUERY     a Windows XPath query, as Event Viewer builds it and\n"
        "                        Get-WinEvent -FilterXPath takes, e.g.\n"
        "                          \"*[System[(EventID=4624) and Level<=3]]\"\n"
        "                        or Event Viewer's query XML; repeatable\n"
        "      --query-file PATH the same, read from a file: an XPath query, a\n"
        "                        <QueryList>, or a custom view exported from Event\n"
        "                        Viewer; UTF-8 or UTF-16\n"
        "\n"
        "performance\n"
        "  -j, --threads N       parse N chunks in parallel; 0 picks a measured\n"
        "                        default (8, capped by core count). Output order is\n"
        "                        unchanged whatever N is. Rendering flattens around\n"
        "                        4-8 workers. With --resolve or --message each worker\n"
        "                        resolves from its own catalog copy, so that scales\n"
        "                        too (System.evtx: 1.20 s at 1 worker, 0.40 s at 8).\n"
        "\n"
        "recovery\n"
        "  -r, --recover         also decode records carved from chunk free space (in\n"
        "                        an .evt file: overwritten records still whole)\n"
        "      --carve           treat each input as raw data -- a memory image,\n"
        "                        unallocated space, any file -- and recover the\n"
        "                        chunks and records in it wherever they lie. Records\n"
        "                        whose chunk is gone are decoded with templates from\n"
        "                        the chunks found; _evtx.origin says how each record\n"
        "                        was recovered (implies -m)\n"
        "      --contiguous      with --carve, treat the data as one contiguous piece\n"
        "                        (a file, a disk region) rather than as scattered\n"
        "                        memory pages, and trust records that cross a page\n"
        "                        boundary. Wrong for memory images: there it splices\n"
        "                        the halves of two different records together\n"
        "      --templates PATH  with --carve, also borrow templates from PATH, an\n"
        "                        EVTX file or image; repeatable. Use logs from the\n"
        "                        same machine: a template carries the provider,\n"
        "                        channel and computer names.\n"
        "\n"
        "message resolution\n"
        "      --resolve         expand %%N parameter references in values\n"
        "      --message         render the event message into _evtx (implies -m)\n"
        "      --catalog PATH    load a provider catalog from PATH\n"
        "      --save-catalog P  write the catalog, including everything resolved, to P\n"
        "      --offline         never consult the live OS for strings; use only the\n"
        "                        loaded catalog. Use this on evidence from another\n"
        "                        machine, so a local provider of the same name cannot\n"
        "                        quietly supply the text.\n"
        "      --shared-catalog  with -j, share one locked catalog between workers\n"
        "                        instead of giving each its own copy. Less memory,\n"
        "                        much slower: resolution then serialises on the lock.\n"
        "      --portable        read message tables and manifests with evtxlib's own\n"
        "                        PE reader instead of the Windows loader (the default\n"
        "                        off Windows). Same text as FormatMessage for every\n"
        "                        message of this machine's providers\n"
        "      --ui-language L   with --portable, prefer language L (e.g. en-US) for\n"
        "                        message text; repeatable, first is most preferred\n"
        "      --no-language-packs  ignore Language Experience Packs: in-box texts\n"
        "\n"
        "evidence from another machine\n"
        "      --root DIR        DIR is that machine's system drive -- a mounted image\n"
        "                        or a copy. Providers come from its own SOFTWARE and\n"
        "                        SYSTEM hives, texts from its own binaries, language\n"
        "                        packs and MUI files; nothing of this machine's is\n"
        "                        used. Works on any OS\n"
        "      --hives DIR       where its SOFTWARE and SYSTEM hives are, when not in\n"
        "                        DIR\\Windows\\System32\\config");
}

/// A path as the image's machine names it ("C:\Windows\x.dll") inside the
/// image mounted at `root`. A bare name stays bare: the resource library
/// finds it in the image's system directory.
std::filesystem::path into_root(const std::filesystem::path& root, std::string p) {
    if (p.find_first_of("\\/") == std::string::npos) return std::filesystem::path(std::u8string(p.begin(), p.end()));
    if (p.size() >= 2 && p[1] == ':') p.erase(0, 2);
    while (!p.empty() && (p.front() == '\\' || p.front() == '/')) p.erase(0, 1);
    for (char& c : p)
        if (c == '\\') c = '/';
    return root / std::filesystem::path(std::u8string(p.begin(), p.end()));
}

/// `name` in `dir`, ignoring case: hive files are SOFTWARE, Software...
std::filesystem::path find_ignoring_case(const std::filesystem::path& dir, std::string_view name) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string have = it->path().filename().string();
        if (have.size() == name.size() &&
            std::equal(have.begin(), have.end(), name.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            }))
            return it->path();
    }
    return dir / std::filesystem::path(name);
}

/// The image's display languages: its machine-wide preference, else the
/// language it was installed in; then en-US.
std::vector<std::string> image_languages(const evtx::registry_hive& system) {
    std::vector<std::string> out;
    const auto root = system.root();
    std::uint32_t current = 1;
    if (const auto select = root.subkey("Select"))
        if (const auto v = select->value("Current"); v && v->as_dword()) current = *v->as_dword();
    char cs[32];
    std::snprintf(cs, sizeof(cs), "ControlSet%03u\\Control", current);
    if (const auto control = root.find(cs)) {
        if (const auto mui = control->find("MUI\\Settings"))
            if (const auto v = mui->value("PreferredUILanguages"))
                for (const std::string& l : v->as_strings()) out.push_back(l);
        if (const auto nls = control->find("Nls\\Language"))
            if (const auto v = nls->value("InstallLanguage"))
                if (const auto text = v->as_string()) {
                    const auto id = static_cast<std::uint16_t>(std::strtoul(text->c_str(), nullptr, 16));
                    if (const std::string name = evtx::locale_name(id); !name.empty()) out.push_back(name);
                }
    }
    out.push_back("en-US");
    return out;
}

int bad_option(const char* option, const char* value) {
    std::fprintf(stderr, "evtxdump: %s: cannot use '%s' (see --help)\n", option,
                 value != nullptr ? value : "(missing value)");
    return 2;
}

/// A filter or query that does not parse: the reason, and for a one-line
/// query a caret under the place.
int bad_query(const char* option, const std::string& text, const evtx::query_error& e) {
    std::fprintf(stderr, "evtxdump: %s: %s\n", option, e.what());
    if (text.find('\n') == std::string::npos && e.position() <= text.size())
        std::fprintf(stderr, "  %s\n  %s^\n", text.c_str(), std::string(e.position(), ' ').c_str());
    return 2;
}

struct options {
    evtx::json_options json{};
    evtx::xml_options xml{};
    bool as_xml = false;
    bool recover = false;
    bool quiet = false;
    bool count_only = false;
    bool resolve = false;
    bool message = false;
    bool offline = false;
    std::size_t limit = 0;
    unsigned threads = 1;
    bool shared_catalog = false;
#ifdef _WIN32
    bool portable = false;
#else
    bool portable = true;  // there is no loader to ask
#endif
    std::vector<std::string> ui_languages;
    bool no_language_packs = false;
    std::string root;
    std::string hives;
    bool carve = false;
    bool contiguous = false;
    std::vector<std::string> template_paths;
    std::string catalog_in;
    std::string catalog_out;
    bool csv = false;
    evtx::csv_options csv_opts{};
    evtx::event_filter filter{};
    std::string write_evtx;  ///< write the selected events to this new .evtx instead

    bool needs_catalog() const { return resolve || message || filter.needs_message(); }
};

struct totals {
    std::atomic<std::size_t> ok{0}, partial{0}, failed{0}, filtered{0};
    std::atomic<std::size_t> expanded{0}, unresolved{0}, unknown_provider{0}, messages{0};
};

// Turn one decoded record into output text and update the counters. `error`
// is what the decoder reported; a tree with nothing in it and an error is a
// record nothing could be read from.
void render_decoded(std::string& out, evtx::dom_node& root, const std::string& error,
                    const evtx::record& r, evtx::message_catalog& cat, const options& o, totals& t,
                    std::atomic<std::size_t>& emitted, const std::string& path) {
    if (!error.empty() && root.children.empty()) {
        // Nothing came out at all. On a carved record this normally means
        // its template was overwritten, so the structure needed to
        // interpret the payload no longer exists in the chunk.
        t.failed.fetch_add(1, std::memory_order_relaxed);
        if (!o.quiet)
            std::fprintf(stderr, "%s: record %llu (chunk %u, %s): %s\n", path.c_str(),
                         static_cast<unsigned long long>(r.identifier), r.chunk_index,
                         evtx::to_string(r.origin), error.c_str());
        return;
    }
    // An unreconstructed carved record has no provider to resolve against.
    const bool is_event = root.child("Event") != nullptr;
    bool resolved = false;
    const auto resolve = [&] {
        if (resolved || !o.resolve || !is_event) return;
        resolved = true;
        const evtx::resolve_stats rs = evtx::resolve_parameters(root, cat);
        t.expanded.fetch_add(rs.parameters_expanded, std::memory_order_relaxed);
        t.unresolved.fetch_add(rs.parameters_unresolved, std::memory_order_relaxed);
        if (!rs.provider_known) t.unknown_provider.fetch_add(1, std::memory_order_relaxed);
    };
    // The message, rendered at most once: for a filter that asks for it, and
    // again for the output.
    std::optional<std::optional<std::string>> rendered;
    const auto render_message = [&]() -> std::optional<std::string> {
        if (!rendered) {
            resolve();
            rendered = is_event ? evtx::format_event_message(root, cat) : std::nullopt;
        }
        return *rendered;
    };

    // Filter before the costly part, message resolution and rendering --
    // unless the filter itself looks at the message.
    evtx::filter_context ctx;
    ctx.rec = &r;
    if (o.filter.needs_message()) ctx.message = render_message;
    if (!o.filter.matches(root, ctx)) {
        t.filtered.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    (error.empty() ? t.ok : t.partial).fetch_add(1, std::memory_order_relaxed);

    resolve();
    std::string message;
    if (o.message && is_event) {
        if (auto text = render_message()) {
            message = *text;
            t.messages.fetch_add(1, std::memory_order_relaxed);
        }
    }

    emitted.fetch_add(1, std::memory_order_relaxed);
    if (o.count_only) return;

    if (o.csv) {
        evtx::write_csv_row(out, root, r, o.csv_opts, message);  // ends its own row
        return;
    }
    if (o.as_xml) evtx::write_xml(out, root, o.xml);
    else          evtx::write_json(out, root, r, o.json, message, error);
    out.push_back('\n');
}

int run(const std::string& path, const options& o, evtx::message_catalog& catalog,
        std::atomic<std::size_t>& emitted, totals& t) {
    evtx::open_options oo;
    oo.recover_slack_records = o.recover;

    evtx::file f;
    try {
        f.open(utf8_path(path), oo);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", path.c_str(), e.what());
        return 1;
    }

    evtx::parallel_options po;
    // A limit means "show me a few", which needs to stop early and in order.
    po.threads = o.limit != 0 ? 1 : o.threads;
    // Each record is filtered, resolved and rendered inside `render`, while
    // its chunk is mapped, so its values can stay raw until written.
    po.deferred_values = true;
    const unsigned workers = evtx::parallel_thread_count(f, po);

    // A catalog holds its lock for a whole resolution, so workers sharing one
    // queue behind each other -- measured slower at 16 workers than at 1.
    // Give each worker its own clone instead, and fold them back afterwards so
    // --save-catalog still sees every string any of them resolved.
    const bool per_worker = o.needs_catalog() && workers > 1 && !o.shared_catalog;
    std::vector<evtx::message_catalog> worker_catalogs;
    if (per_worker) {
        worker_catalogs.reserve(workers);
        for (unsigned i = 0; i < workers; ++i) worker_catalogs.push_back(catalog.clone());
    }
    const auto catalog_for = [&](unsigned index) -> evtx::message_catalog& {
        return per_worker ? worker_catalogs[index] : catalog;
    };

    // With -r, a slack record whose template has been overwritten since is
    // reconstructed with that template from another chunk of the file. Built
    // once, read-only afterwards, so the workers can share it.
    evtx::template_library file_templates;
    if (o.recover)
        for (std::size_t i = 0; i < f.chunks().size(); ++i)
            file_templates.add_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);
    const evtx::template_resolver from_file = [&file_templates](std::uint32_t id, const evtx::guid_bytes* g) {
        return file_templates.find(id, g);
    };

    // One record's worth of work, on whichever thread owns this chunk.
    const auto render = [&](std::string& out, evtx::worker& w, const evtx::record& r) {
        if (o.limit != 0 && emitted.load(std::memory_order_relaxed) >= o.limit) return;
        std::string error;
        // A slack record's template may have been overwritten by a later
        // record; the template-id check and strict types reject one that is
        // not its own.
        const bool slack = r.origin != evtx::record_origin::sequential;
        w.parser.set_strict_types(slack);
        evtx::dom_node root = w.parser.parse_lenient(r, &error);
        w.parser.set_strict_types(false);
        if (slack && !error.empty()) {
            // A parser of its own: the worker's parser keeps its chunk, and
            // `root` keeps the names it borrows from it.
            evtx::binxml_parser detached;
            std::string detached_error;
            evtx::dom_node alt = detached.parse_detached(r, from_file, &detached_error);
            if (detached_error.empty() && alt.child("Event") != nullptr) {
                evtx::record rebuilt = r;
                rebuilt.origin = evtx::record_origin::reconstructed;
                render_decoded(out, alt, detached_error, rebuilt, catalog_for(w.index), o, t, emitted, path);
                return;
            }
        }
        render_decoded(out, root, error, r, catalog_for(w.index), o, t, emitted, path);
    };

    const auto emit = [&](std::size_t, const std::string& rendered) {
        if (!rendered.empty()) std::fwrite(rendered.data(), 1, rendered.size(), stdout);
    };

    try {
        evtx::for_each_chunk_parallel(f, render, emit, po);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", path.c_str(), e.what());
        return 1;
    }
    for (const evtx::message_catalog& c : worker_catalogs) catalog.merge_from(c);
    return 0;
}

// A legacy .evt log (Windows NT through Server 2003). Each record becomes a
// DOM shaped as Windows renders a classic event, so every output format,
// filter and message resolution applies; Channel is the path as given, as in
// Windows' own reader.
int run_evt(const std::string& path, const options& o, evtx::message_catalog& catalog,
            std::atomic<std::size_t>& emitted, totals& t) {
    evtx::evt_file f;
    try {
        f.open(utf8_path(path));
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", path.c_str(), e.what());
        return 1;
    }
    std::string out;
    f.for_each_record(
        [&](const evtx::evt_record& er) {
            if (o.limit != 0 && emitted.load(std::memory_order_relaxed) >= o.limit) return;
            evtx::dom_node root = evtx::to_dom(er, path);
            out.clear();
            render_decoded(out, root, std::string{}, evtx::to_record(er), catalog, o, t, emitted, path);
            if (!out.empty()) std::fwrite(out.data(), 1, out.size(), stdout);
        },
        o.recover);
    if (!o.quiet)
        for (const evtx::defect& d : f.defects())
            std::fprintf(stderr, "%s: at %llu: %s\n", path.c_str(), static_cast<unsigned long long>(d.offset),
                         d.detail.c_str());
    return 0;
}

bool is_evt(const std::string& path) {
    std::ifstream in(utf8_path(path), std::ios::binary);
    if (!in) return false;
    std::uint8_t head[8] = {};
    in.read(reinterpret_cast<char*>(head), sizeof(head));
    return in.gcount() == static_cast<std::streamsize>(sizeof(head)) &&
           evtx::looks_like_evt(std::span<const std::uint8_t>(head, sizeof(head)));
}

int run_carve(const std::string& path, const options& o, const evtx::template_library& borrowed,
              evtx::message_catalog& catalog, std::atomic<std::size_t>& emitted, totals& t) {
    evtx::mapped_file data;
    try {
        data.open(utf8_path(path));
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", path.c_str(), e.what());
        return 1;
    }

    evtx::carve_options co;
    co.templates = borrowed.size() != 0 ? &borrowed : nullptr;
    if (o.contiguous) co.page_size = 0;
    const evtx::carver cv(data.bytes(), co);

    const evtx::carve_stats s = cv.stats();
    std::fprintf(stderr,
                 "%s: %zu chunk(s), %zu with intact records; %zu slack and %zu orphan record(s): %zu orphan(s) "
                 "decoded in place, %zu reconstructed with borrowed templates, %zu unresolved; "
                 "%zu template(s) found\n",
                 path.c_str(), s.chunks, s.chunks_with_intact_records, s.slack, s.orphans, s.in_place,
                 s.reconstructed, s.unresolved, s.templates);

    evtx::binxml_parser parser;
    std::string out;
    cv.for_each_record([&](const evtx::carved_record& cr) {
        if (o.limit != 0 && emitted.load(std::memory_order_relaxed) >= o.limit) return;
        std::string error;
        evtx::dom_node root = cv.decode(cr, parser, &error);
        out.clear();
        render_decoded(out, root, error, cr.rec, catalog, o, t, emitted, path);
        if (!out.empty()) std::fwrite(out.data(), 1, out.size(), stdout);
    });
    return 0;
}

// --write-evtx: copy the events that pass the filters into a new .evtx log,
// each one's binary XML carried over as it is. Records are decoded only to be
// filtered, so this runs on one thread whatever -j says.
int write_mode(const std::vector<std::string>& paths, const options& o, evtx::message_catalog& catalog) {
    if (o.carve || o.recover) {
        std::fputs("--write-evtx copies records from their own chunks, so it cannot take --carve or "
                   "-r: a recovered record has no intact chunk to copy from\n", stderr);
        return 2;
    }
    const std::filesystem::path target(std::u8string(o.write_evtx.begin(), o.write_evtx.end()));
    std::optional<evtx::evtx_writer> out;
    try {
        out.emplace(target);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "--write-evtx: %s\n", e.what());
        return 1;
    }

    int rc = 0;
    std::size_t filtered = 0, failed = 0;
    for (const auto& path : paths) {
        if (is_evt(path)) {
            std::fprintf(stderr, "%s: a legacy .evt log; its records have no binary XML to copy\n", path.c_str());
            rc = 1;
            continue;
        }
        evtx::file f;
        try {
            f.open(utf8_path(path));
        } catch (const std::exception& e) {
            std::fprintf(stderr, "%s: %s\n", path.c_str(), e.what());
            rc = 1;
            continue;
        }
        evtx::binxml_parser parser;
        for (std::size_t i = 0; i < f.chunks().size(); ++i) {
            const auto chunk = f.chunk_bytes(i);
            parser.set_chunk(chunk, f.chunks()[i].file_offset);
            f.for_each_record_in_chunk(i, [&](const evtx::record& r) {
                if (o.limit != 0 && out->records() >= o.limit) return;
                if (!o.filter.empty()) {
                    std::string error;
                    evtx::dom_node root = parser.parse_lenient(r, &error);
                    if (!error.empty()) {
                        ++failed;
                        if (!o.quiet)
                            std::fprintf(stderr, "%s: record %llu: %s -- cannot tell whether it matches; "
                                                 "not written\n",
                                         path.c_str(), static_cast<unsigned long long>(r.identifier), error.c_str());
                        return;
                    }
                    evtx::filter_context ctx;
                    ctx.rec = &r;
                    std::optional<std::optional<std::string>> message;  // rendered once if asked for
                    if (o.filter.needs_message())
                        ctx.message = [&]() {
                            if (!message) {
                                if (o.resolve) evtx::resolve_parameters(root, catalog);
                                message = evtx::format_event_message(root, catalog);
                            }
                            return *message;
                        };
                    if (!o.filter.matches(root, ctx)) {
                        ++filtered;
                        return;
                    }
                }
                try {
                    out->add(chunk, r);
                } catch (const std::exception& e) {
                    ++failed;
                    if (!o.quiet)
                        std::fprintf(stderr, "%s: record %llu: %s -- not written\n", path.c_str(),
                                     static_cast<unsigned long long>(r.identifier), e.what());
                }
            });
        }
    }

    try {
        const std::size_t written = out->finish();
        std::fprintf(stderr, "wrote %zu event(s) to %s in %zu chunk(s)", written, o.write_evtx.c_str(),
                     out->chunks());
        if (!o.filter.empty()) std::fprintf(stderr, "; %zu filtered out", filtered);
        if (failed != 0) std::fprintf(stderr, "; %zu could not be written", failed);
        std::fputc('\n', stderr);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "--write-evtx: %s\n", e.what());
        return 1;
    }
    return failed != 0 ? 1 : rc;
}

} // namespace

static int run_main(int argc, char** argv) {
#ifdef _WIN32
    // Put stdout in binary mode.
    //
    // In text mode the CRT rewrites every LF on the way out as CR+LF. A
    // record value containing a bare LF therefore gains a carriage return,
    // and one containing CR+LF comes out as CR+CR+LF. That corrupts the very
    // bytes this tool exists to report, and it is invisible to any comparison
    // that normalises line endings -- which is how it survived until the XML
    // output was compared against Windows byte for byte.
    _setmode(_fileno(stdout), _O_BINARY);
#endif

    options o;
    std::vector<std::string> paths;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        const auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : nullptr; };

        if      (!std::strcmp(a, "-x") || !std::strcmp(a, "--xml"))     o.as_xml = true;
        else if (!std::strcmp(a, "-p") || !std::strcmp(a, "--pretty"))  { o.json.pretty = true; o.xml.pretty = true; }
        else if (!std::strcmp(a, "-m") || !std::strcmp(a, "--meta"))    o.json.include_metadata = true;
        else if (!std::strcmp(a, "--no-flatten"))                       o.json.flatten_named_data = false;
        else if (!std::strcmp(a, "-r") || !std::strcmp(a, "--recover")) o.recover = true;
        else if (!std::strcmp(a, "-q") || !std::strcmp(a, "--quiet"))   o.quiet = true;
        else if (!std::strcmp(a, "-c") || !std::strcmp(a, "--count"))   o.count_only = true;
        else if (!std::strcmp(a, "--resolve"))                          o.resolve = true;
        else if (!std::strcmp(a, "--offline"))                          o.offline = true;
        else if (!std::strcmp(a, "--shared-catalog"))                   o.shared_catalog = true;
        else if (!std::strcmp(a, "--portable"))                         o.portable = true;
        else if (!std::strcmp(a, "--ui-language")) { if (const char* v = next()) o.ui_languages.emplace_back(v); }
        else if (!std::strcmp(a, "--no-language-packs"))                o.no_language_packs = true;
        else if (!std::strcmp(a, "--root"))  { if (const char* v = next()) o.root = v; }
        else if (!std::strcmp(a, "--hives")) { if (const char* v = next()) o.hives = v; }
        else if (!std::strcmp(a, "--carve")) { o.carve = true; o.json.include_metadata = true; }
        else if (!std::strcmp(a, "--contiguous"))                       o.contiguous = true;
        else if (!std::strcmp(a, "--templates")) { if (const char* v = next()) o.template_paths.emplace_back(v); }
        else if (!std::strcmp(a, "--csv"))                              o.csv = true;
        else if (!std::strcmp(a, "--csv-fields")) {
            if (const char* v = next()) {
                std::string_view list = v;
                while (!list.empty()) {
                    const auto comma = list.find(',');
                    if (comma != 0) o.csv_opts.data_fields.emplace_back(list.substr(0, comma));
                    if (comma == std::string_view::npos) break;
                    list.remove_prefix(comma + 1);
                }
            }
        }
        else if (!std::strcmp(a, "--id") || !std::strcmp(a, "--record")) {
            const bool ids = !std::strcmp(a, "--id");
            const char* v = next();
            const auto ranges = v != nullptr ? evtx::parse_ranges(v) : std::nullopt;
            if (!ranges) return bad_option(a, v);
            for (const auto& [lo, hi] : *ranges) {
                if (ids) o.filter.event_ids.emplace_back(static_cast<std::uint32_t>(lo), static_cast<std::uint32_t>(hi));
                else     o.filter.record_ids.emplace_back(lo, hi);
            }
        }
        else if (!std::strcmp(a, "--provider")) { if (const char* v = next()) o.filter.providers.emplace_back(v); }
        else if (!std::strcmp(a, "--channel"))  { if (const char* v = next()) o.filter.channels.emplace_back(v); }
        else if (!std::strcmp(a, "--level")) {
            const char* v = next();
            const auto levels = v != nullptr ? evtx::parse_levels(v) : std::nullopt;
            if (!levels) return bad_option(a, v);
            o.filter.levels.insert(o.filter.levels.end(), levels->begin(), levels->end());
        }
        else if (!std::strcmp(a, "--since") || !std::strcmp(a, "--until")) {
            const char* v = next();
            const auto t = v != nullptr ? evtx::parse_time(v) : std::nullopt;
            if (!t) return bad_option(a, v);
            (!std::strcmp(a, "--since") ? o.filter.since : o.filter.until) = *t;
        }
        else if (!std::strcmp(a, "--data")) {
            const char* v = next();
            const auto c = v != nullptr ? evtx::parse_data_condition(v) : std::nullopt;
            if (!c) return bad_option(a, v);
            o.filter.data.push_back(*c);
        }
        else if (!std::strcmp(a, "--computer") || !std::strcmp(a, "--user") || !std::strcmp(a, "--text") ||
                 !std::strcmp(a, "--exclude-provider")) {
            const char* v = next();
            if (v == nullptr) return bad_option(a, v);
            auto& list = !std::strcmp(a, "--computer") ? o.filter.computers
                       : !std::strcmp(a, "--user")     ? o.filter.user_ids
                       : !std::strcmp(a, "--text")     ? o.filter.text
                                                       : o.filter.exclude_providers;
            list.emplace_back(v);
        }
        else if (!std::strcmp(a, "--task") || !std::strcmp(a, "--opcode") || !std::strcmp(a, "--exclude-id")) {
            const char* v = next();
            const auto ranges = v != nullptr ? evtx::parse_ranges(v) : std::nullopt;
            if (!ranges) return bad_option(a, v);
            auto& list = !std::strcmp(a, "--task")   ? o.filter.tasks
                       : !std::strcmp(a, "--opcode") ? o.filter.opcodes
                                                     : o.filter.exclude_event_ids;
            for (const auto& [lo, hi] : *ranges)
                list.emplace_back(static_cast<std::uint32_t>(lo), static_cast<std::uint32_t>(hi));
        }
        else if (!std::strcmp(a, "--keywords")) {
            const char* v = next();
            char* end = nullptr;
            const unsigned long long mask = v != nullptr ? std::strtoull(v, &end, 0) : 0;
            if (v == nullptr || end == v || *end != '\0' || mask == 0) return bad_option(a, v);
            o.filter.keywords = mask;
        }
        else if (!std::strcmp(a, "--where")) {
            const char* v = next();
            if (v == nullptr) return bad_option(a, v);
            try {
                o.filter.where.emplace_back(v);
            } catch (const evtx::query_error& e) {
                return bad_query(a, v, e);
            }
        }
        else if (!std::strcmp(a, "--xpath") || !std::strcmp(a, "--query-file")) {
            const char* v = next();
            if (v == nullptr) return bad_option(a, v);
            std::string query = v;
            if (!std::strcmp(a, "--query-file")) {
                std::ifstream in(std::filesystem::path(std::u8string(query.begin(), query.end())), std::ios::binary);
                if (!in) {
                    std::fprintf(stderr, "%s: cannot read %s\n", a, v);
                    return 2;
                }
                query.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
            }
            try {
                o.filter.windows_queries.push_back(evtx::parse_windows_query(query));
            } catch (const evtx::query_error& e) {
                return bad_query(a, query, e);
            }
        }
        else if (!std::strcmp(a, "--message")) { o.message = true; o.json.include_metadata = true; }
        else if (!std::strcmp(a, "--write-evtx")) {
            const char* v = next();
            if (v == nullptr) return bad_option(a, v);
            o.write_evtx = v;
        }
        else if (!std::strcmp(a, "--catalog")) { if (const char* v = next()) o.catalog_in = v; }
        else if (!std::strcmp(a, "--save-catalog")) { if (const char* v = next()) o.catalog_out = v; }
        else if (!std::strcmp(a, "-n") || !std::strcmp(a, "--limit")) {
            if (const char* v = next()) o.limit = std::strtoull(v, nullptr, 10);
        }
        else if (!std::strcmp(a, "-j") || !std::strcmp(a, "--threads")) {
            if (const char* v = next()) {
                // 0 means "let the library choose", which is deliberately not
                // one thread per core -- see kDefaultParallelism.
                o.threads = static_cast<unsigned>(std::strtoul(v, nullptr, 10));
            }
        }
        else if (!std::strcmp(a, "-h") || !std::strcmp(a, "--help")) { usage(); return 0; }
        else if (a[0] == '-')                                        { usage(); return 2; }
        else paths.emplace_back(a);
    }

    if (paths.empty()) { usage(); return 2; }

    if (o.csv && o.write_evtx.empty()) {
        o.csv_opts.message = o.message;
        if (!o.count_only) {
            std::string header;
            evtx::write_csv_header(header, o.csv_opts);
            std::fwrite(header.data(), 1, header.size(), stdout);
        }
    }

    evtx::message_catalog catalog;
    if (o.needs_catalog() || !o.catalog_out.empty()) {
        if (!o.catalog_in.empty()) {
            const std::size_t n = catalog.load(utf8_path(o.catalog_in));
            std::fprintf(stderr, "catalog: %zu providers from %s\n", n, o.catalog_in.c_str());
        }
        if (!o.root.empty()) {
            // Evidence from another machine: its own hives and binaries, and
            // nothing of this machine's.
            const std::filesystem::path root(std::u8string(o.root.begin(), o.root.end()));
            const std::filesystem::path hive_dir =
                o.hives.empty() ? root / "Windows" / "System32" / "config"
                                : std::filesystem::path(std::u8string(o.hives.begin(), o.hives.end()));
            evtx::registry_hive software, system;
            try {
                software.open(find_ignoring_case(hive_dir, "SOFTWARE"));
                system.open(find_ignoring_case(hive_dir, "SYSTEM"));
            } catch (const std::exception& e) {
                std::fprintf(stderr, "--root: cannot read the hives in %s: %s\n", hive_dir.string().c_str(), e.what());
                return 1;
            }
            if (software.dirty() || system.dirty())
                std::fputs("catalog: a hive was not flushed cleanly; recent changes in its .LOG files are not "
                           "replayed\n", stderr);
            const std::size_t n = catalog.load_from_hives(software, &system);
            std::fprintf(stderr, "catalog: %zu providers from the hives in %s\n", n, hive_dir.string().c_str());

            std::vector<std::string> languages = o.ui_languages;
            if (languages.empty()) languages = image_languages(system);
            else languages.push_back("en-US");
            auto lib = std::make_shared<evtx::resource_library>(languages, /*this_machine=*/false);
            lib->set_path_mapper([root](const std::string& p) { return into_root(root, p); });
            std::string system_root = "C:\\Windows", program_files = "C:\\Program Files";
            if (const auto nt = software.root().find("Microsoft\\Windows NT\\CurrentVersion"))
                if (const auto v = nt->value("SystemRoot"); v && v->as_string()) system_root = *v->as_string();
            if (const auto cv = software.root().find("Microsoft\\Windows\\CurrentVersion"))
                if (const auto v = cv->value("ProgramFilesDir"); v && v->as_string()) program_files = *v->as_string();
            lib->set_system_root(into_root(root, system_root));
            if (!o.no_language_packs) lib->find_language_packs(into_root(root, program_files));
            std::fprintf(stderr, "catalog: texts from %s, languages", root.string().c_str());
            for (const std::string& l : languages) std::fprintf(stderr, " %s", l.c_str());
            std::fprintf(stderr, ", %zu language pack(s)\n", lib->language_pack_count());
            catalog.use_resources(lib);
            catalog.set_allow_live(true);  // "live" here means the image's binaries
        } else {
            if (!o.offline) {
                const std::size_t n = catalog.load_from_registry();
                std::fprintf(stderr, "catalog: %zu providers from the registry\n", n);
            }
            catalog.set_allow_live(!o.offline);
            if (o.portable && !o.offline) {
                std::vector<std::string> languages = o.ui_languages;
                if (languages.empty()) languages = evtx::default_ui_languages();
                else languages.push_back("en-US");
                auto lib = std::make_shared<evtx::resource_library>(languages);
                if (o.no_language_packs) lib->clear_language_packs();
                catalog.use_resources(lib);
            }
        }
        if (catalog.provider_count() == 0)
            std::fputs("catalog: empty -- nothing will resolve\n", stderr);
    }

    if (!o.write_evtx.empty()) return write_mode(paths, o, catalog);

    int rc = 0;
    std::atomic<std::size_t> emitted{0};
    totals t{};
    // Borrowed templates point into these mappings, so they live until the end.
    std::vector<evtx::mapped_file> template_sources;
    evtx::template_library borrowed;
    for (const auto& tp : o.template_paths) {
        try {
            evtx::mapped_file m;
            m.open(utf8_path(tp));
            const std::size_t n = borrowed.add_image(m.bytes());
            std::fprintf(stderr, "templates: %zu from %s\n", n, tp.c_str());
            template_sources.push_back(std::move(m));
        } catch (const std::exception& e) {
            std::fprintf(stderr, "%s: %s\n", tp.c_str(), e.what());
            rc = 1;
        }
    }

    for (const auto& p : paths)
        rc |= o.carve      ? run_carve(p, o, borrowed, catalog, emitted, t)
              : is_evt(p)  ? run_evt(p, o, catalog, emitted, t)
                           : run(p, o, catalog, emitted, t);

    std::fprintf(stderr, "%zu decoded, %zu partial, %zu unrecoverable", t.ok.load(), t.partial.load(),
                 t.failed.load());
    if (!o.filter.empty()) std::fprintf(stderr, "; %zu filtered out", t.filtered.load());
    std::fputc('\n', stderr);
    if (o.resolve)
        std::fprintf(stderr, "resolved %zu parameter references (%zu left unresolved, "
                             "%zu records from unknown providers)\n",
                     t.expanded.load(), t.unresolved.load(), t.unknown_provider.load());
    if (o.message)
        std::fprintf(stderr, "rendered %zu event messages\n", t.messages.load());

    if (!o.catalog_out.empty()) {
        if (catalog.save(utf8_path(o.catalog_out)))
            std::fprintf(stderr, "catalog: %zu providers, %zu strings -> %s\n",
                         catalog.provider_count(), catalog.cached_string_count(),
                         o.catalog_out.c_str());
        else
            std::fprintf(stderr, "catalog: could not write %s\n", o.catalog_out.c_str());
    }
    return rc;
}

#ifdef _WIN32
// Arguments arrive as UTF-16 and go on as UTF-8, so filter text and file names
// in any language reach the filters and the file system intact. Through
// main(char**) they would come in the ANSI code page: "café" would not match
// the UTF-8 text of an event, and a name with accents could not be opened.
int wmain(int argc, wchar_t** wargv) {
    std::vector<std::string> args;
    args.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s(n > 0 ? static_cast<std::size_t>(n) : 1, '\0');
        if (n > 0) WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), n, nullptr, nullptr);
        s.resize(n > 0 ? static_cast<std::size_t>(n) - 1 : 0);
        args.push_back(std::move(s));
    }
    std::vector<char*> argv;
    for (std::string& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    return run_main(argc, argv.data());
}
#else
int main(int argc, char** argv) { return run_main(argc, argv); }
#endif
