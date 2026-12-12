# evtxlib

A C++20 library for reading and parsing Windows XML Event Log (`.evtx`) files.
MSVC-native, no third-party dependencies, built for forensic work: it validates
what it reads, keeps going when a file is damaged, and recovers records that
the Windows API will not show you.

**Decoded output is byte-identical to Windows' own renderer across 100,661
records — zero differences**, and event messages render
for both classic and modern providers. See [Validation](#validation).

Beyond reading logs it **carves** records out of memory images and disk space
([`docs/CARVING.md`](docs/CARVING.md)), **checks a log for tampering**
([`docs/INTEGRITY.md`](docs/INTEGRITY.md)), reads **legacy `.evt`** logs
([`docs/EVT.md`](docs/EVT.md)), **filters** and writes **CSV**, and renders
messages **without the Windows loader** — from a mounted image of another
machine, on any OS ([`docs/RESOURCES.md`](docs/RESOURCES.md),
[`docs/DEADBOX.md`](docs/DEADBOX.md)). Each of those is checked against
Windows itself, and none of them produces a wrong record in the checks: where
it cannot be sure, it says so instead.

## Why not just use the Windows API

`EvtQuery` with `EvtQueryFilePath` reads `.evtx` files, but it refuses dirty or
truncated files, cannot see deleted records, only runs on Windows, and is slow.
A cleared log is the clearest case: `Get-WinEvent` reports zero events for
`Microsoft-Windows-TaskScheduler/Operational` on the test machine, while evtxlib
recovers 28 records from its chunk free space.

## What it does

**Container layer**
- File and chunk headers parsed and CRC-32 validated — both chunk checksums,
  including the split-range header checksum.
- Record enumeration with identifiers and `FILETIME` timestamps, plus the
  trailing size-copy integrity check.
- Walks the chunks the file physically holds rather than the stale count in its
  header, so records in a dirty log are not missed.
- **Deleted-record recovery** (`--recover`): carves chunk free space for
  records that were superseded or cleared.
- Chunk signature scan (`--scan`) for truncated files and carved fragments.
- Every problem found is collected as a `defect` with its offset rather than
  thrown away.

**Binary XML layer**
- Full token stream: elements, attributes, CDATA, character and entity
  references, processing instructions, fragments, template instances, normal
  and optional substitutions, and nested BinXml values.
- Per-chunk name and template caches — the format stores each name once per
  chunk and shares template definitions across records.
- Complete value-type table: all base types plus array variants, including
  SID, GUID, `FILETIME`, `SYSTEMTIME`, `SizeT`, the hex integers and the
  float edge cases.
- **JSON output** in the shape log pipelines expect, with `<Data Name="X">`
  folded to `"X":`.
- **Partial decoding** (`parse_lenient`): a record that fails mid-way still
  yields everything decoded up to that point, including the open element
  chain. On the test machine's samples that turns 341 unrecoverable carved records
  into 83 — the rest give up usable data.

**Rendering**
- **JSON** in the shape log pipelines expect (see above).
- **XML byte-identical to Windows**, which is to say to `EvtRender` -- what
  Event Viewer's XML view, `wevtutil qe /f:xml` and `Get-WinEvent`'s `ToXml()`
  produce. 100,661 of 100,661 records match exactly.
- **Typed accessors** for the System section and named data fields, for code
  that wants EventID, provider and SID without rendering and re-parsing text.

**Message resolution**
- Provider catalog built from the registry: modern (ETW) publishers by GUID and
  classic (EventLog) sources by channel: 1,123 providers on the test machine.
- **`%%N` parameter references expanded** from the provider's parameter message
  table, so Defender's `Product Name` reads "Microsoft Defender Antivirus"
  instead of `%%827`.
- **Event messages rendered** for both classic and modern (ETW) providers, with
  the full FormatMessage escape syntax including the `%1!S!` insert format
  specifiers.
- **`WEVT_TEMPLATE` manifests parsed** — the PE resource that maps an event to
  a message id, which a record does not carry. Includes template item
  descriptors, **value maps** and **bit maps**, so a Servicing record holding
  `5000` renders as `Absent` the way Windows shows it, rather than as the raw
  number. See [`docs/WEVT.md`](docs/WEVT.md).
- **Type-correct insert rendering** from each template item's output type: hex
  integers (with Windows' non-uniform digit case), nanosecond timestamps, and
  status codes — `win:NTSTATUS` resolved through ntdll's message table, which
  is where `STATUS_SUCCESS` comes from, and `win:Win32Error` / `win:HResult`
  through the system table. All cached in the catalog, so an offline render
  does not depend on the analyst's own OS strings.
- **Exportable catalog** (`--save-catalog`) carrying both the provider paths and
  every string resolved, so a log acquired from one machine can be rendered
  elsewhere without its binaries. `--offline` refuses to consult the local OS
  at all, so a same-named provider on the analyst's box cannot quietly supply
  text that was never on the subject host.

**Recovery** ([`carve.hpp`](include/evtx/carve.hpp), `evtxdump --carve`)
- Chunks and records found in **arbitrary data** — memory images, unallocated
  space, pagefiles — by signature, wherever they lie.
- Records whose chunk is gone are decoded **in place** against an inferred chunk
  start, or **detached** with templates borrowed from other chunks
  (`binxml_parser::parse_detached`). Every decode is confined to bytes proven to
  belong to the record, and **spliced records** — two halves from different
  memory pages — are refused. Recovered 99.6–100% of reachable records from
  page-shuffled images of five logs, **zero wrong**.
- Slack records whose template was overwritten are reconstructed with the
  template from elsewhere in the file: in `Setup.evtx`, 131 of 142 had
  previously been decoded with **another event's template**.

**Integrity** ([`integrity.hpp`](include/evtx/integrity.hpp), `evtxinfo -I`)
- Missing and out-of-order record numbers, records **hidden inside the record
  before them** (decoded and named), renumbering after a deletion, altered or
  deleted records whose earlier copies survive in free space, logs cleared,
  audit policy changes, clock changes. 45 of 45 tampering scenarios detected,
  no false alert on untouched logs.

**Other formats and outputs**
- **Legacy `.evt`** logs (NT through Server 2003), ring buffer and split
  records included; 2,587 of 2,587 records byte-identical to Windows' own
  reader. Read automatically by both tools.
- **Filters** from quick flags (event ID, provider, channel, level, time,
  EventRecordID, computer, user, task, opcode, keywords, data fields, text
  anywhere, exclusions) to a **filter language** (`--where`: any field, any
  operator, and/or/not, regular expressions, relative times, the rendered
  message) and **Windows' own XPath and Event Viewer query XML** (`--xpath`,
  `--query-file`), with **custom filters in code**. See
  [`docs/FILTERS.md`](docs/FILTERS.md). And **CSV** output.
- **Filtered copies written as `.evtx`** ([`writer.hpp`](include/evtx/writer.hpp),
  `evtxdump --write-evtx`): the events a filter selects, from one log or
  several, saved as a new log that Event Viewer opens like one Windows
  exported, every event carried over exactly as it was -- to a file, or
  **in memory**, as bytes for you to handle. See
  [`docs/WRITING.md`](docs/WRITING.md).
- An **iterator API**: `for (const evtx::event& e : evtx::events(f))`.

**Message resolution without the loader**
- PE resources, MUI satellites, Language Experience Packs, MUI checksums and
  `SystemResources` read directly ([`pe.hpp`](include/evtx/pe.hpp)):
  **363,378 of 363,378 messages identical to `FormatMessage`**, 715 of 715
  manifests, 9,460 of 9,460 status texts.
- **Registry hives** read directly ([`registry.hpp`](include/evtx/registry.hpp)),
  so `--root` renders a mounted image's logs with **its own** providers and
  binaries, on any OS.

**Parallelism**
- **Per-chunk threading** ([`parallel.hpp`](include/evtx/parallel.hpp)). A chunk
  is self-contained -- name and template offsets are chunk-relative -- so each
  worker gets its own parser and shares nothing. Results are emitted in chunk
  order by the calling thread, so output is identical at any thread count.
- `file::for_each_record_in_chunk` is safe to call concurrently for different
  chunks: everything it reads is fixed at open time, and the defect list is
  guarded. evtxdump gives each worker its own **clone of the message catalog**
  (`message_catalog::clone`) and folds them back afterwards
  (`merge_from`), so resolution scales instead of queueing on one lock.

**Safety.** Memory-mapped and zero-copy; every read is bounds-checked through
[`cursor.hpp`](include/evtx/cursor.hpp), so malformed input yields a
`parse_error` carrying its file offset, never an out-of-bounds read. Depth,
element-count and substitution-count ceilings bound recursion and allocation
on hostile input.

## Build

CMake 3.20+ and a C++20 compiler. Developed with MSVC 14.5 (Visual Studio 2026).

```powershell
cmake -S . -B build -DEVTXLIB_WARNINGS_AS_ERRORS=ON
cmake --build build --config Release
```

Builds clean at `/W4 /WX`.

```powershell
ctest --test-dir build -C Release              # unit tests and Windows validations
ctest --test-dir build -C Release -LE validation   # without the slower machine-dependent ones
cmake --install build --prefix C:\opt\evtxlib
```

The unit tests build their EVTX, `.evt`, hive and PE inputs byte by byte
([`tests/unit/builder.hpp`](tests/unit/builder.hpp)), since real logs are
evidence and stay out of the repository. An installed tree provides
`find_package(evtxlib)` and the target `evtx::evtx`:

```cmake
find_package(evtxlib 0.1 REQUIRED)
target_link_libraries(app PRIVATE evtx::evtx)
```

## Use

```cpp
#include <evtx/events.hpp>
#include <evtx/json.hpp>

evtx::file f("System.evtx");
for (const evtx::event& e : evtx::events(f)) {   // decoded as the loop reaches them
    std::string json;
    evtx::write_json(json, e.root, *e.rec);
    std::puts(json.c_str());
}
```

`f.records()` gives the records without decoding them. The same, by hand,
with control over the parser:

```cpp
#include <evtx/binxml.hpp>
#include <evtx/file.hpp>
#include <evtx/json.hpp>

evtx::open_options opts;
opts.recover_slack_records = true;        // carve deleted records too

evtx::file f("System.evtx", opts);
evtx::binxml_parser parser;

for (std::size_t i = 0; i < f.chunks().size(); ++i) {
    // Names and templates are chunk-relative, so point the parser at the
    // chunk once and reuse it across that chunk's records.
    parser.set_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);

    f.for_each_record_in_chunk(i, [&](const evtx::record& r) {
        std::string error;
        const evtx::dom_node doc = parser.parse_lenient(r, &error);

        std::string json;
        evtx::write_json(json, doc, r);
        std::puts(json.c_str());
    });
}
```

Records and DOM nodes borrow from the memory map and the parser's name cache,
so both must outlive them.

### In parallel

```cpp
#include <evtx/parallel.hpp>

evtx::file f("System.evtx");

evtx::for_each_chunk_parallel(
    f,
    // On a worker thread, with a parser already pointed at this chunk;
    // w.index tells workers apart (evtxdump gives each its own catalog).
    [](std::string& out, evtx::worker& w, const evtx::record& r) {
        const evtx::dom_node doc = w.parser.parse_lenient(r);
        evtx::write_xml(out, doc);
        out.push_back('\n');
    },
    // On the calling thread, in chunk order.
    [](std::size_t, const std::string& rendered) {
        std::fwrite(rendered.data(), 1, rendered.size(), stdout);
    });
```

### Without a renderer

For triage you usually want fields, not documents:

```cpp
#include <evtx/system.hpp>

const evtx::dom_node doc = parser.parse_lenient(r);
const evtx::system_properties sys = evtx::read_system_properties(doc);

if (sys.event_id == 1116 && sys.provider_name == "Microsoft-Windows-Windows Defender") {
    if (const evtx::value* threat = evtx::data_field(doc, "Threat Name"))
        std::printf("%s  %s  %s\n", sys.time_created.c_str(),
                    sys.user_id.c_str(), threat->to_string().c_str());
}
```

`system_properties` copies its strings, so it outlives the DOM. A missing
`qualifiers` means a modern ETW event; a `qualifiers` of 0 means a classic one,
which is why it is an `optional` rather than a plain integer.
[`examples/list_logons.cpp`](examples/list_logons.cpp) is this, filtered from
the command line.

## Tools

```powershell
.\build\Release\evtxinfo.exe --recover --verbose System.evtx   # validate structure
.\build\Release\evtxdump.exe --recover --meta System.evtx      # JSON Lines
```

`evtxdump -p` pretty-prints; `-m` adds an `_evtx` object with the record id,
timestamp, origin and file offset; `-n N` limits output; `-j N` parses N chunks
in parallel.

**Threading does not change the output.** Chunks are rendered on worker threads
but emitted in chunk order by the caller's thread, so the bytes are identical
at any thread count -- verified by hashing the output at 1, 2, 4, 8, 16 and 28
workers for both JSON and XML. `-n` forces a single thread, since a limit
implies stopping early and in order.

```json
{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-WHEA-Logger",
"Guid":"{c26c4f3c-3f66-4e99-8f8a-39405cfed220}"}},"EventID":17,"Level":3,
"Keywords":"0x8000000000000000","TimeCreated":{"#attributes":{"SystemTime":
"2026-11-14T08:05:57.9935188Z"}},"EventRecordID":5080246,"Channel":"System",
"Computer":"DESKTOP-EXAMPLE","Security":{"#attributes":{"UserID":"S-1-5-19"}}},
"EventData":{"ErrorSource":4,"ValidBits":"0xdf","VendorID":"0x8086",
"PrimaryDeviceName":"PCI\\VEN_8086&DEV_0000&SUBSYS_00008086&REV_01"}}}
```

### XML output

```powershell
.\build\Release\evtxdump.exe --xml System.evtx
```

```xml
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider
Name='Microsoft-Windows-WHEA-Logger' Guid='{c26c4f3c-3f66-4e99-8f8a-39405cfed220}'/>
<EventID>17</EventID>...<Security UserID='S-1-5-19'/></System><EventData><Data
Name='ValidBits'>0xdf</Data>...</EventData></Event>
```

(wrapped here for the page; the real output is one unbroken line per record).

### Message resolution

```powershell
# expand %%N references and render event messages
.\build\Release\evtxdump.exe --resolve --message System.evtx

# on the subject host: capture a catalog alongside the evidence
.\build\Release\evtxdump.exe -c --resolve --save-catalog host.catalog *.evtx

# on the analysis box: resolve from that catalog only, never the local OS
.\build\Release\evtxdump.exe --resolve --offline --catalog host.catalog System.evtx
```

Without `--resolve`, output is unchanged — resolution is opt-in, and the
structural output stays byte-identical to Windows either way.

Two things to be aware of when resolution matters evidentially:

- Message strings are **localised to the host's UI language**. The catalog
  records whatever that host produced, so one captured on a pt-BR machine
  carries pt-BR text. The structural output is unaffected.
- The cache is keyed by provider name and message id. It records the binary
  path the string came from but does not pin that binary's version, so a
  provider updated between capture and analysis can have shifted a string
  under the same id. Capture the catalog at the same time as the evidence,
  and prefer `--offline` so the analyst's own machine is never consulted.

### Filters and CSV

```powershell
# errors and criticals since a date, as a table with two data fields as columns
.\build\Release\evtxdump.exe --level error,critical --since 2026-12-01 `
    --csv --csv-fields param1,param2 System.evtx > errors.csv
# by ID range and data field (equals with =, contains with ~)
.\build\Release\evtxdump.exe --id 4624,4625 --data TargetUserName~admin Security.evtx
# the filter language: any field, any operator, and/or/not
.\build\Release\evtxdump.exe --where "EventID = 1 and (Image $= '\powershell.exe' or CommandLine ~ '-enc')" Sysmon.evtx
.\build\Release\evtxdump.exe --where "Level <= warning and TimeCreated > now-24h and not Provider = disk" System.evtx
# Windows' own XPath, as Event Viewer's "Filter Current Log" builds it, or a saved <QueryList>
.\build\Release\evtxdump.exe --xpath "*[System[(EventID=7001 or EventID=7002) and Level<=3]]" System.evtx
.\build\Release\evtxdump.exe --query-file my-view.xml System.evtx
```

Every filter -- the language, the XPath rules and what Windows refuses, and
custom filters in code -- is described in [`docs/FILTERS.md`](docs/FILTERS.md).

Filtering happens before message resolution and rendering, so it saves their
cost too. CSV is RFC 4180 with CRLF rows; the event's data goes in a final
`Data` column as one JSON object, so nothing is lost whatever the event.

### Filtered copies

```powershell
# keep only Sysmon's Process Create events, as a log of their own
.\build\Release\evtxdump.exe --id 1 --write-evtx process-create.evtx Sysmon.evtx
# errors from two logs, in one file to hand over
.\build\Release\evtxdump.exe --level error --write-evtx errors.evtx Application.evtx System.evtx
```

Any of the filters above applies. The new file opens in Event Viewer (*Open
Saved Log*), `Get-WinEvent -Path` and `wevtutil` like a log Windows exported,
and each event in it renders exactly as it did in the original; the writer
never replaces an existing file. In code it is `evtx::write_filtered(file,
filter, path)`, or `evtx::evtx_writer` to choose records one by one -- to a
file, or in memory (`evtx_writer out;` ... `out.take()` gives the bytes) for
you to store or send as you like. How it works and how it was checked:
[`docs/WRITING.md`](docs/WRITING.md).

### Carving, integrity, legacy logs

```powershell
# recover what an image holds; orphaned records reconstructed with templates
# from the chunks found, or from the same machine's logs
.\build\Release\evtxdump.exe --carve --templates System.evtx memory.raw
.\build\Release\evtxinfo.exe -C memory.raw              # what can be recovered

# corruption and tampering report; exit status 3 on any alert
.\build\Release\evtxinfo.exe -I Security.evtx
.\build\Release\evtxinfo.exe -I --json Security.evtx

# legacy logs are recognised by their header
.\build\Release\evtxdump.exe -x AppEvent.Evt
```

### Another machine's evidence

```powershell
# its own registry, binaries, MUI files and language packs; nothing of this
# machine's -- works the same on Linux with a mounted image
.\build\Release\evtxdump.exe --root E:\ --message E:\Windows\System32\winevt\Logs\System.evtx
```

`--portable` uses the same PE reader on this machine's own binaries instead of
the Windows loader (the default off Windows).

Collect test logs from the current machine with `scripts\collect-samples.ps1`.
The live logs in `C:\Windows\System32\winevt\Logs` cannot be opened without
elevation — the share flags are correct, the directory ACL is not readable by a
normal user — so export copies with `wevtutil epl`, or run elevated.

## Validation

Every capability is checked against Windows itself, or against the unmodified
data, rather than against expectations written here:

| What | Reference | Result | Details |
|---|---|---|---|
| XML rendering | `Get-WinEvent` `ToXml()` | 100,661 of 100,661 records byte-identical | below |
| Fields | `Get-WinEvent` | 2,058,348 fields, 0 differences | below |
| Event messages | `Get-WinEvent` `.Message` | 100,218 of 100,282; 64 deliberate | below |
| Filters | `Get-WinEvent -FilterXPath`, `EventLogQuery`, `.Message` | same events selected, 105 of 105 cases | [`docs/FILTERS.md`](docs/FILTERS.md#how-it-was-checked) |
| CSV | evtxdump's JSON output | 73,644 rows parsed back, 0 differences | [Filters and CSV](#filters-and-csv) |
| Carving | the intact log | 99.6–100% of reachable records, 0 wrong | [`docs/CARVING.md`](docs/CARVING.md) |
| Tampering | edits that recompute CRCs | 45 of 45 detected, no false alerts | [`docs/INTEGRITY.md`](docs/INTEGRITY.md) |
| `.evt` | Windows' `EventLogReader` | 2,587 of 2,587 records byte-identical | [`docs/EVT.md`](docs/EVT.md) |
| Written `.evtx` copies | `Get-WinEvent -Path` on the written files | 177,751 of 177,751 events byte-identical; 30,486 messages identical to the originals' | [`docs/WRITING.md`](docs/WRITING.md) |
| Message tables | `FormatMessageW` | 363,378 of 363,378 identical | [`docs/RESOURCES.md`](docs/RESOURCES.md) |
| Registry hives | `RegLoadAppKey` | 9,471 keys, 8,605 values, 0 mismatches | [`docs/DEADBOX.md`](docs/DEADBOX.md) |
| Dead-box rendering | the test machine's own | 124 MB of output byte-identical | [`docs/DEADBOX.md`](docs/DEADBOX.md) |

### XML, byte for byte

[`tests/validate_xml.py`](tests/validate_xml.py) is the strictest check here:
no flattening, no normalisation, no whitespace tolerance. Either the bytes
match `EvtRender`'s output or they do not.

```
Application.evtx    compared=27057  byte-identical=27057  differing=0
PowerShell/Oper.    compared=990    byte-identical=990    differing=0
Setup.evtx          compared=583    byte-identical=583    differing=0
Windows Defender    compared=8941   byte-identical=8941   differing=0
System.evtx         compared=45597  byte-identical=45597  differing=0
Sysmon/Operational  compared=17493  byte-identical=17493  differing=0

TOTAL  compared=100661  byte-identical=100661 (100.0000%)  differing=0
```

It immediately earned its keep by finding a bug nothing else could: **`stdout`
was in text mode**, so the CRT rewrote every LF on the way out as CR+LF. A
record value containing a bare LF silently gained a carriage return, and one
containing CR+LF came out as CR+CR+LF — the tool was corrupting the very bytes
it exists to report. Every other comparison in the suite normalises line
endings somewhere, so all of them passed while it was happening.

Finding it also corrected a claim made earlier in this project: the apparent
CRLF-to-LF difference against Windows was attributed to XML line-ending
normalisation, and it was not. Windows emits CRLF faithfully; the harness's
`read_text()` was normalising the ground truth on read, and the real difference
was an extra carriage return of our own making. Both the harnesses and the
reasoning were wrong, in a way that two layers of normalisation hid.

A Sysmon log later caught the harness itself. It joined Windows' records with a
fixed marker and split on it afterwards; Sysmon logs every command line, so the
log held earlier runs of the harness, marker included, and 17 records came out
cut in two. Both harnesses now draw a fresh marker on every run.

### Structure, flattened

[`tests/validate_against_windows.py`](tests/validate_against_windows.py) renders
every record twice: once with evtxdump and once with `Get-WinEvent`'s
`ToXml()`, which goes through the same `EvtRender` path Event Viewer and
`wevtutil` use. Both sides are flattened to `path -> value` maps and compared
field by field, so a difference is reported against a concrete field.

Two details in that harness earn their keep, both learned the hard way when a
run under load reported a plausible-looking 53.8% match:

- **Ground truth is written to a file by `System.IO.File`, not returned through
  the PowerShell pipeline.** PowerShell's output formatter wraps long strings
  at the console width, and a wrapped line injects newlines into the middle of
  XML attribute values. The symptom is thousands of differing fields with
  identical paths, appearing only when the console happens to be narrow -- so
  it reproduces in a background job and vanishes when run by hand.
- **Records are paired by `EventRecordID`, never by position.** Index pairing
  looks fine until the two sides disagree on how many records there are, and
  then every later comparison runs against the wrong record. Pairing by
  identity turns that into an explicit `record id mismatch` line.

Before trusting either harness, it is worth confirming both sides are
deterministic. `evtxdump` over a 20 MB log produces a byte-identical 23.5 MB of
JSON across repeated runs (SHA-256 verified), as does `Get-WinEvent`; any
variation in results is therefore the harness, not the parser.

```
Application.evtx                       records=27057  identical=27057  fields=866332
Microsoft-Windows-PowerShell_Oper...   records=990    identical=990    fields=18968
Microsoft-Windows-Windows_Defende...   records=8941   identical=8941   fields=251919
Setup.evtx                             records=583    identical=583    fields=11706
System.evtx                            records=45597  identical=45597  fields=909423

TOTAL  records=83168  identical=83168 (100.0000%)  fields=2058348  diff=0 missing=0 extra=0
```

Container-level checks over the same corpus: file header CRC-32 matches on
every file, chunk header and chunk record CRC-32 match on all 765 chunks,
record counts equal `next_record_identifier - 1` exactly, and record
identifiers run contiguously from 1.

[`tests/validate_messages.py`](tests/validate_messages.py) does the same for
rendered messages against `Get-WinEvent`'s `.Message`, which is the text Event
Viewer displays:

```
Application.evtx    rendered=26679  identical=26679 (100.00%)  differing=0
PowerShell/Oper.    rendered=990    identical=990   (100.00%)  differing=0
Setup.evtx          rendered=583    identical=583   (100.00%)  differing=0
System.evtx         rendered=45596  identical=45596 (100.00%)  differing=0
Windows Defender    rendered=8941   identical=8937  ( 99.96%)  differing=4
Sysmon/Operational  rendered=17493  identical=17433 ( 99.66%)  differing=60

TOTAL  rendered=100282  identical=100218  differing=64  unrendered=0
```

The Sysmon log, a third-party provider, found one real bug on the way in:
Windows writes a 64-bit hex insert in upper case (`LogonId: 0x2CD9FF`) unless
the value is declared a pointer, and evtxlib had every 64-bit hex insert in
lower case -- which changed all 8,725 of its Process Create messages. The
earlier logs held only a pointer, so nothing had shown it.

Nothing is left unrendered: `WEVT_TEMPLATE` parsing covers the modern ETW
providers, so `Setup.evtx` and the PowerShell log — which previously produced
no messages at all — now render completely.

**The 64 remaining differences are deliberate.** Windows re-scans *inserted*
text for further insert references, so a Defender `Path` value containing
`%3A` has its URL-encoded colons replaced by insert 3, which is a GUID:

```
windows : ...&se=2026-06-25T23{C6FCF5F0-F1B1-425D-B6CD-A22E09AEEEA3}A45{C6FC...
evtxlib : ...&se=2026-06-25T23%3A45%3A49Z&rscd=attachment%3B+filename%3DGlas...
```

Sysmon's 60 are the same thing in command lines: a script containing
`'token %02x at %d'` gets the event's own `UtcTime` in place of `%02`, and a
`%%3A` in a URL becomes the text of system error 3 ("The system cannot find the
path specified"). Every one of the 60 differences starts at such a sequence.

evtxlib substitutes into the template only, so the real path survives. For
forensic use the bytes matter more than bug-for-bug fidelity. Both this and the
locale direction marks Windows injects into timestamps are documented in
[`docs/WEVT.md`](docs/WEVT.md).

Five differences these comparisons caught, each confirmed against Windows and
written up in [`docs/FORMAT.md`](docs/FORMAT.md):

| Symptom | Cause |
|---|---|
| `0x00000000000000df` vs `0xdf` | hex integers render unpadded |
| Correct text followed by mojibake | `StringType` ends at the first NUL, not the declared size |
| Spurious `<Binary/>` elements | an optional substitution with a NULL value suppresses its element, and that must not propagate to ancestors |
| Field paths shifting for single-element arrays | an array-valued substitution repeats its containing element |
| A trailing `!S!` on rendered messages | `%1!S!` is one insert plus a printf spec; the whole spec must be consumed |

## Fuzzing

The parser ingests untrusted evidence, so the bounds checking is fuzzed rather
than asserted. MSVC ships libFuzzer and AddressSanitizer with the "C++
AddressSanitizer" component:

```powershell
cmake -S . -B build-fuzz -DEVTXLIB_FUZZ=ON -DEVTXLIB_BUILD_TOOLS=OFF
cmake --build build-fuzz --config Release
python scripts\make_fuzz_corpus.py          # seeds from real logs
python scripts\make_extra_corpus.py         # seeds for carve, integrity, evt, pe, registry
.\scripts\run-fuzz.ps1 chunk -Seconds 120
.\scripts\fuzz-campaign.ps1 -Seconds 600 -Jobs 2   # one target at a time; ~500 MB per worker
```

Two targets, both forcing the container signature so the fuzzer spends its
budget on parsing rather than rediscovering an 8-byte magic value:

- **`fuzz_chunk`** treats the input as a 64 KiB chunk and drives the binary XML
  layer directly — the token stream, the chunk-relative name and template
  lookups, substitution arrays, value decoding and JSON rendering. This is
  where the interesting coverage is, because every one of those reads an offset
  the input controls.
- **`fuzz_file`** runs the whole pipeline over a synthetic image: container
  parsing, CRC validation, record walking, slack carving and chunk scanning,
  under three different `open_options` combinations.
- **`fuzz_wevt`** parses `WEVT_TEMPLATE` manifests. This surface deserves it as
  much as the EVTX one: the resource comes out of a third-party provider
  binary, every field in it is an offset or a count the parser follows, and
  none of it is signed or checksummed. Seeded with 153 real manifests extracted
  from the test machine's registered providers by
  [`scripts/collect-wevt-corpus.ps1`](scripts/collect-wevt-corpus.ps1).

[`scripts/make_fuzz_corpus.py`](scripts/make_fuzz_corpus.py) seeds both from
real logs, which matters: the fuzzer starts from valid template definitions and
name tables instead of having to invent them.

Five more targets cover the parsers added since: **`fuzz_carve`** (chunk and
orphan discovery, chunk-start inference, detached decoding, the page rule),
**`fuzz_integrity`**, **`fuzz_evt`**, **`fuzz_pe`** (resource trees, message
tables, FormatMessage emulation) and **`fuzz_registry`** (every subkey-list
form, big-data values). [`scripts/make_extra_corpus.py`](scripts/make_extra_corpus.py)
seeds them. They have had only a few minutes each so far -- between 1,700 and
219,000 executions, no findings -- which is a smoke test, not a campaign.

### What it found

A **heap-buffer-overflow in `crc32_update`**, hit independently by three of four
workers within ten minutes. Reached through `scan_for_chunks`: a chunk signature
can sit within 8 bytes of the end of an image, and `parse_chunk_header` then
built a chunk span shorter than the 512-byte header it was about to checksum.
The chunk-header CRC32 covers the fixed ranges `[0,120)` and `[128,512)` --
dictated by the format, not by how many bytes are actually present -- and
`std::span::subspan` does **not** bounds check, so the CRC walked off the end of
the mapping.

The fix refuses a chunk without a complete header, requires a whole header
before the scan treats a signature as a chunk, and routes every CRC range
through a clamped helper so this class of mistake cannot recur.

Worth stating plainly: the bounds checking in `cursor` was sound and caught
everything it covered -- the bug was in the handful of places that bypassed it
with a raw `subspan`. That is the kind of gap a fuzzer finds and review does
not.

Fuzzing the manifest parser found no memory-safety bug but did find a
**denial-of-service**: 18 s unit times and hard timeouts, from three
compounding paths — repeated block references multiplying the event list,
shared templates re-walked once per event, and a linear map lookup inside a
loop over every item. Each is now deduplicated or hashed.

That fix was incomplete, which only the next fuzzing pass revealed: the hard
timeouts were gone but fresh 14-21 s units appeared, because the work ceilings
were *per provider* and per-provider ceilings do not compose. A 240 KiB input
can declare ~12,000 providers each scanning ~30,000 descriptors. The ceilings
are now totals for one manifest, spent from a single shared budget, sized
against the 153 real manifests on the test machine (worst case: 42 providers, 331
descriptors, 2,438 events — so at least 20x headroom). Worst crafted input:
**21 s before, 2.8 s after** on an `/Od` ASan build.

This one matters more than it looks: the manifest comes from a provider binary
on the subject host, so a DoS there is reachable by anyone who can register an
event provider on a machine whose logs are later triaged.

### Where it stands

| | Runs | Features | Corpus |
|---|---|---|---|
| `fuzz_chunk` | 78,235 | 4,259 | 1,014 units, 6.1 MB |
| `fuzz_file` | 36,253 | 17,836 | 1,359 units, 62.1 MB |

Clean, on the fixed build, 540 s x 4 workers per target. Replaying the whole
file corpus (1,360 units) through the fixed build is also clean.

`fuzz_file` reaches four times the features of `fuzz_chunk` despite a third of
the runs, which is the `max_len` fix showing: a whole-file input needs the
4 KiB header plus a 64 KiB chunk before it carries a single record, so the
earlier 65536 ceiling had been truncating every seed below that and confining
the target to the truncated-file paths.

Throughput is 16-37 execs/s per worker. That is low in absolute terms, but each
unit is up to 136 KiB driven through the full pipeline under ASan, twice over
for the strict and lenient parsers, plus JSON rendering.

Three practical notes, all of which cost real time to work out:

- **Size `-Jobs` to the machine's memory.** Each ASan worker settles around
  500 MB. Five targets at four workers each is about 10 GB, which on a 16 GB
  machine exhausted memory: one target at a time, a worker or two each.

- The ASan runtime is **version-locked to the compiler** and ships beside
  `cl.exe` rather than on `PATH`, so a target launched directly exits
  `0xC0000135`, and a mismatched runtime aborts silently with no output at all.
  The build stages the right DLL next to each executable, so nothing needs to
  be on `PATH`.
- Do **not** define `_DISABLE_VECTOR_ANNOTATION` / `_DISABLE_STRING_ANNOTATION`
  for these targets. The libFuzzer runtime MSVC ships is built with the STL
  container annotations on, and disabling them here makes ASan report a
  container-overflow inside libFuzzer's own `std::string` handling before the
  first unit even runs.

## Performance

`System.evtx`, 20.1 MB, 45,597 records, on a 28-core machine. Seconds, best of
three, output to the null device so the figures measure parsing and rendering
rather than the disk. Reproduce with [`scripts/bench.ps1`](scripts/bench.ps1).

| mode | -j 1 | -j 2 | -j 4 | -j 8 | -j 16 |
|---|---|---|---|---|---|
| parse only | 0.84 | 0.51 | 0.30 | 0.21 | **0.17** |
| parse + JSON | 1.46 | 0.71 | 0.45 | **0.42** | 0.40 |
| parse + XML | 1.29 | 0.69 | 0.44 | **0.43** | 0.41 |
| parse + resolve + message, a catalog per worker (default) | 1.23 | 0.74 | 0.50 | 0.44 | **0.42** |
| parse + resolve + message, one shared catalog (`--shared-catalog`) | 1.19 | 0.76 | **0.57** | 0.79 | 0.83 |

For comparison, `Get-WinEvent` with `ToXml()` manages about 1,500 records a
second on the same file; single-threaded evtxdump is roughly 35,000 and
parse-only parallel is about 270,000.

**Where it stops scaling, and why.** Parse-only keeps improving to about 4.9x.
The rendering paths flatten at four to eight workers at roughly 3.5x, because
every chunk still funnels through one writer thread and the output is larger
than the input. Message resolution with one shared catalog peaks at four
workers and *degrades* beyond that, because a lookup mutates the caches it
reads, so the catalog holds its lock for the whole of a resolution. Giving each
worker its own clone of the catalog (`message_catalog::clone`, folded back with
`merge_from` so `--save-catalog` still sees every string) removes the lock from
the hot path: resolution then keeps improving to eight workers, 2.8x over one,
and the clones cost one registry load in total, not one per worker. That is now
the default; `--shared-catalog` keeps the old behaviour for memory-tight runs.

Two things were tried and reported here because they did not work, not because
they did:

- Reserving the per-chunk render buffer up front, on the theory that allocator
  contention explained the plateau. The curve did not move. The reserve was
  kept on principle, but it bought nothing.
- Defaulting `-j 0` to one thread per core. On the test machine that is 28, which
  measurement says is no better than 8 for rendering and clearly worse than 4
  for resolution. `-j 0` therefore picks 8, capped by core count, and the
  reasoning is in `kDefaultParallelism` rather than left as a magic number.

With `--portable` the same runs read message tables through evtxlib's own PE
reader: equal speed on Defender and Setup, about 15% slower on System and
Application, whose message tables are the largest (best of three, eight
workers, writing JSON).

## Roadmap

The previous three items -- multi-bit `BMAP` rendering, a per-worker catalog,
`.evt` support -- are done (see above). What is left:

1. **A fuzzing campaign for the five newest parsers** (`fuzz_carve`,
   `fuzz_integrity`, `fuzz_evt`, `fuzz_pe`, `fuzz_registry`). The targets and
   their seeds are in place; they have only had a few minutes each so far.
2. **Carving checked on a real memory image.** So far only on images built
   from real logs (shuffled pages, wiped headers, junk between chunks).
3. **Clock changes correlated across logs**, so a time drop in Application can
   be explained by System's own clock-change events.
4. **Hive transaction logs** (`.LOG1`/`.LOG2`) replayed for dirty hives.
5. **Windows' XPath query syntax** for filters, so existing `Get-WinEvent`
   queries can be reused as they are.

## License

MIT — see [`LICENSE`](LICENSE). Third-party material and the provenance of
[`docs/FORMAT.md`](docs/FORMAT.md) and [`docs/WEVT.md`](docs/WEVT.md) are
documented in [`NOTICE.md`](NOTICE.md). No LGPL code is used or linked.
