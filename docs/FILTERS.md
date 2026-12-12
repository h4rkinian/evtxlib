# Filtering events

Four ways to say which events you want, from quick to anything at all:

1. **Quick flags** for the everyday cases: `--id 4624,4625 --level error`.
2. **The filter language**, `--where`: any field, many operators, and/or/not.
3. **Windows' own queries**, `--xpath` and `--query-file`: the XPath Event
   Viewer builds, and its query XML -- so a filter made in Event Viewer works
   here unchanged, and one tested here works in Event Viewer.
4. **Your own code**, for anything else: a function that sees each event.

They work the same whatever happens next -- printing JSON, XML or CSV,
counting (`-c`), or writing the selection to a new `.evtx` (`--write-evtx`,
[WRITING.md](WRITING.md)). Given together, every one of them must hold.

```powershell
# logons by an admin account, from outside 10.x, in the last day -- as a log to hand over
.\build\Release\evtxdump.exe --id 4624 --where "TargetUserName ~ admin and not IpAddress ^= '10.'" `
    --since 2026-12-10 --write-evtx admin-logons.evtx Security.evtx
```

## Quick flags

| Flag | Keeps events whose... |
|---|---|
| `--id LIST` | event ID is in the list: `4624,4625,4634-4647` |
| `--exclude-id LIST` | event ID is **not** in the list |
| `--provider NAME` | provider (or classic source) is NAME, any case; repeatable |
| `--exclude-provider NAME` | provider is **not** NAME; repeatable |
| `--channel NAME` | channel is NAME; repeatable |
| `--level LIST` | level is listed: `critical`, `error`, `warning`, `information`, `verbose`, or 0-5 |
| `--since TIME`, `--until TIME` | TimeCreated is at or after / before TIME (UTC): `2026-12-10`, `2026-12-10T21:05:30Z` |
| `--record LIST` | EventRecordID is in the list: `1000-2000` |
| `--computer NAME` | computer is NAME, any case; repeatable |
| `--user SID` | Security/@UserID is SID: `S-1-5-18`; repeatable |
| `--task LIST`, `--opcode LIST` | task / opcode number is in the list |
| `--keywords MASK` | keywords have any of these bits: `0x8020000000000000` |
| `--data Name=text`, `--data Name~text` | data field Name equals text exactly / contains it in any case |
| `--text TEXT` | TEXT appears anywhere in the event, any case; repeatable, each must appear |

A list matches any of its items; different flags must all hold.

## The filter language: `--where`

```text
EventID in (4624, 4625) and TargetUserName ~ admin and not IpAddress = "-"
Level <= warning and TimeCreated > now-24h
Image $= "\powershell.exe" or CommandLine matches "-e(nc|ncodedcommand)? "
Provider = "Service Control Manager" and param1 ^= "Windows"
Message ~ "access is denied"
```

`--where` can be given several times; each expression must hold.

### Fields

| Write | Means |
|---|---|
| `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords`, `EventRecordID` (or `RecordID`), `Channel`, `Computer` | the System element of that name |
| `TimeCreated` | System/TimeCreated/@SystemTime |
| `Provider` (or `ProviderName`) | System/Provider/@Name, or its classic EventSourceName |
| `ProviderGuid`, `ProcessID`, `ThreadID`, `UserID`, `ActivityID`, `RelatedActivityID`, `Qualifiers` | the System attribute of that name |
| any other name, such as `TargetUserName` | the data field: `<Data Name="TargetUserName">`, another EventData element of that name, or an element of that name anywhere under UserData. Names ignore case. |
| `Data` | every Data element of the event |
| `"Product Name"` | a data field whose name has spaces: quote it |
| `Data.X`, `System.X` | the data field X, or the System field X, explicitly |
| `System/Execution/@ProcessID`, `UserData/*/PackageIdentifier` | a path under Event; `*` is any element, `@` an attribute |
| `*` | every value of the event, System included: `* ~ mimikatz` |
| `Message` | the message as Event Viewer shows it (see below) |

A bare name that is both a data field and a System field means **the data
field when the event has one**, the System field otherwise -- the way Sigma
rules read: in a Sysmon event, `ProcessId` is the process the event is about,
not Sysmon's own. Write `System.ProcessID` for that one.

### Operators

| Operator | Holds when the field... |
|---|---|
| `=` | equals the value: numbers as numbers (hex included, `0x10 = 16`), times as times, text in any case |
| `==` | is exactly the value's text, case included |
| `!=` | does not equal it |
| `~` or `contains` | contains the text, any case |
| `!~` | does not contain it |
| `^=` or `startswith`, `$=` or `endswith` | starts / ends with the text, any case |
| `matches` | matches a regular expression (ECMAScript, any case) |
| `<`, `<=`, `>`, `>=` | compares as a number, else as a time, else as text |
| `in (a, b, 1000..2000)` | equals any item; `a..b` is a range of numbers |
| `not in (...)` | equals none of them |
| `has MASK`, `hasany MASK` | has all / any of the bits in MASK: `Keywords has 0x8020000000000000` |
| `exists`, `missing` | is present / absent: `IpAddress exists` |

A field with several values -- repeated elements, `Data`, `*` -- holds when
any of its values does; the negative forms (`!=`, `!~`, `not in`) hold when
none does, which includes an event without the field at all.

"Any case" covers accented letters too -- Latin (`CAFÉ` matches `café`),
Greek and Cyrillic -- here and in the quick flags, as
PowerShell's matching does. (Windows' XPath does not: see below.) Text given
on the command line reaches the filters as Unicode, whatever the console's
code page.

### Values

- **Numbers**: `4624`, `-1`, `0x8000000000000000`; exact to 64 bits.
- **Text**: a bare word (`admin`, `C:\Windows\System32\cmd.exe`) or quoted
  with `'...'` or `"..."`. Inside quotes nothing is special except the quote
  itself, written twice: `'it''s'`. Quote text with spaces or any of
  `( ) , = ! < > ~ ^ $ & |`.
- **Times**, in UTC: `2026-12-10`, `2026-12-10T21:05`, `"2026-12-10 21:05:30"`,
  `2026-12-10T21:05:30.5Z`; or relative: `now`, `now-30m`, `now-24h`, `now-7d`
  (`s`, `m`, `h`, `d`, `w`), counted from when the filter was made.
- **Levels** by name, for `Level`: `critical`, `error`, `warning`,
  `information` (which also takes level 0, as Event Viewer shows it), `verbose`.

### Combining

`and`, `or`, `not` -- or `&&`, `||`, `!` -- and parentheses. `not` binds
tightest, then `and`, then `or`:
`A or B and not C` means `A or (B and (not C))`.

### Message

`Message` is the text Event Viewer shows. Using it makes evtxdump render each
event's message to test it -- a lookup per event, so it is slower than the
other fields -- and it needs the provider's message files, as `--message`
does. Add `--resolve` to have `%%N` codes in values expanded first, as Event
Viewer shows them.

## Windows' queries: `--xpath` and `--query-file`

```powershell
.\build\Release\evtxdump.exe --xpath "*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" Security.evtx
.\build\Release\evtxdump.exe --query-file my-view.xml --write-evtx view.evtx Security.evtx
```

To get one from Event Viewer: **Filter Current Log** (or a custom view's
properties), the **XML** tab, then copy the `*[...]` inside `<Select>` for
`--xpath`, or save the whole `<QueryList>` for `--query-file`. A custom view
saved with **Export Custom View...** works as it is: the `<QueryList>` inside
it is used. The file may be UTF-8 or UTF-16 (what `>` writes in Windows
PowerShell 5.1), and may also hold a bare `*[...]` instead of XML.

This is the XPath subset Windows' event log takes, with its behaviour measured
against Windows itself:

- Element and attribute **names are case-sensitive** (`system` matches
  nothing), **values are not** (`@Name='service control manager'` matches) --
  but only for A-Z: `'josé'` matches `José`, while `'JOSÉ'` does not, because
  Windows does not fold `É` to `é`.
- A number on either side compares **as a number**, hex text included:
  `Keywords=36028797018963968` and `Keywords='0x80000000000000'` select the
  same events; `EventID=7001.0` matches 7001.
- `<`, `<=`, `>`, `>=` compare numbers, and **timestamps** in exactly the
  forms Windows takes: `2026-12-01T00:00:00Z`, `2026-12-01T00:00:00.123Z`
  (any number of fraction digits), or `2026-12-01T00:00:00` -- all UTC. A date
  alone, a fraction without `Z`, a lower-case `t` or `z`, a space for `T`, a
  time without seconds, or an offset is not a time to Windows, and matches
  nothing. Times compare **to the millisecond**, the rest cut off: to Windows
  an event at `.9935188` is at the same time as `.9935189` and `.993`.
- `band(Keywords, mask)` tests bits; `timediff(@SystemTime)` is the age in
  milliseconds, counted from when the query was made.
- What Windows refuses is refused here too, with the reason: `not()`,
  `contains()`, `starts-with()`, `//`, `position()` and positional predicates,
  and `band()` inside a comparison. The filter language has all of those.

In query XML, an event is kept when one of the `<Select>`s that apply to it
matches and none of the `<Suppress>`es does. A Select or Suppress whose
`Path` is a file -- `file://C:\...` or a plain path, as Windows takes either
-- or that has no Path applies to every event being filtered; one whose Path
names a channel (`Security`) applies to that channel's events. (Given a
channel name, Windows itself would read the live channel instead of the
file.)

## In code

The same filters are fields of `evtx::event_filter`
([`filter.hpp`](../include/evtx/filter.hpp)), and the languages are classes of
their own ([`query.hpp`](../include/evtx/query.hpp)): `filter_expression`,
`xpath_query`, `query_list`. Anything they cannot say, a function can:

```cpp
evtx::event_filter keep;
keep.event_ids = {{4624, 4625}};  // ranges, first to last: 4624-4625
keep.where.emplace_back("TargetUserName ~ admin and LogonType in (3, 10)");
keep.windows_queries.push_back(evtx::parse_windows_query("*[System[Level<=4]]"));
keep.custom = [](const evtx::dom_node& root, const evtx::filter_context& ctx) {
    // Your own rule: anything the event or its record holds.
    const evtx::value* ip = evtx::data_field(root, "IpAddress");
    return ip != nullptr && !ip->to_string().starts_with("10.") && ctx.rec->size < 4096;
};
evtx::write_filtered(source, keep, "selected.evtx");  // or keep.matches(root, ctx) yourself
```

Or go through the events yourself and keep what you like:

```cpp
evtx::evtx_writer out("chosen.evtx");
for (const evtx::event& e : evtx::events(source)) {
    const evtx::system_properties sys = evtx::read_system_properties(e.root);
    if (sys.event_id == 4688 && looks_suspicious(e.root)) out.add(source, *e.rec);
}
out.finish();
```

## How it was checked

[`tests/validate_queries.py`](../tests/validate_queries.py) runs each filter
through evtxdump and the same selection through Windows, then compares the
events selected by EventRecordID, not just how many. It runs on a machine's own
logs (System, Application, Setup, Sysmon, Defender; see
[`scripts/collect-samples.ps1`](../scripts/collect-samples.ps1)), and takes the
times, record numbers, accented values and message phrases it needs from them,
so it works on any machine and in any language. Latest run: **105 of 105 cases
identical**.

| Cases | evtxdump | Windows |
|---|---|---|
| 60 | `--xpath` | `Get-WinEvent -FilterXPath`, the same query |
| 37 | `--where` and the quick flags | the same selection written as XPath |
| 5 | `--query-file` | .NET's `EventLogQuery` on the file (`Get-WinEvent -FilterXml` does not take files) |
| 3 | `--where "Message ~ ..."` | `Get-WinEvent`'s `.Message`, matched with `-like` |

Nine cases select nothing on either side, on purpose: text compared with `>`,
a keyword bit no event has, four time forms Windows does not take, element and
attribute names in the wrong case, and an accented capital that Windows does
not fold. The XPath rules above are what these runs found. Earlier rounds
turned up times without `Z`, the millisecond precision and the A-Z-only case
rule, and the code was fixed to match.

The unit tests in [`tests/unit/test_query.cpp`](../tests/unit/test_query.cpp)
cover the rest:

- every operator and precedence
- parse errors and their positions
- accented letters
- the forms and encodings of query files
- quick flags, custom filters, and picking events one by one for the writer
