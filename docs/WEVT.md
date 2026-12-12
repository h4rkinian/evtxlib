# WEVT_TEMPLATE — the Windows Event manifest binary format

Structural reference for `src/wevt.cpp`. This is the PE resource that maps an
event to a message id; without it, a modern ETW provider's event text is
unreachable from a record alone.

Derived from Joachim Metz's *Windows Event manifest binary format*
documentation and the `libfwevt` sources, and verified byte-for-byte against
real resources from the test machine (`winsetup.dll`, `cbsmsg.dll`, `PSEvents.dll`).

> **Finding the spec.** It is not in a `libwevt` repository — there is none.
> The parsing code and the specification both live in **`libyal/libfwevt`**,
> and the document is
> `documentation/Windows Event manifest binary format.asciidoc` — not the
> "Windows Event Log (WEVT) format" name the structure signatures suggest.
> `libwrc`, which the name implies would hold it, extracts the resource as an
> opaque blob and parses none of it.

All integers little-endian. Every offset is relative to the **start of the
manifest**, not to the containing block.

## Getting the resource

Resource type `WEVT_TEMPLATE`, name `#1`, in the binary named by the provider's
`ResourceFileName` (see [`FORMAT.md`](FORMAT.md) for the registry layout).

`LoadLibraryExW` with `LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE`
maps it for resources only and runs no code from the binary.

## CRIM — the manifest header, 16 bytes

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | `CRIM` |
| 4 | 4 | Size |
| 8 | 2 | Major version |
| 10 | 2 | Minor version |
| 12 | 4 | Number of providers |
| 16 | 20 × n | Provider descriptors |

Provider descriptor, 20 bytes: GUID (16), then a u32 offset to that provider's
`WEVT` block.

Observed versions include 3.1 and **5.1** (`winsetup.dll`), so do not reject on
version — the structures below are unchanged.

## WEVT — a provider, 20-byte header

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | `WEVT` |
| 4 | 4 | Size |
| 8 | 4 | Message identifier (the provider's own name) |
| 12 | 4 | Number of element descriptors |
| 16 | 4 | Number of unknown 32-bit values |
| 20 | 8 × n | Element descriptors |

Each descriptor is 8 bytes, of which only the leading u32 offset is meaningful.

> **The trailing field of the last descriptor overlaps the first typed block.**
> In `winsetup.dll` the array runs 0x38–0x78 while the `CHAN` block starts at
> 0x74, so the last descriptor's second u32 *is* the `CHAN` signature. Read the
> offset and stride 8, never relying on that second field — which is what
> libfwevt does, for the same reason.

Typed blocks referenced by those offsets: `CHAN` (channels), `TTBL`/`TEMP`
(templates), `EVNT` (events), `OPCO` (opcodes), `LEVL` (levels), `TASK`,
`KEYW` (keywords), `MAPS` (value and bit maps), `PRVA` (undocumented).

Only `EVNT`, `TEMP` and the maps are needed to render a message.

## EVNT — event definitions

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | `EVNT` |
| 4 | 4 | Size |
| 8 | 4 | Number of event definitions |
| 12 | 4 | Unknown |
| 16 | 48 × n | Event definitions |

The declared size can exceed `16 + 48n` (`winsetup.dll`: 352 for 6 events,
where 304 would do), so bound the count by the bytes actually present rather
than trusting either number.

Event definition, **48 bytes**:

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 2 | Identifier (the EventID, without customer flag and severity) |
| 2 | 1 | Version |
| 3 | 1 | Channel |
| 4 | 1 | Level |
| 5 | 1 | Opcode |
| 6 | 2 | Task |
| 8 | 8 | Keywords |
| 16 | 4 | **Message identifier** |
| 20 | 4 | **Template definition offset** (0 if none) |
| 24 | 4 | Opcode definition offset |
| 28 | 4 | Level definition offset |
| 32 | 4 | Task definition offset |
| 36 | 4 | Unknown |
| 40 | 4 | Unknown |
| 44 | 4 | Flags |

**Matching a record to a definition.** libfwevt matches on identifier alone.
A record always carries its `Version`, and a provider may define several
versions of one event with different message ids, so prefer an exact
(identifier, version) match and fall back to identifier alone.

## TEMP — a template, 40-byte header

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | `TEMP` |
| 4 | 4 | Size |
| 8 | 4 | Number of item descriptors |
| 12 | 4 | Number of names |
| 16 | 4 | **Template items offset** |
| 20 | 4 | Unknown |
| 24 | 16 | Template GUID |

> The items offset is at **+16**, not +20. Getting this wrong is quiet: the
> parser reads the unknown field instead, finds no plausible items, and simply
> renders values unmapped — no error, just wrong output.

Item descriptor, 20 bytes:

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | Unknown |
| 4 | 1 | Input type |
| 5 | 1 | Output type |
| 6 | 2 | Unknown |
| 8 | 4 | **Value map offset** (0 if the item has no map) |
| 12 | 2 | Count |
| 14 | 2 | Length |
| 16 | 4 | Name offset |

Item *i* corresponds to message insert `%(i+1)`.

### Output types

The output type decides how a value is rendered in a message, and ignoring it
is the difference between `0x1` and `1`. The values are the manifest schema's
`win:`/`xs:` type enumeration:

| Value | Type | Rendering |
|------:|------|-----------|
| `0x01` | `xs:string` | as-is |
| `0x02` | `xs:dateTime` | timestamp, 9 fractional digits |
| `0x0e` | `xs:GUID` | `{...}` |
| `0x10`–`0x12` | `win:HexInt8` … `win:HexInt32` | `0x1`, unpadded, **upper case** |
| `0x13` | `win:HexInt64` | `0x1`, unpadded, **upper case** — **lower case** when the input type is `win:Pointer` |
| `0x14` / `0x15` | `win:PID` / `win:TID` | decimal |
| `0x1d` / `0x1e` | `win:UnicodeString` / `win:AnsiString` | as-is |
| `0x1f` | `win:NTSTATUS` | text from **ntdll**'s message table |
| `0x20` | `win:Win32Error` | text from the **system** message table |
| `0x21` | `win:HResult` | text from the **system** message table |

> **The status types are at `0x1f`–`0x21`, not `0x1d`–`0x1f`.** Putting them
> one slot early also puts hex formatting on `win:UnicodeString` and
> `win:AnsiString`, which is silent — a string insert that happens to be all
> digits gets rendered as hex and everything else passes through unharmed.
> Two records pin the correct positions:
>
> - `Parsec Virtual Display Driver` event 1 has `Status` typed `0x1f`, and
>   Windows renders its `0` as `STATUS_SUCCESS`.
> - `Microsoft-Windows-TPM-WMI` event 1801 has an item *named* `HResult` but
>   typed `0x20`, and Windows renders its `0` as the system table's "The
>   operation completed successfully." The item name is not the type.

**Hex digit case follows the input type, not the width.** Hex output is upper
case — `0xC00000A2` on `Microsoft-Windows-Kernel-General` event 11 and
`0x80073D02` on `Microsoft-Windows-WindowsUpdateClient` event 20 (both
`win:HexInt32`), `0x2CD9FF` for the `LogonId` of Sysmon event 1
(`win:HexInt64`) — except for a value whose *input* type is `win:Pointer`:
`Parsec Virtual Display Driver` event 1 declares a pointer with `win:HexInt64`
output, and Windows renders it `0xfffffe3c82409668`. evtxlib first read that
single sample as "64-bit hex is lower case"; a Sysmon log, whose `LogonId` is
a plain 64-bit hex integer, showed the rule is about pointers. All confirmed
against Windows. `HexInt8`/`HexInt16` follow the 32-bit case by analogy, with
no sample to confirm them, and no sample has a pointer with a 32-bit output.

The record's XML is a different renderer and does not follow this: there every
hex value is lower case (`<Data Name="LogonId">0x2cd9ff</Data>`), which the
byte-for-byte XML comparison confirms.

**Status text, not symbol names.** `win:NTSTATUS` is rendered by looking the
code up in **ntdll**'s message table, which is exactly what Windows does. That
table holds `STATUS_SUCCESS` literally as the message for id 0, which is why
the symbolic name appears for success and a sentence appears for most other
codes (`0xC0000001` gives "{Operation failed} The requested operation was
unsuccessful."). `win:Win32Error` and `win:HResult` come from the system
message table instead. All three are cached and persisted with the catalog, so
an offline render does not depend on the analyst's own OS strings.

**`xs:dateTime`.** A FILETIME has 100 ns resolution, so it decodes to 7
fractional digits. Windows renders the item with 9 (nanoseconds), zero-padded:
`.1074362Z` becomes `.107436200Z`. Widen, do not recompute — there is no extra
precision to be had.

Windows also wraps the date components of such a value in bidirectional
control marks (U+200E) as a side effect of locale-aware formatting.
evtxlib does not: they are presentation, not event data, and they break
downstream string matching.

## MAPS / VMAP / BMAP — value and bit maps

This is what renders a raw number as text. `MAPS` has a 16-byte header
(signature, size, number of maps, offset of the first map); its per-map array
is ambiguous and `libfwevt` leaves individual maps unparsed
(`struct fwevt_template_map { /* TODO */ }`).

**None of that needs solving.** A template item names its map by offset, so a
map can be parsed directly at that offset and the `MAPS` block never walked.

`VMAP` (exact match) and `BMAP` (bitmask) share one 20-byte header and one
entry layout; only the interpretation differs:

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | `VMAP` |
| 4 | 4 | Size |
| 8 | 4 | Name offset |
| 12 | 4 | Unknown |
| 16 | 4 | Number of entries |
| 20 | 8 × n | Entries: u32 value, u32 message identifier |

`size == 20 + 8 × count` holds exactly on every real map examined, of both
kinds — 188 = 20 + 21 × 8 for `cbsmsg.dll`'s value map, 44 = 20 + 3 × 8 for
`D3DScache.dll`'s bit map.

The name offset is *not* a reliable second check. It happens to land at the end
of the entries when a manifest holds a single map, and does not when several
share a pooled string region, so only the size and count are relied upon.

### Bit maps

A bit map combines every entry whose bits are set in the value:

- **A zero mask renders as the raw value, not as an empty string.** Confirmed
  on `Microsoft-Windows-Kernel-Boot` event 153, whose `VsmPolicy` of 0 renders
  as "(policies: 0)".
- **A single matching entry renders as its message**, which is unambiguous and
  is the common case.
- **Several matching entries are joined with `|`, in the order the manifest
  declares them** -- not sorted by bit or by name. **Bits with no entry are
  dropped**; when none of the set bits has an entry, the raw value is shown.

No log on the development machine carries a non-zero multi-bit mask, so the
multi-bit rules were checked against Windows' formatter directly:
`TdhFormatProperty`, driven with a manifest's own bit map
(`DecodingSourceXMLFile`, `EVENTMAP_INFO_FLAG_MANIFEST_BITMAP`), across seven
masks of the bit map behind `Microsoft-Windows-RestartManager` event 10002,
insert 7 -- 0x00, 0x04, 0x03, 0x15, 0x40, 0x41, 0x3F. A manifest declaring C, B, A renders "C|B|A"; evtxlib
originally sorted the names and got that wrong, and now matches all seven.

Bit maps close none of the message differences measured here: they are
capability for logs the test machine does not produce.

### Worked example

`Microsoft-Windows-Servicing`, event 1, from `cbsmsg.dll`:

```
EVNT  event id 1, version 0 -> message id 0xb0000001, template at 0x10c0
0xb0000001 in the message table:
      "Initiating changes for package %1. Current state is %2.
       Target state is %4. Client id: %6."
TEMP @0x10c0  items offset 0x1328, 6 descriptors
  item 0  currentPackage               map 0
  item 1  currentPackageState          map 0x110   <- VMAP
  item 2  currentPackageStateTextized  map 0
  item 3  targetPackageState           map 0x110   <- VMAP
VMAP @0x110  5000 -> 0xd0000001, 5032 -> 0xd0000004, 5112 -> 0xd000000a
0xd0000001 -> "Absent"   0xd0000004 -> "Resolved"   0xd000000a -> "Installed"
```

The record carries `currentPackageState = 5000`, so `%2` renders as `Absent`.
Without the map the message reads "Current state is 5000" — plausible-looking
and wrong.

## Work ceilings

Nothing in a manifest is signed or checksummed, and every field is an offset
or a count the parser follows, so a crafted one must not be able to make the
parser do unbounded work. Fuzzing found exactly that: unit times of 18 s and
several hard timeouts, from three compounding paths.

- **Repeated block references.** Nothing stops several provider descriptors
  pointing at the same `EVNT` block. Each one appended its events again, so the
  event list multiplied. Each block offset is now parsed at most once.
- **Shared templates re-walked.** Many events name the same template. Parsing
  it per event turned a large template plus many events into a quadratic walk;
  each distinct template is now parsed once and shared.
- **Linear map lookup in a quadratic loop.** Resolving each item's map scanned
  the already-parsed maps linearly. Now a hash set.

Deduplicating those three removed the hard timeouts but **not** the problem:
the next fuzzing pass produced fresh 14-21 s units, all at the maximum input
size. The cause was that the ceilings were *per provider*, and per-provider
ceilings do not compose — a 240 KiB input can declare ~12,000 providers each
scanning ~30,000 descriptors, and bounding each one separately still leaves a
product of 360 million.

The ceilings are therefore **totals for one manifest**, spent from a single
budget shared across every provider and block:

| Budget | Limit | Worst real manifest |
|---|---|---|
| Providers | 1024 | 42 |
| Descriptors | 65536 | 331 |
| Events | 65536 | 2438 |
| Template items | 262144 total, 1024 per template | — |
| Value maps | 4096 | — |
| Map entries | 65536 per map | — |

The "worst real" column is measured across 153 manifests extracted from a
stock Windows install, so every limit has at least 20x headroom over anything
genuine — and the message-rendering results are unchanged by the budget.

Worst recorded crafted input: **21 s before, 2.8 s after**, measured on an
`/Od` AddressSanitizer build, so that is a conservative bound.

## A divergence from Event Viewer, on purpose

Windows re-scans inserted text for further insert references. When a value
contains a percent sign followed by a digit, Event Viewer substitutes into it:
a Defender record whose `Path` holds

```
...&se=2026-06-25T23%3A45%3A49Z&rscd=attachment%3B+filename%3DGlassVRv211.rar
```

renders in Event Viewer as

```
...&se=2026-06-25T23{C6FCF5F0-F1B1-425D-B6CD-A22E09AEEEA3}A45{C6FCF5F0-...
```

because `%3` is taken as insert 3, the Detection ID GUID. The URL-encoded
colons are destroyed.

A doubled `%%N` inside a value is re-scanned too, as a parameter-message
reference. Sysmon logs command lines, which are full of both: a script
containing `'token %02x at %d'` renders with the event's own `UtcTime` (insert
2) in place of `%02`, and a URL whose command line carries `%%3A` renders with
the text of system error 3, "The system cannot find the path specified."

evtxlib substitutes into the template only, never into inserted values, so the
path survives intact. For forensic use the real bytes matter more than
bug-for-bug fidelity, so this difference is deliberate — it accounts for 4 of
the 8,941 records in the Defender sample and 60 of the 17,493 in a Sysmon log,
every one of them starting at such a sequence.
