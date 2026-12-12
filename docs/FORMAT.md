# Windows XML Event Log (EVTX) — on-disk format

Structural reference for this library. Transcribed from Joachim Metz's
*Windows XML Event Log (EVTX) format* documentation (libyal, GFDL 1.3) and
cross-checked against live Windows 10 19045 logs (format version 3.2).

**Conventions:** all integers little-endian. Times are `FILETIME` (100 ns
intervals since 1601-01-01, UTC). Unicode is UTF-16LE with no BOM. Every
checksum is CRC-32 (RFC 1952 / zlib: reflected, poly `0xEDB88320`, init
`0xFFFFFFFF`, final XOR `0xFFFFFFFF`). The format docs describe it as
"initial value 0" because libevtx's helper applies the inversion internally.

**Layout:** `[ 4096-byte file header ][ chunk 0 ][ chunk 1 ] ...`, each chunk
exactly 65536 bytes.

---

## 1. File header — 4096 bytes

| Off | Size | Fixed | Field |
|----:|-----:|-------|-------|
| 0   | 8  | `ElfFile\0` | Signature |
| 8   | 8  | | First chunk number |
| 16  | 8  | | Last chunk number |
| 24  | 8  | | Next record identifier |
| 32  | 4  | 128 | Header size |
| 36  | 2  | | Minor version |
| 38  | 2  | | Major version |
| 40  | 2  | 4096 | Header block size (= chunk data offset) |
| 42  | 4  | | Number of chunks |
| 46  | 74 | | Unknown |
| 120 | 4  | | File flags |
| 124 | 4  | | **CRC-32 of bytes [0, 120)** |
| 128 | 3968 | | Unknown / padding |

Versions: `3.1` = Vista+, `3.2` = Windows 10 2004+.

File flags: `0x0001` is-dirty (records written, header not updated),
`0x0002` is-full.

> **Field is a hint, not a limit.** `Number of chunks` and `Last chunk number`
> are frequently stale on a dirty file. A reader aiming at forensic
> completeness must walk the chunks the file *physically* holds —
> `(file_size - 4096) / 65536` — and treat the declared count as advisory.
> Every live log sampled during development declared 1–4 fewer chunks than it
> contained.

## 2. Chunk — 65536 bytes, header 512 bytes

| Off | Size | Fixed | Field |
|----:|-----:|-------|-------|
| 0   | 8  | `ElfChnk\0` | Signature |
| 8   | 8  | | First event record number |
| 16  | 8  | | Last event record number |
| 24  | 8  | | First event record identifier |
| 32  | 8  | | Last event record identifier |
| 40  | 4  | 128 | Header size |
| 44  | 4  | | Last event record data offset (chunk-relative) |
| 48  | 4  | | Free space offset (chunk-relative) |
| 52  | 4  | | **CRC-32 of the record data: [512, free_space_offset)** |
| 56  | 64 | | Unknown |
| 120 | 4  | | Unknown (flags?) |
| 124 | 4  | | **CRC-32 of bytes [0, 120) then [128, 512)** |
| 128 | 256 | | Common string offset table — 64 × u32, chunk-relative |
| 384 | 128 | | Template offset table — 32 × u32, chunk-relative |

The header checksum deliberately skips bytes [120, 128) — the unknown/flags
field and the checksum field itself — but **does** cover both offset tables.
Verified against 765 chunks across four live logs: zero mismatches.

> Both ranges are fixed by the format, so a chunk that does not carry a full
> 512 bytes cannot satisfy them. A reader that scans for the signature rather
> than trusting the chunk grid must confirm a complete header is present before
> checksumming -- a signature can legitimately land within 8 bytes of the end
> of a carved image, and the CRC would then read past it.

A chunk that was allocated but never written stores `0xFFFFFFFFFFFFFFFF` in
its record number and identifier fields — **not** zero. Test
`free_space_offset <= 512` to detect one; testing the identifier against 0
does not work.

The free space offset is not always the end of the record data: in archived
logs it can point to the end of the chunk, with the gap zero-filled.

Both offset tables are per-chunk caches. **All name and template offsets in
binary XML are relative to the start of the chunk**, so a chunk is the unit of
self-containment — the reason records can be parsed in parallel per chunk, and
the reason a record cannot be interpreted without its chunk.

## 3. Event record

| Off | Size | Fixed | Field |
|----:|-----:|-------|-------|
| 0   | 4 | `2a 2a 00 00` | Signature |
| 4   | 4 | | Size (includes signature and the trailing copy) |
| 8   | 8 | | Event record identifier |
| 16  | 8 | | Written time (FILETIME, UTC) |
| 24  | var | | Event data — binary XML |
| size-4 | 4 | | Copy of size |

The trailing size copy is the strongest validity check available when carving:
a candidate whose two size fields agree, whose size fits the chunk, and whose
timestamp is plausible is almost certainly a real record.

**Recovery.** Chunk free space — `[free_space_offset, 65536)` — routinely holds
former versions of records that were later rewritten. Scan it for the
signature, require both size fields to match, and discard any record whose
identifier already appeared in the sequential walk. Carving the slack of
`System.evtx` during development yielded 99 records beyond the 45,527 reachable
normally.

## 4. Binary XML

Record payloads are a token stream, not text. Element and attribute names are
stored once per chunk and referenced by offset; the bulk of each record is a
*template instance* — a reference to a template plus an array of substitution
values.

### Tokens

The low nibble is the token; bit `0x40` means "more data follows".

| Token | Name | `0x40` means |
|------:|------|--------------|
| `0x00` | EOF | — |
| `0x01` | OpenStartElement | an attribute list follows |
| `0x02` | CloseStartElement | — |
| `0x03` | CloseEmptyElement | — |
| `0x04` | EndElement | — |
| `0x05` | Value | more value data in this content |
| `0x06` | Attribute | another attribute follows |
| `0x07` | CDATASection | more data follows |
| `0x08` | CharRef | more data follows |
| `0x09` | EntityRef | more data follows |
| `0x0a` | PITarget | — |
| `0x0b` | PIData | — |
| `0x0c` | TemplateInstance | — |
| `0x0d` | NormalSubstitution | — |
| `0x0e` | OptionalSubstitution | — |
| `0x0f` | FragmentHeader | — |

### Token layouts

**Fragment header** (4 bytes): token `0x0f`, major `0x01`, minor `0x01`, flags `0x00`.

**OpenStartElement**: token; *optional* u16 dependency identifier (`0xffff` =
unset); u32 data size (covers name, attribute list, close token, content and
end token — excluding the leading bytes of this structure); u32 name offset
(chunk-relative → Name); then the attribute list if `0x40` was set. The
dependency identifier is absent when the element appears inside a substitution
whose value type is BinXml (`0x21`).

**Attribute list**: u32 data size (excluding itself), then the attributes.

**Attribute**: token; u32 name offset (chunk-relative); then attribute data
(value text, substitution, or a reference).

**Value text**: token; u8 value type (normally `0x01` StringType); then value
data. May span several Value tokens.

**Normal / Optional substitution** (4 bytes): token; u16 substitution
identifier (index into the instance value array, 0-based); u8 value type.
If the type carries the array flag the substitution repeats per element; a
zero-length array yields one empty element.

> **Optional substitution suppresses its element, not just its text** — and the
> suppression does not reach the element's ancestors. This is the single
> easiest thing to get wrong in a renderer, and it is worth stating precisely
> because the spec only says "the element is ignored":
>
> - `<Binary>%2</Binary>` where value 2 is NULL (type `0x00`) or zero-length
>   renders as **nothing at all**. Emitting `<Binary/>` or `"Binary": null` is
>   wrong.
> - The enclosing `<EventData>` is still rendered, even when every one of its
>   children was suppressed and it ends up empty: Windows emits
>   `<EventData></EventData>`.
> - An element that is empty *in the template* (closed with
>   CloseEmptyElement, `0x03`) is real content and is always rendered —
>   `<Correlation/>` is not a suppressed value.
>
> So the test is: drop an element when its own direct content consisted only
> of suppressed optional substitutions. Verified against Windows' renderer
> over 25,000 records; getting the propagation wrong in either direction
> produces thousands of field differences.

A *normal* substitution with a NULL value behaves differently: it still
produces the element, with empty content.

> **An array-valued substitution repeats its containing element.** When the
> value type carries the array flag, the element holding the substitution is
> emitted once per array element -- Windows renders
> `<Application>A</Application><Application>B</Application>`, never one element
> holding a list. A zero-length array still yields a single empty element.
>
> This is easy to get subtly wrong: representing the array as one element whose
> value is a list produces the same flattened field paths as the correct
> structure whenever the array has two or more elements, so it looks right
> until an array of exactly one shows up and collapses to a differently shaped
> path. Expand at parse time, not at render time.

**CharRef** (3 bytes): token; u16 character value → `&#<decimal>;`.
**EntityRef** (5 bytes): token; u32 name offset → `&<name>;` (`lt`, `gt`,
`amp`, `quot`, `apos`).
**CDATASection**: token; Unicode text string.
**PITarget** (5 bytes): token; u32 name offset. **PIData**: token; Unicode text string.

**TemplateInstance**: token `0x0c`; template definition; instance data.

### Name structure

| Off | Size | Field |
|----:|-----:|-------|
| 0 | 4 | Unknown (absent inside a `WEVT_TEMPLATE` resource) |
| 4 | 2 | Name hash |
| 6 | 2 | Number of characters |
| 8 | var | UTF-16LE string, **with** terminator |

### Template definition

| Off | Size | Field |
|----:|-----:|-------|
| 0  | 1  | Unknown (observed `0x01`) |
| 1  | 4  | Unknown (template identifier?) |
| 5  | 4  | Template definition data offset |
| 9  | 4  | Next template definition offset (0 = none) |
| 13 | 16 | Template identifier (GUID) |
| 29 | 4  | Data size (excludes the first 33 bytes) |
| 33 | var | Fragment header, element, EOF token |

The data offset may point elsewhere in the chunk, so a template definition is
not necessarily contiguous with its instance — a definition is often shared by
many records in the chunk and must be cached per chunk.

### Template instance data

u32 number of values, then that many 4-byte descriptors, then the value data
packed in order. Each descriptor: u16 value size, u8 value type, 1 unused byte.

## 5. Value types

Bit `0x80` marks an array. Binary (`0x0e`) and BinXml (`0x21`) are not valid
array element types. In array-of-string types the terminator separates elements.

| Id | Name | Data |
|---:|------|------|
| `0x00` | NullType | empty |
| `0x01` | StringType | UTF-16LE, no terminator |
| `0x02` | AnsiStringType | codepage string, no terminator |
| `0x03`–`0x06` | Int8 / UInt8 / Int16 / UInt16 | 1, 1, 2, 2 bytes |
| `0x07`–`0x0a` | Int32 / UInt32 / Int64 / UInt64 | 4, 4, 8, 8 bytes |
| `0x0b` / `0x0c` | Real32 / Real64 | 4 / 8 bytes IEEE-754 |
| `0x0d` | BoolType | 32-bit, 0 or 1 |
| `0x0e` | BinaryType | raw bytes |
| `0x0f` | GuidType | 16 bytes, little-endian fields |
| `0x10` | SizeTType | 4 or 8 bytes — rendered as HexInt32/HexInt64 |
| `0x11` | FileTimeType | 8 bytes |
| `0x12` | SysTimeType | 16-byte SYSTEMTIME |
| `0x13` | SidType | variable-length SID |
| `0x14` / `0x15` | HexInt32 / HexInt64 | 4 / 8 bytes, hex notation |
| `0x20` | EvtHandle | undocumented |
| `0x21` | BinXmlType | nested binary XML fragment |
| `0x23` | EvtXml | undocumented |

`SYSTEMTIME` (16 bytes): year, month, day-of-week, day, hour, minute, second,
millisecond — eight u16 fields.

### StringType values are NUL-terminated in practice

The spec says a `StringType` value carries no end-of-string character, and its
length comes from the template descriptor. Real providers nonetheless emit
string values out of fixed-size buffers, so the declared size routinely covers
a NUL terminator followed by whatever uninitialised stack bytes were in the
buffer. Windows renders such a value **up to the first NUL**; reading the full
declared length instead yields the correct prefix followed by mojibake. WHEA's
`PrimaryDeviceName` is a reliable example.

### Integers render unpadded

`HexInt32` / `HexInt64` / `SizeT` render as `0xdf`, `0x101`, `0x30400` — the
minimum number of digits, not zero-padded to the type width. A 64-bit
`Keywords` of `0x8000000000000000` looks padded only because it genuinely has
16 significant digits.

### XML escaping

In rendered output, `<` `>` `&` `"` `'` become `&lt;` `&gt;` `&amp;`
`&quot;` `&apos;`. Does not apply to text that arrived via CharRef/EntityRef.
Event Viewer escapes only `&` `<` `>` inside element values.

Special floats render as `-1.#INF`, `1.#INF`, `-1.#IND`.

## 6. Event identifier bit layout

| Bits | Field |
|------|-------|
| 0–15  | Code |
| 16–27 | Facility |
| 28    | Reserved |
| 29    | Customer flag (0 = system, 1 = customer) |
| 30–31 | Severity (00 success, 01 informational, 10 warning, 11 error) |

## 7. Beyond the file: message resolution

A record's binary XML carries the event *data*. The human-readable text lives
in a provider binary, and a value of `%%827` is not a bug in your parser --
it is an unresolved reference. Resolution is host-dependent, which is why an
exported catalog matters for evidence acquired elsewhere.

### Finding the provider's binaries

Modern (ETW) providers, keyed by GUID:

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{guid}
    (default)          provider name
    MessageFileName    event messages
    ParameterFileName  %%N parameter strings
    ResourceFileName   WEVT_TEMPLATE resource
```

Classic (EventLog) providers, keyed by channel and source name:

```
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<channel>\<source>
    EventMessageFile      event messages
    ParameterMessageFile  %%N parameter strings
```

Values contain environment variables and may list several binaries separated
by `;`. Many providers register only `MessageFileName` and keep both tables in
the same binary, so fall back to it for parameter lookups.

### Reading the message table

`LoadLibraryExW(path, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)`
maps the binary for resources only and runs no code from it, and still goes
through MUI redirection, so a localised `.mui` beside the binary is picked up
without extra work. Then
`FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, ...)`
returns the template.

`IGNORE_INSERTS` is the important flag: it keeps `%1`, `%2` … in place so the
record's own values can be substituted, rather than letting FormatMessage
substitute from a `va_list` you do not have.

### `%%N` in a value

A value of `%%N` is message id `N` in the provider's **parameter** message
table. Verified: Defender's `Product Name` of `%%827` resolves through
`MpEvMsg.dll` to "Microsoft Defender Antivirus", localised to the host's UI
language.

### `%N` in a message template, and the escapes

The template is not a plain format string. Because `IGNORE_INSERTS` was used,
every escape FormatMessage defines arrives verbatim and has to be interpreted:

| Escape | Meaning |
|---|---|
| `%1` … `%99` | insert N |
| `%N!spec!` | insert N, formatted by a printf spec such as `!s!` or `!S!` |
| `%%` | a literal `%` |
| `%.` / `%!` | a literal `.` / `!` |
| `%b` | a space |
| `%n` / `%r` | hard line break / carriage return |
| `%\` | suppress the line break |
| `%0` | end the text with no trailing newline |

> **The `!spec!` suffix is the one that bites.** A template of `%1!S!` must
> consume the whole `!S!`, not just `%1` — otherwise `!S!` is left dangling in
> the output. This was the only difference against Windows across 1,446
> rendered messages.

### Which events can be rendered

Classic providers resolve fully: the message id is `(Qualifiers << 16) | EventID`
and the inserts are the `EventData` values in document order.

Modern ETW providers do not carry the event-to-message-id mapping in the
record. It lives in the provider's `WEVT_TEMPLATE` resource (a `CRIM` header
over `WEVT`/`EVNT`/`TTBL`/`TEMP`/`CHAN`/`KEYW`/`LEVL`/`OPCO`/`MAPS` blocks),
reachable as resource type `WEVT_TEMPLATE`, name `#1`, in the binary named by
`ResourceFileName`. It is real and substantial: 4,610 bytes for
`Microsoft-Windows-Setup` in `winsetup.dll`, 53,694 bytes for
`Microsoft-Windows-PowerShell` in `PSEvents.dll`. Until it is parsed, those
providers' event messages cannot be rendered -- which is why `Setup.evtx` and
the PowerShell log produce none.

`%%N` parameter values resolve for modern providers regardless, since they need
only the parameter message table.

