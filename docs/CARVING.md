# Carving event records from raw data

`evtx::carver` (`include/evtx/carve.hpp`) recovers event records from data that
is not an intact EVTX file: a memory image, unallocated disk space, a pagefile,
a damaged log. On the command line:

```
evtxdump --carve image.raw                 JSON, one record per line, with _evtx metadata
evtxdump --carve -x image.raw              Windows-form XML
evtxdump --carve --templates System.evtx image.raw
evtxdump --carve --contiguous region.bin   data that is one piece, not memory pages
evtxinfo -C image.raw                      what can be recovered, in numbers
```

The rule throughout is that **a record is decoded only from bytes that can be
shown to belong to it**. A carver that guesses produces records that look
authoritative and are not; each check below was added because, without it, the
validation harness found records with wrong content.

## What is recovered, and how

1. **Chunks**, found by their `ElfChnk\0` signature. A chunk is self-contained,
   so its records decode as in a file. A chunk with a bad header CRC is kept
   only if at least one well-formed record walks out of it. When the records
   CRC fails (in memory the chunk's next page is usually elsewhere), only the
   run of records from the start of the list is taken: each must have a
   matching trailing size and an identifier one higher than the last.

2. **Slack**: the free space of chunks whose records CRC holds, carved for
   superseded records.

3. **Orphans**: records outside every chunk, found by signature, size, trailing
   size and a timestamp between 1970 and 2106. Binary XML refers to names and
   templates by offset from the chunk start, so an orphan decodes in place only
   once that start is known. Candidate starts, in order: the one implied by an
   inline template in the record (its definition sits at exactly the chunk
   offset its instance names), a found chunk whose 64 KiB the record lies in,
   starts inferred for nearby records, and the record as the first in its chunk.

   The decode may only follow references into bytes known to belong to that
   chunk (`binxml_parser::set_reference_window`): the record itself, plus,
   when the records from the chunk's first slot up to this one chain together
   with consecutive identifiers, everything from that slot on. A wrong start,
   or a chunk whose other pages are somewhere else, then fails instead of
   resolving a name from whatever page sits at that distance.

4. **Reconstruction**: a slack record or orphan that does not decode in its own
   chunk is decoded *detached* (`binxml_parser::parse_detached`): template
   definitions come from a library gathered from the chunks found (and from
   `--templates`), looked up by GUID; names must be stored inline in the record,
   confirmed by their hash. The record's `_evtx.origin` is `reconstructed`.

5. **Unresolved**: anything left is still reported, as an
   `<UnreconstructedRecord Reason="...">` holding the record's raw substitution
   values with their index (`19.2` is value 2 of nested value 19) and type.
   Nothing that passes the record checks is dropped silently.

## The checks, and why each exists

| Check | Catches | Measured on the sample logs |
|---|---|---|
| The definition at a template offset carries the GUID the instance names (its first 4 bytes are the instance's template id) | a slack record whose template has been overwritten since | id = GUID prefix in 166,336 of 166,336 instances, outer and nested. In `Setup.evtx`, 131 of 142 slack records had previously been decoded **with another event's template** |
| Strict substitution types (`set_strict_types`): every value a template uses exists, with the declared type | a template that does not belong to the record | 1,357,211 substitutions; the only disagreement in sound data is a pointer declared SizeT and written as HexInt64 (88 times), which is accepted |
| Reference window (above) | a name or template resolved from a foreign page | Defender, page-shuffled: 374 wrong records before, 0 after |
| Page rule: a record crossing a page boundary must be followed by the record with the next identifier, or sit in a chunk whose records CRC holds | **spliced records**: in memory a foreign page can follow a record's first page and hold a same-sized record ending at the same place, so the trailing size matches | System, page-shuffled: 26 records spliced from two `disk` event-51 records (identical size, different dump data) without the rule, 0 with it |
| Name hash on detached names: `h = h * 65599 + unit`, low 16 bits | bytes that merely look like a name | 29,607 of 29,607 names |
| The template table in a chunk header lists every template | (lets the library be built without parsing records) | 7,194 of 7,194 definitions, nested ones included; every body starts `0f 01 01 00` |

A check that was tried and **removed**: comparing the event's EventRecordID with
the record header's identifier. In an exported log the header identifiers are
renumbered from 1 while EventRecordID keeps its original value (System,
Application, PowerShell samples: 0 of 73,644 equal), so it rejected sound
records.

## Pages and `--contiguous`

`carve_options::page_size` (default 4096) is the page size of the source, with
pages at multiples of it from the start of the data. A record that crosses a
page boundary, without a successor or a records CRC to vouch for it, is reported
unresolved. On memory this is essential. On a contiguous source it costs the
last record of a chunk whenever that record crosses a page: PowerShell
script-block records are several KiB, about four to a chunk, so a header-wiped
PowerShell log recovers 78.6% with the rule and 100% with `--contiguous`
(`page_size = 0`). Use `--contiguous` only when the data is known to be one
piece; on a page-shuffled image it reintroduces the spliced records.

## Borrowed templates

A template carries literal text: the provider name, often the channel, and the
computer name. Within one machine's logs each GUID maps to exactly one template
skeleton (40 GUIDs, 40 skeletons across 3,007 definitions in the samples). With
`--templates`, use logs from the **same machine**: templates from another
machine put its computer name on reconstructed records.

## Validation

`tests/validate_carve.py <log.evtx>` damages a real log in three ways, carves
the result, and compares every recovered record with a normal parse of the
intact log (only complete decodes count as ground truth):

- **shifted**: no file header; chunks at unaligned offsets between random bytes.
- **wiped**: the first 512 bytes of every chunk zeroed, so no chunk can be found
  and every record is an orphan.
- **pages**: the odd-numbered chunks cut into 4 KiB pages and shuffled among
  random pages; templates borrowed from the even-numbered chunks. Only records
  wholly inside one page are reachable.

Records recovered, default settings (wrong = recovered content that matches no
version of that record in the log):

| Log | shifted | wiped | wiped, `--contiguous` | pages (of reachable) | wrong |
|---|---|---|---|---|---|
| System (45,597) | 100% | 100% | 100% | 99.97% | 0 |
| Application (27,057) | 100% | 99.95% | 100% | 99.85% | 0 |
| Defender (8,941) | 100% | 99.93% | 100% | 99.94% | 0 |
| PowerShell (990) | 100% | 78.59% | 100% | 100% | 0 |
| Setup (583) | 100% | 100% | 100% | 99.61% | 0 |

Independently of the harness: every slack record that `evtxdump -r` now
reconstructs with a borrowed template, and that also survives as a live record,
is identical to the live record: 506 of 506 across five logs.

Throughput: a 1 GiB image of random data holding System's 319 chunks carves and
decodes in 2.3 s with `-c`, 3.3 s writing JSON; the random data produced no
false chunks or orphans.

## Limits

- Validated on synthetic images built from real logs, not on a real memory
  image. Page shuffling models physical memory; it does not model pages that
  are compressed or paged out.
- A record whose own bytes cross into a page that cannot be vouched for is not
  decoded (see above), only listed with its raw values.
- Detached decoding needs every name used outside templates to be stored inline
  in the record; a nested fragment that refers back to a name elsewhere in the
  lost chunk stays unresolved.
