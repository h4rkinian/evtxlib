# Writing .evtx files

`evtx_writer` ([`writer.hpp`](../include/evtx/writer.hpp)) writes a new log
from records of existing ones, and `evtxdump --write-evtx PATH` uses it to save
whatever the filters select:

```powershell
# only Sysmon's Process Create events, as a log of their own
.\build\Release\evtxdump.exe --id 1 --write-evtx process-create.evtx Sysmon.evtx
# errors from two logs, in one file
.\build\Release\evtxdump.exe --level error --write-evtx errors.evtx Application.evtx System.evtx
```

The result opens in Event Viewer (*Open Saved Log*), `Get-WinEvent -Path` and
`wevtutil qe /lf:true` like a log Windows exported itself, and each event in it
renders exactly as it did in the file it came from.

## In code: to a file, or in memory

```cpp
// to a file
evtx::write_filtered(source, keep, "selected.evtx");

// in memory: no file is touched, and the bytes are yours to keep, send or store
evtx::evtx_writer out;
evtx::write_filtered(source, keep, out);     // more logs may follow into the same copy
std::vector<std::uint8_t> log = out.take();  // the whole .evtx
```

A writer made without a path builds the log in memory, and `take()` hands it
over: header first, byte for byte what the same records make on disk. The
source can be in memory as well -- `file::adopt` reads a log from bytes you
hold (keep them alive while the file is in use) -- so a log can go from bytes
to filtered bytes without the disk. To choose records one by one, give them to
`out.add(source, record)` ([FILTERS.md](FILTERS.md#in-code)).

## How

A record is not rebuilt from its decoded tree. Its binary XML is carried over
as it is -- template instance, values, nested fragments, every flag -- and
only what ties it to its old chunk is written anew:

- **Names.** Element and attribute names are stored once per chunk and
  referred to by chunk offset. In the new chunk a name is written inline right
  after the reference the first time it is needed, entered in the string table
  under `hash % 64` (newest first), and referred to by offset afterwards --
  which is how Windows writes them.
- **Template definitions.** Likewise: defined inline at the first instance in
  the new chunk, referred to by offset afterwards. A definition is reused when
  the GUID and the body -- with its names spelled out -- are the same, so
  records gathered from many chunks, or from several logs, share one copy.
- **Sizes.** An inline name takes room a reference does not, so the sizes that
  enclose names are worked out again: an element's data size (Windows counts
  from the element's name field to its end), its attribute list size (the
  attribute bytes, up to the close token), a template body's size, and the
  size of a nested binary-XML value.
- **Numbering.** As in Windows' own exports, records are numbered from 1 in the
  new file; the EventRecordID inside each event keeps its original value, so
  Event Viewer shows the original record IDs.

When a record does not fit in what is left of a chunk, everything it added is
undone and it is written again at the start of a fresh chunk. A record that
cannot be walked is left out, and the file is as it was before it.

## Layout, as Windows writes it

Measured on Windows' exports of eight logs (2,023 chunks, 100,661 records):

| Field | Windows | evtxlib |
|---|---|---|
| Format version | 3.2 | 3.2 |
| File flags | 0 | 0 |
| Chunk flags | 1 | 1 |
| Unused header bytes | zero | zero |
| Element data size | from the name field to the end, all 123,178 elements | same |
| Attribute list size | the attribute bytes, all 79,489 lists | same |
| String table bucket | name hash % 64, all 57,971 names | same |
| Record size | multiple of 8, padding after the end-of-stream token | same, zero padding |
| Empty log | one chunk; record numbers 1 and 2^64-1 | same |
| Template table bucket | **not** `id % 32` (200 of 10,030), nor any simple function of the GUID tried | `id % 32` |

The template table's rule stays unknown. Readers find a template through the
offset in each template instance, not through the table; the validation below
shows Windows does too.

## Validation

[`tests/validate_writer.py`](../tests/validate_writer.py) writes each copy
below, then checks that evtxinfo finds it sound (checksums valid, no defects),
that evtxdump renders it byte for byte as it renders the original with the
same filter, and that Windows opens it (`Get-WinEvent -Path`, the API Event
Viewer uses) and renders every event in it byte for byte the same:

| Copy | Events | Windows read, byte-identical |
|---|---:|---:|
| System, whole | 45,597 | 45,597 |
| Application, whole | 27,057 | 27,057 |
| Sysmon, whole | 17,493 | 17,493 |
| Defender, whole | 8,941 | 8,941 |
| PowerShell, whole | 990 | 990 |
| Setup, whole | 583 | 583 |
| Sysmon, `--id 1` | 8,725 | 8,725 |
| Sysmon, `--data Image~git.exe` | 5,584 | 5,584 |
| System, `--level error,warning` | 41,571 | 41,571 |
| System, `--provider "Service Control Manager"` | 8,390 | 8,390 |
| Application + System, `--level error`, one file | 12,820 | 12,820 |
| Setup, `--id 65000` (nothing matches) | 0 | opened, no events |
| **Total** | **177,751** | **177,751** |

A log built in memory is the same log: for each of the 8 sample logs, whole
and with a filter keeping two records in three, the copy `take()` handed over
was byte for byte the one written to disk -- the source read from memory too
-- and Windows read all 67,108 events of the six filtered copies that had
events.

The message text Event Viewer shows was compared without evtxlib in the loop:
Windows' own `.Message` for every event of three copies against Windows' own
`.Message` for the same events in the originals, selected with Windows' XPath
(`EventID=1`, `Level=2`, all) -- 8,725, 12,820 and 8,941 messages, all
identical. The same comparison shows the filters picked exactly the events
Windows' XPath picks.

## Limits

- Records come from their own chunks: a record recovered from free space
  (`-r`) or carved (`--carve`) is not written.
- Legacy `.evt` logs have no binary XML to carry over, so they are not
  converted.
- The writer never replaces a file that exists, and removes a file it did not
  finish.
