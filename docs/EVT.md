# Legacy .evt logs

`evtx::evt_file` (`include/evtx/evt.hpp`) reads the event log format of Windows
NT 3.1 through Server 2003. `evtxdump` and `evtxinfo` recognise an `.evt` file
by its header and handle it automatically; every output format (JSON, XML,
CSV), filter and message resolution applies, because each record is turned into
a DOM shaped exactly as Windows renders a classic event (`evtx::to_dom`).

```
evtxdump -x old.evt                       Windows-form XML
evtxdump --csv --level error old.evt      a table of the errors
evtxdump -r -m old.evt                    plus overwritten records still whole
evtxinfo old.evt                          header, ring state, record range
```

## Format

A 48-byte header (`LfLe` at offset 4), then `EVENTLOGRECORD`s, then a 40-byte
EOF record (`0x28`, `0x11111111` … `0x44444444`, begin and end offsets, next and
oldest record numbers). The file is a ring buffer: once full, writing continues
just after the header and overwrites the oldest records, and a record may be
split across the end of the file. Reading follows the ring from the header's
start offset to the EOF record, reassembling split records; a run of
`0x00000027` at the end of the ring is padding left when the space was too
short for the next record.

## Rendering, as Windows does it

Checked by generating files (`tests/make_evt.py`) and comparing with what
Windows' own reader returns (`EventLogRecord.ToXml()` through
`System.Diagnostics.Eventing.Reader`):

| Event type | Level | Keywords |
|---|---|---|
| 0 success | 0 | `0x80000000000000` |
| 1 error | 2 | `0x80000000000000` |
| 2 warning | 3 | `0x80000000000000` |
| 4 information | 4 | `0x80000000000000` |
| 8 audit success | 0 | `0xa0000000000000` |
| 16 audit failure | 0 | `0x90000000000000` |
| anything else | Windows **rejects the record** ("the data is invalid") and stops reading; evtxlib keeps it (level 0) and reports a defect | |

The rest: `EventID` is the low word and its `Qualifiers` the high word; `Task`
is the category; `TimeCreated` is the time generated, to the second;
`Execution` has process and thread 0; `Security` is empty or carries the SID;
`EventData` holds one unnamed `Data` per string (an empty string gives
`<Data></Data>`) and `Binary` in uppercase hex when there is data, and is an
empty `<EventData></EventData>` when there is neither. `Channel` is the file
path as it was given to the reader (Get-WinEvent normalises it to lower case;
the .NET reader and evtxlib do not).

## Validation

`tests/validate_evt.py` generates six files (plain logs of 50 and 2,000 records;
ring buffers of 64 KiB, 50,000 bytes and 8 KiB that have wrapped, with a record
split across the end) and compares every record: **2,587 of 2,587
byte-identical** to Windows. Records cover every event type, SIDs, empty and
long strings, CR LF, quotes and markup characters in strings, binary data of
several sizes, and qualifiers.

Recovery (`-r`): with the start offset moved past the first ten records of a
50-record log, Windows reads records 11 to 50; evtxlib reads the same 40 and
recovers 1 to 10 whole from outside the ring.

## Limits

No real Windows XP or 2003 log was available; the files are generated to the
format specification and Windows' reader is the judge of correctness.
Overwritten records are only recovered when whole: a record the ring has
partly overwritten is skipped.
