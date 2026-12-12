# Integrity and tampering report

`evtx::check_integrity` (`include/evtx/integrity.hpp`) checks an EVTX file for
corruption and for the traces anti-forensic edits leave. On the command line:

```
evtxinfo -I Security.evtx           human-readable report; exit status 3 on any alert
evtxinfo -I --json Security.evtx    one JSON object per finding
```

Each finding has a level, a stable check name, a file offset, the record it
concerns (for a gap, the first record missing) and a one-line explanation:

- **alert**: the log was cleared or altered, or records are missing.
- **warning**: inconsistent, though innocent explanations exist.
- **info**: context worth knowing (a clock change, an unexpected shutdown).

## Checks

| Check | Level | What it means |
|---|---|---|
| `file_header_crc`, `chunk_header_crc`, `chunk_records_crc` | alert | data changed without updating the checksum, or damaged |
| `record_id_gap` | alert | record numbers missing, within a chunk or between chunks |
| `record_id_order` | alert | a record number repeats or goes backwards |
| `hidden_record` | alert | a deleted record inside the unused end of the record before it: the record was enlarged to swallow it (the DanderSpritz `eventlogedit` technique). The hidden record is decoded and named in the finding |
| `slack_modified` | alert | an earlier copy of a record, left in chunk free space, differs from the record in the log; the finding lists the fields that differ |
| `slack_deleted` | alert | a record missing from the log survives in free space |
| `log_cleared` | alert | event 104 or 1102, with who cleared it |
| `record_size_trailer` | alert | a record's two size fields disagree |
| `event_record_id_shift` | warning | EventRecordID stops running in step with the record numbers: records were renumbered after a deletion, or (in a filtered export) events were left out |
| `time_regression` | warning or info | a record written well before the record numbered just below it. Info when the event log service's start-up events precede it (boot-time events are written after them, with their earlier times) or a clock change is recorded nearby; a warning otherwise |
| `time_spike` | warning or info | one record stamped ahead of the records either side. Info for EventLog 6013 (system uptime), which does this routinely; a warning for anything else, since a forged timestamp looks the same |
| `slack_newer` | warning | a record newer than the newest in the log survives in free space: the most recent records may have been removed |
| `record_trailing_bytes` | warning | unexplained bytes after a record's content |
| `chunk_record_range`, `chunk_last_record_offset`, `chunk_free_space` | warning | a chunk header disagrees with the records it holds |
| `logging_stopped` (1100), `events_dropped` (1101), `audit_policy_changed` (4719) | warning | |
| `next_record_id` | warning or info | the file header's next record number does not follow the last record (info for a dirty file) |
| `time_changed`, `unexpected_shutdown`, `log_full`, `log_archived`, `file_dirty`, `slack_foreign` | info | |

Copies in free space are only compared when they decode and belong to the
same channel as the log: a copy that cannot be decoded supports no claim, and
one of another log means the file's space was reused (the sample
`TaskScheduler_Operational.evtx` holds PowerShell records).

## Validation

`tests/validate_integrity.py <log.evtx>` edits a copy of a real log the way
anti-forensic tools do, recomputes every CRC so the file looks consistent, and
checks that the report raises what the edit should leave behind and no alert
the edit does not explain:

| Scenario | Edit | Found |
|---|---|---|
| merge | enlarge a record to swallow the next | `record_id_gap` + `hidden_record`, with the hidden event decoded |
| renumber | delete a record, move the chunk up, renumber every later record | `event_record_id_shift`; `slack_modified` where stale copies now disagree |
| edit | flip a byte of record data, no CRC fix | `chunk_records_crc` |
| edit-crc | the same, CRC fixed | nothing (negative control: undetectable by structure) |
| backdate | one record two days earlier | `time_regression` warning |
| forward | one record two days later | `time_spike` warning |
| truncate | remove the newest three records | `slack_newer` |
| drop-chunk | blank a chunk | `record_id_gap` between chunks |
| untouched | none | nothing (negative control) |

All nine pass on System, Application, Setup, PowerShell and Defender: 45 of 45.
On the untouched sample logs the report raises no alert. System's 81 info
findings are its 101 clock changes and 4 unexpected shutdowns (capped at 50 per
check), plus 17 EventLog 6013 time spikes and boot-time drops. The remaining
warnings are drops of 11 h to 1 day at boot in Application and Defender, logs
that do not record the clock changes themselves.

Running time is that of one full decode: about 1.4 s for System.evtx (45,597
records).

## Building it surfaced three defects in the reader

- **Chunk indexing.** In a file where a blank or damaged chunk preceded others,
  every later chunk was read against the wrong chunk's bytes: Setup.evtx with
  chunk 1 blanked decoded 256 records and lost 36, instead of 439 and none.
  `chunk_header::index` is now the position in `file::chunks()`.
- **Overwritten names in slack.** A superseded record whose template was
  intact could still point at names the chunk had since overwritten, and
  decoded with garbage element names. Strict mode now holds every name to its
  stored hash and rejects empty names; such records are reconstructed with
  borrowed templates instead.
- **Partial records were silent.** A record decoded only in part now carries
  `_evtx.decode_error` in JSON output.

## Limits

An edit that rewrites a chunk consistently (record numbers, EventRecordIDs,
both CRCs) and leaves no earlier copy in free space is invisible to structure;
so is a value changed in place with the CRC fixed. Clock changes are only
correlated within one file: a drop in Application.evtx that System.evtx's
clock-change events would explain is still reported as a warning.
