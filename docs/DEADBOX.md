# Evidence from another machine

Rendering event messages needs the provider binaries and registrations of the
machine that wrote the log. Using the examining machine's own providers gives
wrong or missing text whenever the two differ, so `--offline` exists to refuse
that. `--root` goes further: it reads the other machine's own registry and
binaries, from a mounted image or a copy of its system drive, on any operating
system.

```
evtxdump --root E:\ --message Security.evtx
evtxdump --root /mnt/image --hives /cases/42/config --message --csv System.evtx
```

What `--root DIR` does:

- **Providers** come from the image's SOFTWARE and SYSTEM hives
  (`DIR\Windows\System32\config`, or `--hives`), read by evtxlib's own hive
  reader (`include/evtx/registry.hpp`) with the same rules as the live
  registry: `message_catalog::load_from_hives`.
- **Paths** stay as that machine names them (`C:\Windows\System32\x.dll`),
  expanded with its own environment: `%SystemRoot%` from its SOFTWARE hive, its
  Program Files directories, the Session Manager variables of its current
  control set. A path mapper points them into `DIR`.
- **Texts** come from the image's binaries through the portable resource
  reader ([RESOURCES.md](RESOURCES.md)): its MUI satellites, its SystemResources
  `.mun` files, and its Language Experience Packs found under its Program Files.
  Nothing of the examining machine's is used.
- **Languages** are the image's: its machine-wide preferred UI languages, else
  the language it was installed in, then en-US. `--ui-language` overrides.

## The hive reader

`registry_hive` reads regf files directly: base block, hive bins, key nodes,
`lf`/`lh`/`li`/`ri` subkey lists, value keys with inline, single-cell and
big-data (`db`) storage. Every cell offset is bounds-checked and list walks are
depth- and count-limited. A hive whose sequence numbers differ (not flushed
cleanly) is reported; its transaction logs are not replayed.

## Validation

`tests/hive_check.cpp` needs no admin rights: `RegLoadAppKey` lets any user
create a private hive, written by Windows' own registry code. It builds three:
the provider registrations and environment values of the machine's own SOFTWARE
hive, its EventLog services, language settings and environment from SYSTEM,
and a stress hive (6,000 subkeys under one key, forcing an `ri` index; values
of 0 to 100,000 bytes either side of every storage boundary; every value type;
non-ASCII key and value names). Then:

| Check | Result |
|---|---|
| Every key and value evtxlib reads, against Windows reading the same file | 9,471 keys and 8,605 values, 0 mismatches |
| Providers from the hives against `load_from_registry()` on the live registry | 1,123 of 1,123 identical |

End to end, with those hives as the image's (`--root C:\ --hives ...`):
`evtxdump --resolve --message` output is byte-identical to the test machine's own
rendering (portable reader, language packs off) on all five sample logs,
124 MB of JSON.

## Limits

- Language packs live in `Program Files\WindowsApps`, which a normal user
  cannot list; examine a mounted image as an administrator to have them used.
  Without them, texts a pack retranslated show their in-box version (on the
  sample machine, about 68 KB of Application's 41.8 MB of output).
- Transaction logs (`.LOG1`, `.LOG2`) of a dirty hive are not replayed.
- Only a single system drive is mapped: binaries registered on other volumes
  are not found.
