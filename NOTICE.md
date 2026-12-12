# Third-party material

This project is MIT licensed (see `LICENSE`).

## Studied as reference, not vendored into the build

**pevtx** — https://github.com/ex-purple/pevtx, MIT,
Copyright (c) 2017 Андрей Корнилов (Andrey Kornilov).
Studied, and **not** part of this repository or its build: no file in `src/` or
`include/` is compiled from it. Its binary-XML template-instance and
substitution-array handling is the clearest small C++ treatment of the hardest
part of the format and informed the design of this library's binary-XML layer.
Should any code be adapted from it directly, this notice and the MIT
attribution above cover it.

**libyal/libevtx** — https://github.com/libyal/libevtx, LGPL-3.0-or-later,
Copyright Joachim Metz. **No code from libevtx is used, copied, or linked**, in
order to keep this project MIT licensed. Only its *documentation* was consulted:

**`docs/FORMAT.md`** derives from Joachim Metz's *Windows XML Event Log (EVTX)
format* specification, published in `libyal/libevtx/documentation` under the
GNU Free Documentation License 1.3. `docs/FORMAT.md` is a transcription and
condensation of that specification's structural tables, cross-checked against
live Windows logs. It is documentation only and does not affect the licensing
of the code.

**`docs/WEVT.md`** likewise derives from Joachim Metz's *Windows Event manifest
binary format* documentation and from reading the `libyal/libfwevt` sources
(LGPL-3.0-or-later), both consulted as a structural reference only. **No code
from libfwevt is used, copied, or linked.** Every structure in `docs/WEVT.md`
was additionally verified byte-for-byte against real `WEVT_TEMPLATE` resources,
and the parts that document behaviour libfwevt does not implement -- the value
map layout and the template item output types -- were established empirically
against Windows' own rendering.

**Legacy `.evt`, registry hives (regf), MUI and PE resources.** The readers in
`src/evt.cpp`, `src/registry.cpp` and `src/pe.cpp` follow Joachim Metz's
*Windows Event Log (EVT) format* and *Windows NT Registry File (REGF) format*
documentation (`libyal/libevt`, `libyal/libregf`, GNU FDL 1.3) and Microsoft's
published PE/COFF and message-table structures. **No code from libevt or
libregf is used, copied, or linked.** What those documents do not cover was
established against Windows: the `.evt` level and keyword mapping and the event
types Windows' reader rejects; FormatMessage's handling of escapes under
`FORMAT_MESSAGE_IGNORE_INSERTS`; Language Experience Pack precedence; the MUI
resource checksums that decide whether a satellite is used; the SystemResources
`.mun` files; and the unwrapping of `HRESULT_FROM_WIN32` codes by
`FORMAT_MESSAGE_FROM_SYSTEM`. See `docs/EVT.md`, `docs/RESOURCES.md` and
`docs/DEADBOX.md` for how each was checked.

**Carving** follows no particular source. Chunk-start inference from inline
template definitions, the reference window, the page rule against spliced
records and the template-ID check against overwritten definitions were each
introduced in response to a wrong result in `tests/validate_carve.py` and are
written up in `docs/CARVING.md`.

## Test data

`tests/samples/*.evtx` are logs exported from the development machine with
`wevtutil epl`. They contain real local event data and are **not** committed —
see `.gitignore`. Regenerate them with `scripts/collect-samples.ps1`.
