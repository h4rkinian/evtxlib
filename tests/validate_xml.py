#!/usr/bin/env python3
"""Compare evtxdump's XML against Windows' own, byte for byte.

This is the strictest check in the suite: no flattening, no normalisation, no
whitespace tolerance. Either the bytes match EvtRender's output or they do not.

Ground truth comes from Get-WinEvent's ToXml(), written to a file by .NET --
never through the PowerShell pipeline, whose formatter wraps long strings at
the console width and would corrupt the comparison. Records are paired by
EventRecordID rather than by position.

usage: validate_xml.py <file.evtx> [count]
"""
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

# A fresh separator for every run. A fixed one can turn up inside the data:
# Sysmon logs each process's command line, so a Sysmon log holds the commands
# of earlier runs of this script -- separator included -- and splitting on it
# would cut those records in two.
SEP = f"\x1e===EVTXLIB-XML-{secrets.token_hex(8)}===\x1e"
RECORD_ID = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")


def windows_xml(path: Path, count: int) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "windows.txt"
        script = (
            f"$ErrorActionPreference='Stop';"
            f"$events = Get-WinEvent -Path '{path}' -Oldest -MaxEvents {count} | "
            f"ForEach-Object {{ $_.ToXml() + '{SEP}' }};"
            f"[System.IO.File]::WriteAllText('{out_path}', ($events -join ''), "
            f"(New-Object System.Text.UTF8Encoding $false))"
        )
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, check=True)
        # read_bytes, not read_text: universal-newline translation would
        # rewrite CRLF in the ground truth and mask real differences.
        text = out_path.read_bytes().decode("utf-8")
    return [p for p in text.split(SEP) if p.strip()]


def by_id(docs: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for doc in docs:
        m = RECORD_ID.search(doc)
        if m:
            out[m.group(1)] = doc
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = Path(sys.argv[1]).resolve()
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 2000

    exe = Path(__file__).resolve().parent.parent / "build" / "Release" / "evtxdump.exe"
    if not exe.exists():
        print(f"not built: {exe}")
        return 2

    want = by_id(windows_xml(path, count))

    proc = subprocess.run([str(exe), "-x", "-q", "-n", str(count), str(path)],
                          capture_output=True, check=False)
    # evtxdump writes one record per line; a record's own text may contain
    # newlines, so split on the record boundary instead of on lines.
    raw = proc.stdout.decode("utf-8", errors="replace")
    got = by_id(re.findall(r"<Event\b.*?</Event>", raw, re.S))

    print(f"file             : {path.name}")
    print(f"windows records  : {len(want)}")
    print(f"evtxdump records : {len(got)}")

    only_windows = sorted(set(want) - set(got))
    only_ours = sorted(set(got) - set(want))
    if only_windows or only_ours:
        print(f"record id mismatch: {len(only_windows)} only in windows, "
              f"{len(only_ours)} only in evtxdump")
        for r in only_windows[:3]:
            print(f"  only windows: {r}")

    shared = [r for r in want if r in got]
    identical = 0
    shown = 0
    for rid in shared:
        if want[rid] == got[rid]:
            identical += 1
            continue
        if shown < 4:
            shown += 1
            w, g = want[rid], got[rid]
            n = min(len(w), len(g))
            pos = next((i for i in range(n) if w[i] != g[i]), n)
            print(f"\n  record {rid}: first byte difference at {pos} "
                  f"(lengths {len(w)} / {len(g)})")
            print(f"    windows : ...{w[max(0, pos - 60):pos + 60]!r}")
            print(f"    evtxdump: ...{g[max(0, pos - 60):pos + 60]!r}")

    print(f"\ncompared         : {len(shared)}")
    if shared:
        print(f"byte-identical   : {identical}  ({100.0 * identical / len(shared):.2f}%)")
        print(f"differing        : {len(shared) - identical}")
    return 0 if shared and identical == len(shared) else 1


if __name__ == "__main__":
    sys.exit(main())
