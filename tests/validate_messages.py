#!/usr/bin/env python3
"""Compare evtxdump's rendered event messages against Windows' own.

Ground truth is Get-WinEvent's .Message property, which is what Event Viewer
shows. Windows collapses runs of whitespace differently depending on the
renderer, so both sides are whitespace-normalised before comparison; the
comparison is otherwise exact.

usage: validate_messages.py <file.evtx> [count]
"""
import json
import re
import secrets
import subprocess
import tempfile
import sys
from pathlib import Path

# A fresh separator for every run: a fixed one turns up inside Sysmon logs,
# which record the command lines of earlier runs of this script.
SEP = f"\x1f===EVTXLIB-{secrets.token_hex(8)}===\x1f"


def windows_messages(path: Path, count: int) -> list[str]:
    """Windows' own message text for each record, via Get-WinEvent's .Message.

    Written to a file by .NET rather than returned through the PowerShell
    pipeline: the output formatter wraps long strings at the console width, and
    a message is exactly the kind of long string that gets wrapped. The
    whitespace normalisation in norm() would hide that here, but relying on it
    would mean the harness could not be tightened later.
    """
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "messages.txt"
        script = (
            f"$ErrorActionPreference='Stop';"
            f"$msgs = Get-WinEvent -Path '{path}' -Oldest -MaxEvents {count} | "
            f"ForEach-Object {{ $_.Message }};"
            f"[System.IO.File]::WriteAllText('{out_path}', "
            f"(($msgs | ForEach-Object {{ $_ + '{SEP}' }}) -join ''), "
            f"(New-Object System.Text.UTF8Encoding $false))"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, check=True,
        )
        text = out_path.read_bytes().decode("utf-8", errors="replace")

    parts = text.split(SEP)
    return [p.strip() for p in parts[:-1]]


# Windows renders a locale-formatted date with bidirectional control marks
# around its components (LRM/RLM, U+200E/U+200F). Those are presentation, not
# event data, and they break any downstream string matching, so evtxlib does
# not emit them and they are stripped from both sides here.
BIDI_MARKS = dict.fromkeys(map(ord, "‎‏‪‫‬‭‮"))


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").translate(BIDI_MARKS)).strip()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = Path(sys.argv[1]).resolve()
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 300

    exe = Path(__file__).resolve().parent.parent / "build" / "Release" / "evtxdump.exe"
    if not exe.exists():
        print(f"not built: {exe}")
        return 2

    want = windows_messages(path, count)
    proc = subprocess.run(
        [str(exe), "-n", str(count), "--message", "--resolve", "-q", str(path)],
        capture_output=True, check=False,
    )
    lines = [l for l in proc.stdout.decode("utf-8", errors="replace").splitlines() if l.strip()]

    print(f"file             : {path.name}")
    print(f"windows messages : {len(want)}")
    print(f"evtxdump records : {len(lines)}")

    n = min(len(want), len(lines))
    rendered = same = differ = not_rendered = windows_blank = 0
    examples: list[str] = []

    for i in range(n):
        got = json.loads(lines[i]).get("_evtx", {}).get("message")
        w = norm(want[i])

        if not w:
            windows_blank += 1
            continue
        if not got:
            not_rendered += 1
            continue

        rendered += 1
        if norm(got) == w:
            same += 1
        else:
            differ += 1
            if len(examples) < 5:
                examples.append(
                    f"  rec {i}\n    windows : {w[:160]!r}\n    evtxdump: {norm(got)[:160]!r}")

    print(f"\ncompared         : {n}")
    print(f"windows had none : {windows_blank}")
    print(f"we rendered none : {not_rendered}  (modern providers need WEVT_TEMPLATE)")
    print(f"both rendered    : {rendered}")
    if rendered:
        print(f"  identical      : {same}  ({100.0 * same / rendered:.2f}%)")
        print(f"  differing      : {differ}")
    for e in examples:
        print(e)

    return 0 if differ == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
