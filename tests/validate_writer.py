#!/usr/bin/env python3
"""Check evtxdump --write-evtx against Windows.

For every case below whose logs are present: write the copy, then check that
  * evtxinfo finds its structure sound -- checksums valid, no defects;
  * evtxdump renders the copy byte for byte as it renders the original with
    the same filter, event for event and in order;
  * Windows opens the copy (Get-WinEvent -Path, what Event Viewer uses) and
    renders every event in it byte for byte as evtxdump does -- which,
    with the line above and validate_xml.py, means as Windows renders the
    original.

usage: validate_writer.py <samples dir> <work dir>
"""
import re
import subprocess
import sys
from pathlib import Path

CASES = [
    ("System, whole", ["System.evtx"], []),
    ("Application, whole", ["Application.evtx"], []),
    ("Sysmon, whole", ["Sysmon.evtx"], []),
    ("Defender, whole", ["Microsoft-Windows-Windows_Defender_Operational.evtx"], []),
    ("PowerShell, whole", ["Microsoft-Windows-PowerShell_Operational.evtx"], []),
    ("Setup, whole", ["Setup.evtx"], []),
    ("Sysmon, Process Create only", ["Sysmon.evtx"], ["--id", "1"]),
    ("Sysmon, git.exe only", ["Sysmon.evtx"], ["--data", "Image~git.exe"]),
    ("System, errors and warnings", ["System.evtx"], ["--level", "error,warning"]),
    ("System, one provider", ["System.evtx"], ["--provider", "Service Control Manager"]),
    ("Application + System, errors", ["Application.evtx", "System.evtx"], ["--level", "error"]),
    ("Setup, nothing matches", ["Setup.evtx"], ["--id", "65000"]),
]

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "build" / "Release"


def run(args):
    return subprocess.run([str(a) for a in args], capture_output=True, check=False)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    samples, work = Path(sys.argv[1]), Path(sys.argv[2])
    work.mkdir(parents=True, exist_ok=True)
    failures = 0

    for name, logs, filters in CASES:
        inputs = [samples / l for l in logs]
        if not all(p.exists() for p in inputs):
            continue
        out = work / (re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-") + ".evtx")
        out.unlink(missing_ok=True)

        wrote = run([EXE / "evtxdump.exe", *filters, "--write-evtx", out, *inputs])
        summary = wrote.stderr.decode(errors="replace").strip().splitlines()
        m = re.search(r"wrote (\d+) event", wrote.stderr.decode(errors="replace"))
        written = int(m.group(1)) if m else -1

        info = run([EXE / "evtxinfo.exe", out]).stdout.decode(errors="replace")
        sound = ("header CRC32" in info and "OK" in info.split("header CRC32")[1].splitlines()[0]
                 and "0 header mismatch, 0 records mismatch" in info and "defects" not in info)

        original = b"".join(run([EXE / "evtxdump.exe", "-x", "-q", *filters, p]).stdout for p in inputs)
        copy = run([EXE / "evtxdump.exe", "-x", "-q", out]).stdout
        same = original == copy

        if written == 0:
            # Windows has to open the file and find nothing in it -- not fail
            # to open it, which Get-WinEvent reports differently.
            probe = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                         f"try {{ Get-WinEvent -Path '{out}' -ErrorAction Stop | Out-Null; 'events' }} "
                         f"catch {{ $_.FullyQualifiedErrorId }}"]).stdout.decode(errors="replace")
            w_records = w_same = 0 if probe.strip().startswith("NoMatchingEventsFound") else -1
        else:
            windows = run([sys.executable, ROOT / "tests" / "validate_xml.py", out, "10000000"]).stdout.decode(
                errors="replace")
            w_records = re.search(r"windows records\s*:\s*(\d+)", windows)
            w_same = re.search(r"byte-identical\s*:\s*(\d+)", windows)
            w_records = int(w_records.group(1)) if w_records else -1
            w_same = int(w_same.group(1)) if w_same else 0
        windows_ok = w_records == written and w_same == written

        ok = written >= 0 and wrote.returncode == 0 and sound and same and windows_ok
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name:30} written {written:6}  "
              f"{out.stat().st_size / 1048576:6.1f} MiB  structure {'sound' if sound else 'BAD'}  "
              f"same as original {'yes' if same else 'NO'}  "
              f"Windows read {w_records} / byte-identical {w_same}", flush=True)
        if not ok:
            print("    " + " | ".join(summary[-2:]))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
