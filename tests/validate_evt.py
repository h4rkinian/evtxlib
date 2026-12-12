#!/usr/bin/env python3
"""Validate the legacy .evt reader byte for byte against Windows' own.

Windows 10 still reads .evt files. For each generated file (tests/make_evt.py:
plain logs and ring buffers that have wrapped, with records split across the
end of the file), every record Windows' reader returns is rendered with
EventLogRecord.ToXml() and compared with `evtxdump -x` on the same file.

usage: validate_evt.py [evtxdump.exe]
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import make_evt  # noqa: E402

DEFAULT_TOOL = os.path.join(HERE, "..", "build", "Release", "evtxdump.exe")

ORACLE = r"""
param([string]$Path, [string]$Out)
$q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, [System.Diagnostics.Eventing.Reader.PathType]::FilePath)
$reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
$sb = New-Object System.Text.StringBuilder
while ($null -ne ($e = $reader.ReadEvent())) { [void]$sb.Append($e.ToXml()).Append([char]0x1e) }
[System.IO.File]::WriteAllText($Out, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
"""

CONFIGS = [  # (name, records, seed, wrap, ring size)
    ("plain-small", 50, 1, False, 0),
    ("plain-large", 2000, 2, False, 0),
    ("wrap-64k", 400, 3, True, 65536),
    ("wrap-64k-b", 900, 4, True, 65536),
    ("wrap-odd", 700, 5, True, 50000),
    ("wrap-tiny", 120, 6, True, 8192),
]

RID = re.compile(rb"<EventRecordID>(\d+)</EventRecordID>")


def by_record(chunks):
    out = {}
    for x in chunks:
        m = RID.search(x)
        if m:
            out[int(m.group(1))] = x
    return out


def main():
    tool = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TOOL
    failures = 0
    total = identical = 0
    with tempfile.TemporaryDirectory() as tmp:
        oracle = os.path.join(tmp, "oracle.ps1")
        open(oracle, "w", encoding="utf-8").write(ORACLE)
        for name, n, seed, wrap, size in CONFIGS:
            path = os.path.join(tmp, f"{name}.evt")
            open(path, "wb").write(make_evt.build(n, seed, wrap, size))

            out = os.path.join(tmp, f"{name}.windows")
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", oracle,
                            "-Path", path, "-Out", out], check=True)
            theirs = by_record([x for x in open(out, "rb").read().split(b"\x1e") if x])

            res = subprocess.run([tool, "-x", "-q", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # One record per line -- but a value may hold a line break, so
            # split after each closing </Event> instead.
            ours = by_record([x + b"</Event>" for x in res.stdout.split(b"</Event>\n") if x.strip()])

            same = sum(1 for k, v in theirs.items() if ours.get(k) == v)
            total += len(theirs)
            identical += same
            ok = same == len(theirs) == len(ours)
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name:12} Windows {len(theirs):5} records, evtxdump {len(ours):5}, "
                  f"byte-identical {same}")
            if not ok:
                for k, v in theirs.items():
                    if ours.get(k) != v:
                        print("   windows :", v[:400])
                        print("   evtxdump:", (ours.get(k) or b"(missing)")[:400])
                        break
    print(f"total: {identical}/{total} byte-identical")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
