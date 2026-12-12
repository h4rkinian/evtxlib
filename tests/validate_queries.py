#!/usr/bin/env python3
"""Check evtxdump's filters against Windows' own filtering.

Each case runs on a sample log twice: evtxdump with the filter, Windows with a
query that means the same -- for --xpath and --query-file, the very same
query. The EventRecordIDs selected must be identical.

Nothing here is tied to one machine: the times, record numbers, an accented
data value, message phrases, Sysmon's process ID and an update package are
taken from the logs given, so the check runs on any Windows machine's own logs
(collected with scripts/collect-samples.ps1).

usage: validate_queries.py <samples dir>
"""
import collections
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVTXDUMP = ROOT / "build" / "Release" / "evtxdump.exe"

SYSTEM, APPLICATION, SYSMON = "System.evtx", "Application.evtx", "Sysmon.evtx"
DEFENDER, SETUP = "Microsoft-Windows-Windows_Defender_Operational.evtx", "Setup.evtx"

# The same XPath, given to both.
XPATH = [
    (SYSTEM, "*"),
    (SYSTEM, "*[System[EventID=7001]]"),
    (SYSTEM, "*[System[EventID='7001']]"),
    (SYSTEM, "*[System[EventID=07001]]"),
    (SYSTEM, "*[System[EventID=7001.0]]"),
    (SYSTEM, "*[System[EventID!=7001]]"),
    (SYSTEM, "*[System/EventID=7001]"),
    (SYSTEM, "Event[System[EventID=7001]]"),
    (SYSTEM, "Event/System/EventID=7001"),
    (SYSTEM, "*[System[EventID=7001][Level=2]]"),
    (SYSTEM, "*[System[EventID<100]]"),
    (SYSTEM, "*[System[EventID>=7000 and EventID<=7100]]"),
    (SYSTEM, "*[System[Computer>'A']]"),
    (SYSTEM, "*[System[EventID[@Qualifiers=49152]]]"),
    (SYSTEM, "*[System[EventID[@Qualifiers]]]"),
    (SYSTEM, "*[System[Keywords='0x80000000000000']]"),
    (SYSTEM, "*[System[Keywords=36028797018963968]]"),
    (SYSTEM, "*[System[band(Keywords,36028797018963968)]]"),
    (SYSTEM, "*[System[band(Keywords,4503599627370496)]]"),
    (SYSTEM, "*[System[TimeCreated[timediff(@SystemTime) <= 31536000000]]]"),
    (SYSTEM, "*[System[Provider[@Name='Service Control Manager']]]"),
    (SYSTEM, "*[System[Provider[@Name='service control manager']]]"),
    (SYSTEM, "*[system[provider[@Name='Service Control Manager']]]"),
    (SYSTEM, "*[System[Provider[@name='Service Control Manager']]]"),
    (SYSTEM, '*[System[Provider[@Name="disk"]]]'),
    (SYSTEM, "*[EventData[Data[@Name='param1']='Windows Update']]"),
    (SYSTEM, "*[EventData[Data[@Name='param1']='windows update']]"),
    (SYSTEM, "*[EventData[Data[@Name='PARAM1']='Windows Update']]"),
    (SYSTEM, "*[EventData[Data='Windows Update']]"),
    (SYSTEM, "*[System[(EventID=7001 or EventID=51) and Level=3]]"),
    (SYSTEM, "*[System[EventID=7001] or EventData[Data[@Name='param1']='Windows Update']]"),
    (SYSTEM, "*[System[Security[@UserID='S-1-5-18']]]"),
    (SYSTEM, "*[System[Channel='system']]"),
    (SYSTEM, "*[System[Level<=3]]"),
    (SYSTEM, "*[System[Execution[@ProcessID=4]]]"),
    (SYSTEM, "*[ System [ ( EventID = 7001 ) ] ]"),
    (APPLICATION, "*[System[Level=2]]"),
    (APPLICATION, "*[System[(Level=1 or Level=2 or Level=3) and EventID>=1000]]"),
    (SYSMON, "*[System[EventID=1] and EventData[Data[@Name='IntegrityLevel']='High']]"),
    (SYSMON, "*[EventData[Data[@Name='Image']='C:\\Windows\\System32\\conhost.exe']]"),
    (SYSMON, "*[EventData[Data[@Name='ProcessId']<1000]]"),
    (DEFENDER, "*[System[Level=3]]"),
    (DEFENDER, "*[EventData[Data[@Name='Product Name']='%%827']]"),
    (DEFENDER, "*[EventData[Data[@Name='Product Name']]]"),
]

# evtxdump's own filters, each with a Windows XPath that means the same.
EQUIVALENT = [
    (SYSTEM, ["--where", "EventID = 7001"], "*[System[EventID=7001]]"),
    (SYSTEM, ["--where", "EventID in (7001, 51) and Level = warning"],
     "*[System[(EventID=7001 or EventID=51) and Level=3]]"),
    (SYSTEM, ["--where", "Provider = 'service control manager'"],
     "*[System[Provider[@Name='Service Control Manager']]]"),
    (SYSTEM, ["--where", "param1 = 'windows update'"], "*[EventData[Data[@Name='param1']='Windows Update']]"),
    (SYSTEM, ["--where", "Keywords has 0x80000000000000"], "*[System[band(Keywords,36028797018963968)]]"),
    (SYSTEM, ["--where", "not EventID = 51"], "*[System[EventID!=51]]"),
    (SYSTEM, ["--where", "Level <= 3 and Provider != disk"], "*[System[Level<=3 and Provider[@Name!='disk']]]"),
    (SYSTEM, ["--where", "UserID = S-1-5-18"], "*[System[Security[@UserID='S-1-5-18']]]"),
    (SYSTEM, ["--where", "EventID in (7000..7100)"], "*[System[EventID>=7000 and EventID<=7100]]"),
    (SYSTEM, ["--where", "Qualifiers = 49152"], "*[System[EventID[@Qualifiers=49152]]]"),
    (SYSTEM, ["--where", "System/Execution/@ProcessID = 4"], "*[System[Execution[@ProcessID=4]]]"),
    (SYSTEM, ["--where", "EventID = 7001 or param1 = 'Windows Update'"],
     "*[System[EventID=7001] or EventData[Data[@Name='param1']='Windows Update']]"),
    (SYSTEM, ["--where", "(EventID = 7001 or EventID = 51) and not Level = 4"],
     "*[System[(EventID=7001 or EventID=51) and Level!=4]]"),
    (SYSMON, ["--where", "EventID = 1 and IntegrityLevel = high"],
     "*[System[EventID=1] and EventData[Data[@Name='IntegrityLevel']='High']]"),
    (SYSMON, ["--where", "ProcessId < 1000"], "*[EventData[Data[@Name='ProcessId']<1000]]"),
    (SYSMON, ["--where", "Data.ProcessId < 1000"], "*[EventData[Data[@Name='ProcessId']<1000]]"),
    (DEFENDER, ["--where", "'Product Name' = '%%827'"], "*[EventData[Data[@Name='Product Name']='%%827']]"),
    # The quick flags.
    (SYSTEM, ["--provider", "microsoft-windows-kernel-general", "--id", "1"],
     "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=1]]"),
    (SYSTEM, ["--id", "7000-7045"], "*[System[EventID>=7000 and EventID<=7045]]"),
    (SYSTEM, ["--data", "param1=Windows Update"], "*[EventData[Data[@Name='param1']='Windows Update']]"),
    (SYSTEM, ["--user", "S-1-5-18"], "*[System[Security[@UserID='S-1-5-18']]]"),
    (SYSTEM, ["--task", "0"], "*[System[Task=0]]"),
    (SYSTEM, ["--opcode", "0"], "*[System[Opcode=0]]"),
    (SYSTEM, ["--keywords", "0x80000000000000"], "*[System[band(Keywords,36028797018963968)]]"),
    (SYSTEM, ["--exclude-id", "51"], "*[System[EventID!=51]]"),
    (SYSTEM, ["--exclude-provider", "disk"], "*[System[Provider[@Name!='disk']]]"),
    (SYSTEM, ["--level", "warning", "--exclude-id", "51"], "*[System[Level=3 and EventID!=51]]"),
    (APPLICATION, ["--level", "information"], "*[System[Level=0 or Level=4]]"),
    (DEFENDER, ["--id", "1116,1117,5007"], "*[System[EventID=1116 or EventID=1117 or EventID=5007]]"),
]

# Event Viewer query XML: Select and Suppress, union of Selects; the file
# named either way Windows takes it.
QUERY_XML = [
    (SYSTEM, "file", [("Select", "*[System[EventID=7001]]"), ("Suppress", "*[System[Level=4]]")]),
    (SYSTEM, "plain", [("Select", "*[System[EventID=7001]]"), ("Suppress", "*[System[Level=4]]")]),
    (SYSTEM, "file", [("Select", "*[System[EventID=51]]"),
                      ("Select", "*[System[Provider[@Name='Service Control Manager']]]")]),
    (SYSTEM, "file", [("Select", "*"), ("Suppress", "*[System[Provider[@Name='disk']]]"),
                      ("Suppress", "*[System[Level=4]]")]),
    (SYSMON, "file", [("Select", "*[System[EventID=1]]"),
                      ("Suppress", "*[EventData[Data[@Name='IntegrityLevel']='Medium']]")]),
]


# ------------------------------------------------------------ from the logs

TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def fold(c: int) -> int:
    """evtxdump's case folding for one code point (src/query_common.hpp)."""
    if c < 0x80:
        return c + 32 if 0x41 <= c <= 0x5A else c
    if 0xC0 <= c <= 0xDE and c != 0xD7:
        return c + 32
    if 0x100 <= c <= 0x17F:
        if c in (0x130, 0x131, 0x138, 0x149, 0x17F):
            return c
        if c == 0x178:
            return 0xFF
        odd_upper = 0x139 <= c <= 0x148 or 0x179 <= c <= 0x17E
        return (c + 1 if c % 2 == 1 else c) if odd_upper else (c + 1 if c % 2 == 0 else c)
    if 0x391 <= c <= 0x3AB and c != 0x3A2:
        return c + 32
    if c == 0x386:
        return 0x3AC
    if 0x388 <= c <= 0x38A:
        return c + 37
    if c == 0x38C:
        return 0x3CC
    if c in (0x38E, 0x38F):
        return c + 63
    if 0x410 <= c <= 0x42F:
        return c + 32
    if 0x400 <= c <= 0x40F:
        return c + 80
    return c


def swap(text: str, ascii: bool = True, other: bool = True) -> str:
    """`text` with the case of its letters turned over: A-Z when `ascii`, the
    accented letters evtxdump folds when `other`."""
    out = []
    for ch in text:
        up, low = ch.upper(), ch.lower()
        pair = len(up) == len(low) == 1 and up != low and fold(ord(up)) == ord(low)
        if pair and (ascii if ch.isascii() else other):
            ch = low if ch == up else up
        out.append(ch)
    return "".join(out)


def events(log, *args):
    """The events evtxdump selects from `log`, as its JSON."""
    p = subprocess.run([str(EVTXDUMP), "-q", "-j", "2", *args, str(log)], capture_output=True)
    if p.returncode not in (0, 1):
        raise RuntimeError(p.stderr.decode(errors="replace"))
    return [json.loads(line) for line in p.stdout.splitlines() if line.strip()]


def dig(d, *keys):
    for k in keys:
        d = d.get(k) if isinstance(d, dict) else None
    return d


def facts(samples: Path) -> dict:
    """What the cases below need to know about the logs at hand."""
    f = {}
    if (samples / SYSTEM).exists():
        evs = events(samples / SYSTEM, "--message", "--resolve")
        stamps = sorted(m.groups("") for e in evs
                        if (m := TIME.fullmatch(dig(e, "Event", "System", "TimeCreated", "#attributes",
                                                    "SystemTime") or "")))
        if stamps:
            def at(q):
                return stamps[min(len(stamps) - 1, int(len(stamps) * q))]
            q1, q2, q3 = at(0.25), at(0.5), at(0.75)
            f["day"] = q1[0]
            f["hour2"], f["hour3"] = f"{q2[0]}T{q2[1]}:00:00", f"{q3[0]}T{q3[1]}:00:00"
            f["half3"] = f"{q3[0]}T{q3[1]}:30:00.5Z"
            # An event between two milliseconds, for Windows' precision.
            for date, hh, mm, ss, frac in stamps:
                if len(frac) == 7 and 1 <= int(frac[3:]) <= 9998 and int(frac[:3]) < 999:
                    base, ms = f"{date}T{hh}:{mm}:{ss}", int(frac[:3])
                    f["tick_after"] = f"{base}.{int(frac) + 1:07d}Z"
                    f["next_ms"], f["same_ms"] = f"{base}.{ms + 1:03d}Z", f"{base}.{ms:03d}Z"
                    break
        ids = sorted(int(dig(e, "Event", "System", "EventRecordID") or 0) for e in evs)
        if ids:
            f["records"] = (ids[len(ids) // 4], ids[len(ids) // 4] + 500)
        # A data value to turn the case of: one with accented letters if the
        # log has any (it does in most languages but English), else plain.
        values = collections.Counter()
        for e in evs:
            for k, v in (dig(e, "Event", "EventData") or {}).items():
                if (isinstance(v, str) and 3 <= len(v) <= 60 and NAME.fullmatch(k) and not set(v) & set("'\"")
                        and any(c.isascii() and c.isalpha() for c in v)):
                    values[(k, v)] += 1
        ranked = [kv for kv, _ in sorted(values.items(), key=lambda item: (-item[1], item[0]))]  # ties: same order every run
        accented = [kv for kv in ranked if swap(kv[1], ascii=False) != kv[1]]
        if ranked:
            f["value"] = (accented or ranked)[0]
        # Message phrases, as they stand in the rendered text: two with
        # accented letters if there are any, and a plain one.
        phrases = collections.Counter()
        for e in evs:
            message = dig(e, "_evtx", "message") or ""
            phrases.update({m.group(1) for m in re.finditer(r"(?=\b(\w{3,} \w{3,} \w{3,})\b)", message)
                            if any(c.isalpha() for c in m.group(1))})
        ranked = [p for p, _ in sorted(phrases.items(), key=lambda item: (-item[1], item[0]))]
        f["phrases"] = [p for p in ranked if swap(p, ascii=False) != p][:2] + \
                       [p for p in ranked if p.isascii()][:1]
    if (samples / SYSMON).exists():
        pids = collections.Counter(dig(e, "Event", "System", "Execution", "#attributes", "ProcessID")
                                   for e in events(samples / SYSMON))
        pids.pop(None, None)
        if pids:
            f["sysmon_pid"] = pids.most_common(1)[0][0]
    if (samples / SETUP).exists():
        for e in events(samples / SETUP):
            for element, body in (dig(e, "Event", "UserData") or {}).items():
                package = dig(body, "PackageIdentifier")
                if isinstance(package, str) and NAME.fullmatch(element) and not set(package) & set("'\""):
                    f["package"] = (element, package)
                    break
            if "package" in f:
                break
    return f


def derived_xpath(f):
    cases = []
    if "day" in f:
        day, h2, h3 = f["day"], f["hour2"], f["hour3"]
        t = "*[System[TimeCreated[@SystemTime{}]]]"
        cases += [
            (SYSTEM, t.format(f">='{day}T00:00:00.000Z'")),
            (SYSTEM, t.format(f">='{day}T00:00:00Z' and @SystemTime<'{f['half3']}'")),
            (SYSTEM, t.format(f">='{day}'")),                         # a date alone is not a time
            (SYSTEM, t.format(f">='{day}T00:00:00'")),                # without Z: UTC
            (SYSTEM, t.format(f">='{h2}'")),
            (SYSTEM, t.format(f">='{h3}.000'")),                      # a fraction needs the Z
            (SYSTEM, t.format(f">='{h3}.000000000Z'")),
            (SYSTEM, t.format(f">='{h3.lower()}z'")),                 # lower-case t and z
            (SYSTEM, t.format(f">='{h3.replace('T', ' ')}Z'")),       # a space for the T
        ]
    if "tick_after" in f:
        t = "*[System[TimeCreated[@SystemTime{}]]]"
        cases += [
            (SYSTEM, t.format(f">='{f['tick_after']}'")),   # a tick later, the same millisecond
            (SYSTEM, t.format(f">='{f['next_ms']}'")),
            (SYSTEM, t.format(f"='{f['same_ms']}'")),
        ]
    if "value" in f:
        k, v = f["value"]
        if swap(v, ascii=False) != v:  # accented letters in the other case: Windows does not fold them
            cases.append((SYSTEM, f"*[EventData[Data[@Name='{k}']='{swap(v, ascii=False)}']]"))
        cases.append((SYSTEM, f"*[EventData[Data[@Name='{k}']='{swap(v, other=False)}']]"))  # A-Z: any case
    if "package" in f:
        element, package = f["package"]
        cases += [
            (SETUP, f"*[UserData[{element}[PackageIdentifier='{package}']]]"),
            (SETUP, f"*[UserData[*[PackageIdentifier='{swap(package)}']]]"),
        ]
    return cases


def derived_equivalent(f):
    cases = []
    if "day" in f:
        day, h2, h3 = f["day"], f["hour2"], f["hour3"]
        cases += [
            (SYSTEM, ["--where", f"TimeCreated >= {day}T00:00:00Z"],
             f"*[System[TimeCreated[@SystemTime>='{day}T00:00:00.000Z']]]"),
            (SYSTEM, ["--level", "error,critical", "--since", day],
             f"*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='{day}T00:00:00.000Z']]]"),
            (SYSTEM, ["--since", f"{h2}Z", "--until", f"{h3}Z", "--level", "warning"],
             f"*[System[Level=3 and TimeCreated[@SystemTime>='{h2}.000Z' and @SystemTime<'{h3}.000Z']]]"),
        ]
    if "records" in f:
        r1, r2 = f["records"]
        cases.append((SYSTEM, ["--record", f"{r1}-{r2}"], f"*[System[EventRecordID>={r1} and EventRecordID<={r2}]]"))
    if "value" in f:
        k, v = f["value"]
        cases += [
            (SYSTEM, ["--where", f"{k} = '{swap(v)}'"], f"*[EventData[Data[@Name='{k}']='{v}']]"),
            (SYSTEM, ["--where", f"{k} in ('{swap(v)}', x)"], f"*[EventData[Data[@Name='{k}']='{v}']]"),
        ]
    if "sysmon_pid" in f:
        pid = f["sysmon_pid"]
        cases.append((SYSMON, ["--where", f"System.ProcessID = {pid}"], f"*[System[Execution[@ProcessID={pid}]]]"))
    if "package" in f:
        _, package = f["package"]
        cases.append((SETUP, ["--where", f"PackageIdentifier = '{swap(package)}'"],
                      f"*[UserData[*[PackageIdentifier='{package}']]]"))
    return cases


# ------------------------------------------------------------ running them

def ours(log, args):
    return {int(e["Event"]["System"]["EventRecordID"]) for e in events(log, *args)}


def windows(log, xpath=None, xml=None):
    with tempfile.TemporaryDirectory() as tmp:
        query, out = Path(tmp) / "query.txt", Path(tmp) / "ids.txt"
        query.write_text(xml if xml is not None else xpath, encoding="utf-8")
        if xml is not None:
            # Get-WinEvent -FilterXml takes channels only; the API under it
            # takes query XML against a file.
            script = (f"$ErrorActionPreference='Stop'; "
                      f"$q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('{log}', "
                      f"[System.Diagnostics.Eventing.Reader.PathType]::FilePath, (Get-Content -Raw -Encoding UTF8 '{query}')); "
                      f"$r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q); $ids = @(); "
                      f"while ($null -ne ($e = $r.ReadEvent())) {{ $ids += $e.RecordId; $e.Dispose() }}; "
                      f"[System.IO.File]::WriteAllText('{out}', ($ids -join ','))")
        else:
            script = (f"$ErrorActionPreference='Stop'; "
                      f"try {{ $ids = @(Get-WinEvent -Path '{log}' -FilterXPath (Get-Content -Raw -Encoding UTF8 '{query}') "
                      f"| ForEach-Object {{ $_.RecordId }}) }} "
                      f"catch {{ if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{ $ids = @() }} else {{ throw }} }}; "
                      f"[System.IO.File]::WriteAllText('{out}', ($ids -join ','))")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                       capture_output=True)
        text = out.read_text().strip()
        return {int(x) for x in text.split(",") if x}


def windows_message(log, pattern):
    """The events whose message, as Get-WinEvent renders it, is -like `pattern`."""
    with tempfile.TemporaryDirectory() as tmp:
        pfile, out = Path(tmp) / "pattern.txt", Path(tmp) / "ids.txt"
        pfile.write_text(pattern, encoding="utf-8")
        script = (f"$ErrorActionPreference='Stop'; $p = Get-Content -Raw -Encoding UTF8 '{pfile}'; "
                  f"$ids = @(Get-WinEvent -Path '{log}' | Where-Object {{ $_.Message -like $p }} "
                  f"| ForEach-Object {{ $_.RecordId }}); "
                  f"[System.IO.File]::WriteAllText('{out}', ($ids -join ','))")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                       capture_output=True)
        return {int(x) for x in out.read_text().strip().split(",") if x}


def report(label, mine, theirs):
    ok = mine == theirs
    print(f"{'ok  ' if ok else 'FAIL'} {len(mine):6} / {len(theirs):6}  {label}", flush=True)
    if not ok:
        print(f"       only evtxdump: {sorted(mine - theirs)[:5]}  only Windows: {sorted(theirs - mine)[:5]}")
    return ok


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    samples = Path(sys.argv[1])
    f = facts(samples)
    failures = total = 0

    for log, xpath in XPATH + derived_xpath(f):
        path = samples / log
        if path.exists():
            total += 1
            failures += not report(f"--xpath {xpath}  ({log})", ours(path, ["--xpath", xpath]), windows(path, xpath))

    for log, args, xpath in EQUIVALENT + derived_equivalent(f):
        path = samples / log
        if path.exists():
            total += 1
            failures += not report(f"{' '.join(args)}  ==  {xpath}  ({log})", ours(path, args), windows(path, xpath))

    for log, form, parts in QUERY_XML:
        path = samples / log
        if not path.exists():
            continue
        url = ("file://" if form == "file" else "") + str(path)
        body = "".join(f'<{kind} Path="{url}">{q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")}</{kind}>'
                       for kind, q in parts)
        xml = f'<QueryList><Query Id="0" Path="{url}">{body}</Query></QueryList>'
        with tempfile.TemporaryDirectory() as tmp:
            qfile = Path(tmp) / "query.xml"
            qfile.write_text(xml, encoding="utf-8")
            total += 1
            label = "--query-file " + " ".join(f"{k}:{q}" for k, q in parts) + f"  ({log})"
            failures += not report(label, ours(path, ["--query-file", str(qfile)]), windows(path, xml=xml))

    # The message filter against the text Windows itself renders (Get-WinEvent's
    # .Message, matched with PowerShell's -like, which ignores case), with the
    # case of the phrase turned over on evtxdump's side.
    for phrase in f.get("phrases", []):
        path = samples / SYSTEM
        total += 1
        mine = ours(path, ["--resolve", "--where", f"Message ~ '{swap(phrase)}'"])
        failures += not report(f"--where \"Message ~ '{swap(phrase)}'\"  ==  .Message -like '*{phrase}*'  ({SYSTEM})",
                               mine, windows_message(path, f"*{phrase}*"))

    print(f"\n{total - failures} of {total} cases select exactly the events Windows selects")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
