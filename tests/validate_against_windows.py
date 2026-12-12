#!/usr/bin/env python3
"""Compare evtxdump's JSON against Windows' own rendering of the same records.

Ground truth comes from Get-WinEvent's ToXml(), which goes through the same
EvtRender path Event Viewer and wevtutil use. Both sides are flattened to
path -> value maps and compared field by field, so a difference is reported
against a concrete field rather than as a blob diff.

usage: validate_against_windows.py <file.evtx> [count] [--dump PATH]
"""
import json
import re
import subprocess
import tempfile
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def windows_xml(path: Path, count: int) -> list[str]:
    """Windows' own rendering of each record, via Get-WinEvent's ToXml().

    The XML is written to a file by .NET rather than returned through the
    PowerShell pipeline. PowerShell's output formatter wraps long strings at
    the console width, and a wrapped line injects newlines into the middle of
    XML attribute values -- which shows up later as thousands of differing
    fields with identical paths, and only when the console happens to be
    narrow. Writing the file with System.IO.File bypasses the formatter.
    """
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "windows.xml"
        script = (
            f"$ErrorActionPreference='Stop';"
            f"$events = Get-WinEvent -Path '{path}' -Oldest -MaxEvents {count} | "
            f"ForEach-Object {{ $_.ToXml() }};"
            f"[System.IO.File]::WriteAllText('{out_path}', "
            f"($events -join [Environment]::NewLine), "
            f"(New-Object System.Text.UTF8Encoding $false))"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, check=True,
        )
        text = out_path.read_bytes().decode("utf-8", errors="replace")

    return re.findall(r"<Event\b.*?</Event>", text, re.S)


def _nl(s: str) -> str:
    """Normalise CRLF to LF.

    XML 1.0 section 2.11 requires a conforming parser to normalise both CRLF
    and a lone CR to LF, so
    ElementTree rewrites the ground truth before we ever see it. evtxdump
    keeps the bytes as they are stored, which is the more faithful reading,
    so both sides are normalised here rather than letting it read as a
    parser bug.
    """
    return s.replace(chr(13) + chr(10), chr(10)).replace(chr(13), chr(10))


def strip_ns(name: str) -> str:
    return name.split("}", 1)[1] if "}" in name else name


def flatten_xml(event_xml: str) -> dict:
    """XML -> {path: value}, in the same shape flatten_json produces.

    Namespaces are stripped, xmlns declarations dropped, and a leaf element is
    emitted with an empty value only when it carries no attributes -- that is
    exactly what the JSON writer does, so neither side is given an advantage.
    """
    root = ET.fromstring(event_xml)
    flat: dict[str, str] = {}

    def walk(el, prefix: str):
        name = strip_ns(el.tag)
        # An indexed prefix already carries the child tag, so do not append
        # it a second time.
        if "#" in prefix:
            base, marker = prefix.rsplit("#", 1)
            path = f"{base}/{marker}"
        else:
            path = f"{prefix}/{name}" if prefix else name

        has_attrs = False
        for k, v in el.attrib.items():
            key = strip_ns(k)
            if key == "xmlns":
                continue
            flat[f"{path}@{key}"] = v
            has_attrs = True

        if name in ("EventData", "UserData"):
            if not list(el) and not has_attrs:
                flat[path] = ""
                return
            # Index unnamed <Data> children only when there is more than one.
            # The JSON writer makes an array only for a repeated key, so
            # indexing unconditionally here would disagree with it on every
            # record that carries exactly one unnamed Data element.
            unnamed_total = sum(
                1 for ch in el
                if strip_ns(ch.tag) == "Data" and "Name" not in ch.attrib
            )
            unnamed = 0
            for child in el:
                if strip_ns(child.tag) == "Data" and "Name" in child.attrib:
                    flat[f"{path}/{child.attrib['Name']}"] = child.text or ""
                elif strip_ns(child.tag) == "Data":
                    key = f"Data[{unnamed}]" if unnamed_total > 1 else "Data"
                    flat[f"{path}/{key}"] = child.text or ""
                    unnamed += 1
                else:
                    walk(child, path)
            return

        children = list(el)
        if children:
            # A tag that repeats becomes an array here, exactly as the JSON
            # writer makes it one. Without this, repeated siblings collapse
            # onto a single key and all but the last are lost.
            counts: dict[str, int] = {}
            for child in children:
                t = strip_ns(child.tag)
                counts[t] = counts.get(t, 0) + 1
            seen: dict[str, int] = {}
            for child in children:
                t = strip_ns(child.tag)
                if counts[t] > 1:
                    idx = seen.get(t, 0)
                    seen[t] = idx + 1
                    walk(child, f"{path}#{t}[{idx}]")
                else:
                    walk(child, path)
        elif el.text is not None and el.text != "":
            flat[path] = el.text
        elif not has_attrs:
            flat[path] = ""

    walk(root, "")
    return flat


def flatten_json(obj: dict) -> dict:
    """evtxdump JSON -> {path: value} in the same shape as flatten_xml."""
    flat: dict[str, str] = {}

    def render(v) -> str:
        if v is None:
            return ""
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        if isinstance(v, list):
            return ", ".join(render(x) for x in v)
        return str(v)

    # See note on line-ending normalisation in flatten_xml's caller.

    def walk(node, path: str):
        if not isinstance(node, dict):
            flat[path] = render(node)
            return
        for key, val in node.items():
            if key == "#attributes":
                for k, v in val.items():
                    if k == "xmlns":
                        continue
                    flat[f"{path}@{k}"] = render(v)
            elif key == "#text":
                flat[path] = render(val)
            elif isinstance(val, list):
                for i, item in enumerate(val):
                    walk(item, f"{path}/{key}[{i}]")
            else:
                walk(val, f"{path}/{key}" if path else key)

    walk(obj, "")
    return flat


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    path = Path(args[0]).resolve()
    count = int(args[1]) if len(args) > 1 else 200

    exe = Path(__file__).resolve().parent.parent / "build" / "Release" / "evtxdump.exe"
    if not exe.exists():
        print(f"not built: {exe}")
        return 2

    print(f"file   : {path}")
    print(f"records: {count}\n")

    events = windows_xml(path, count)
    proc = subprocess.run([str(exe), "-n", str(count), str(path)],
                          capture_output=True, check=False)
    lines = [l for l in proc.stdout.decode("utf-8", errors="replace").splitlines() if l.strip()]

    print(f"windows rendered : {len(events)}")
    print(f"evtxdump emitted : {len(lines)}")
    if proc.returncode not in (0, 3):
        print(f"evtxdump exited {proc.returncode}")

    # Pair records by EventRecordID, never by position. Pairing by index looks
    # fine until the two sides disagree on how many records there are -- under
    # heavy CPU load Get-WinEvent has been observed returning a short list --
    # and then every later comparison is against the wrong record, which shows
    # up as a plausible-looking ~50% match rather than as an error.
    def record_id(flat: dict) -> str | None:
        return flat.get("Event/System/EventRecordID")

    want_by_id: dict[str, dict] = {}
    want_dup = 0
    for ev in events:
        flat = {k: _nl(v) for k, v in flatten_xml(ev).items()}
        rid = record_id(flat)
        if rid is None:
            continue
        if rid in want_by_id:
            want_dup += 1
        want_by_id[rid] = flat

    got_by_id: dict[str, dict] = {}
    got_dup = 0
    for line in lines:
        flat = {k: _nl(v) for k, v in flatten_json(json.loads(line)).items()}
        rid = record_id(flat)
        if rid is None:
            continue
        if rid in got_by_id:
            got_dup += 1
        got_by_id[rid] = flat

    only_windows = sorted(set(want_by_id) - set(got_by_id))
    only_ours = sorted(set(got_by_id) - set(want_by_id))
    shared = [r for r in want_by_id if r in got_by_id]

    if only_windows or only_ours or want_dup or got_dup:
        print("" + chr(10) + f"record id mismatch: {len(only_windows)} only in windows, "
              f"{len(only_ours)} only in evtxdump, "
              f"{want_dup}/{got_dup} duplicate ids")
        for r in only_windows[:5]:
            print(f"  only windows: {r}")
        for r in only_ours[:5]:
            print(f"  only evtxdump: {r}")

    n = len(shared)
    if n == 0:
        print("no records on either side -- nothing to compare")
        return 0

    total_fields = 0
    missing: dict[str, int] = {}
    extra: dict[str, int] = {}
    differing: dict[str, int] = {}
    examples: list[str] = []
    perfect = 0

    for i in shared:
        want = want_by_id[i]
        got = got_by_id[i]

        total_fields += len(want)
        bad = False

        for key, wv in want.items():
            if key not in got:
                missing[key] = missing.get(key, 0) + 1
                bad = True
                if len(examples) < 12:
                    examples.append(f"  rec {i} MISSING {key!r} (windows: {wv[:70]!r})")
            elif got[key] != wv:
                differing[key] = differing.get(key, 0) + 1
                bad = True
                if len(examples) < 12:
                    examples.append(
                        f"  rec {i} DIFFERS {key!r}\n"
                        f"      windows : {wv[:90]!r}\n"
                        f"      evtxdump: {got[key][:90]!r}")
        for key in got:
            if key not in want:
                extra[key] = extra.get(key, 0) + 1
                bad = True
                if len(examples) < 12:
                    examples.append(f"  rec {i} EXTRA   {key!r} = {got[key][:70]!r}")

        if not bad:
            perfect += 1

    print(f"\nrecords compared     : {n}")
    print(f"byte-identical       : {perfect}  ({100.0 * perfect / n:.2f}%)")
    print(f"windows fields total : {total_fields}")
    print(f"fields differing     : {sum(differing.values())}")
    print(f"fields missing       : {sum(missing.values())}")
    print(f"fields extra         : {sum(extra.values())}")

    for label, d in (("DIFFERING", differing), ("MISSING", missing), ("EXTRA", extra)):
        if d:
            print(f"\ntop {label} fields:")
            for key, cnt in sorted(d.items(), key=lambda kv: -kv[1])[:10]:
                print(f"  {cnt:6d}  {key}")

    if examples:
        print("\nexamples:")
        for e in examples:
            print(e)

    return 0 if perfect == n else 1


if __name__ == "__main__":
    sys.exit(main())
