#!/usr/bin/env python3
"""Validate `evtxinfo -I` against logs tampered with the way anti-forensic tools do it.

Each scenario edits a copy of a real log and, unless the point is a checksum
failure, recomputes every CRC so the file looks consistent. Then it checks that
the integrity report raises the findings the edit should leave behind -- and
no alert the edit does not explain.

  merge       delete a record by enlarging the record before it to swallow it
              (the DanderSpritz eventlogedit technique)
  renumber    delete a record, move the rest of its chunk up and renumber every
              later record, as tools that "leave no gap" do
  edit        change a byte of a record's data without fixing the CRC
  edit-crc    the same, with the CRC fixed: undetectable by structure, so the
              report must stay clean (a negative control)
  backdate    stamp one record two days earlier than its neighbours
  forward     stamp one record two days later than its neighbours
  truncate    remove the newest three records, leaving their bytes in free space
  drop-chunk  blank a whole chunk in the middle of the log
  untouched   the log as it is (a negative control)

usage: validate_integrity.py <log.evtx> [evtxinfo.exe]
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

CHUNK = 65536
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TOOL = os.path.join(HERE, "..", "build", "Release", "evtxinfo.exe")


def u32(d, o): return struct.unpack_from("<I", d, o)[0]
def u64(d, o): return struct.unpack_from("<Q", d, o)[0]
def put32(d, o, v): struct.pack_into("<I", d, o, v)
def put64(d, o, v): struct.pack_into("<Q", d, o, v)


def chunk_offsets(d):
    return [o for o in range(4096, len(d) - CHUNK + 1, CHUNK) if d[o:o + 8] == b"ElfChnk\0"]


def records(d, co):
    """(absolute offset, size, id) of a chunk's record list."""
    free, pos, out = u32(d, co + 48), co + 512, []
    while pos + 28 <= co + min(free, CHUNK) and d[pos:pos + 4] == b"**\0\0":
        size = u32(d, pos + 4)
        out.append((pos, size, u64(d, pos + 8)))
        pos += size
    return out


def fix_chunk(d, co):
    free = u32(d, co + 48)
    put32(d, co + 52, zlib.crc32(bytes(d[co + 512:co + free])))
    put32(d, co + 124, zlib.crc32(bytes(d[co:co + 120]) + bytes(d[co + 128:co + 512])))


def fix_file(d):
    put32(d, 124, zlib.crc32(bytes(d[0:120])))


def middle(d):
    """A chunk in the middle of the log and a record in the middle of it."""
    cs = chunk_offsets(d)
    roomy = [c for c in cs if len(records(d, c)) >= 3]  # a record with neighbours on both sides
    co = roomy[len(roomy) // 2]
    recs = records(d, co)
    return cs, co, recs, len(recs) // 2


# -- scenarios: each edits `d` in place and returns {check: expected record id or None}

def merge(d):
    _, co, recs, j = middle(d)
    (p, s1, _), (_, s2, rid) = recs[j - 1], recs[j]
    put32(d, p + 4, s1 + s2)
    put32(d, p + s1 + s2 - 4, s1 + s2)
    fix_chunk(d, co)
    return {"record_id_gap": rid, "hidden_record": rid}


def renumber(d):
    cs, co, recs, j = middle(d)
    pos, size, rid = recs[j]
    end = recs[-1][0] + recs[-1][1]
    d[pos:end - size] = d[pos + size:end]           # move the rest of the chunk up
    d[end - size:end] = bytes(size)                 # and leave no tail behind
    # Renumber every later record, in every later chunk.
    for c in cs:
        changed = False
        for (q, _, r) in records(d, c):
            if r > rid:
                put64(d, q + 8, r - 1)
                changed = True
        rs = records(d, c)
        if changed or c == co:
            put64(d, c + 8, rs[0][2]); put64(d, c + 16, rs[-1][2])
            put64(d, c + 24, rs[0][2]); put64(d, c + 32, rs[-1][2])
            put32(d, c + 44, rs[-1][0] - c); put32(d, c + 48, rs[-1][0] + rs[-1][1] - c)
            fix_chunk(d, c)
    put64(d, 24, u64(d, 24) - 1)
    fix_file(d)
    return {"event_record_id_shift": rid}


def _flip(d, fix):
    _, co, recs, j = middle(d)
    pos, size, rid = recs[j]
    d[pos + size - 12] ^= 0x01                      # inside the record's last value
    if fix:
        fix_chunk(d, co)
    return rid


def edit(d):
    _flip(d, fix=False)
    return {"chunk_records_crc": None}


def edit_crc(d):
    _flip(d, fix=True)
    return {}


def _stamp(d, delta):
    _, co, recs, j = middle(d)
    pos, _, rid = recs[j]
    put64(d, pos + 16, u64(d, pos + 16) + delta)
    fix_chunk(d, co)
    return rid


def backdate(d):
    return {"time_regression": _stamp(d, -2 * 86400 * 10_000_000)}


def forward(d):
    return {"time_spike": _stamp(d, 2 * 86400 * 10_000_000)}


def truncate(d):
    cs = chunk_offsets(d)
    last = max(cs, key=lambda c: u64(d, c + 32))
    rs = records(d, last)
    keep = rs[:-min(3, len(rs) - 1)]
    put64(d, last + 16, keep[-1][2]); put64(d, last + 32, keep[-1][2])
    put32(d, last + 44, keep[-1][0] - last); put32(d, last + 48, keep[-1][0] + keep[-1][1] - last)
    fix_chunk(d, last)
    put64(d, 24, keep[-1][2] + 1)
    fix_file(d)
    return {"slack_newer": rs[-1][2]}


def drop_chunk(d):
    cs, co, recs, _ = middle(d)
    d[co:co + CHUNK] = bytes(CHUNK)
    return {"record_id_gap": None}


def untouched(d):
    return {}


# Alerts a scenario may raise beyond the ones it must: renumbering also makes
# every stale copy in free space disagree with the record now carrying its number.
ALSO_ALLOWED = {"renumber": {"slack_modified"}}

SCENARIOS = [("merge", merge), ("renumber", renumber), ("edit", edit), ("edit-crc", edit_crc),
             ("backdate", backdate), ("forward", forward), ("truncate", truncate),
             ("drop-chunk", drop_chunk), ("untouched", untouched)]


def findings(tool, path):
    out = subprocess.run([tool, "-I", "--json", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return [json.loads(l) for l in out.stdout.decode("utf-8", "replace").splitlines() if l.strip()]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path = sys.argv[1]
    tool = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_TOOL
    original = open(path, "rb").read()
    baseline = {(f["check"], f["record_id"]) for f in findings(tool, path)}

    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name, edit_fn in SCENARIOS:
            d = bytearray(original)
            expect = edit_fn(d)
            target = os.path.join(tmp, f"{name}.evtx")
            open(target, "wb").write(d)
            got = findings(tool, target)
            new = [f for f in got if (f["check"], f["record_id"]) not in baseline]

            missing = [c for c, rid in expect.items()
                       if not any(f["check"] == c and (rid is None or f["record_id"] == rid) for f in new)]
            allowed = set(expect) | ALSO_ALLOWED.get(name, set())
            unexplained = [f for f in new if f["level"] == "alert" and f["check"] not in allowed]
            ok = not missing and not unexplained
            failures += not ok
            shown = sorted({(f["level"], f["check"]) for f in new})
            print(f"{'ok  ' if ok else 'FAIL'} {name:11} expected {sorted(expect) or 'nothing'}; "
                  f"new findings {shown or 'none'}")
            for f in new:
                if f["check"] in expect and f["level"] in ("alert", "warning"):
                    print(f"       {f['check']}: {f['detail'][:200]}")
                    break
            if missing:
                print(f"       missing: {missing}")
            for f in unexplained[:3]:
                print(f"       unexplained alert: {f['check']}: {f['detail'][:160]}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
