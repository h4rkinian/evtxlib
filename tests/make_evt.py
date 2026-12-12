#!/usr/bin/env python3
"""Write legacy .evt event logs (the Windows NT/2000/XP/2003 format) for tests.

Windows 10 no longer writes this format, but it still reads it: Get-WinEvent
-Path x.evt -Oldest. So the reader is validated by generating files here and
comparing what Windows makes of them with what evtxlib makes of them.

Layout (libyal libevt, "Windows Event Log (EVT) format"):
  file header  48 bytes, signature "LfLe" at offset 4
  records      EVENTLOGRECORD, 4-byte aligned, "LfLe" at offset 4, size at both ends
  EOF record   40 bytes: 0x28, 0x11111111 0x22222222 0x33333333 0x44444444,
               begin offset, end offset, next number, oldest number, 0x28
The file is a ring: once full, records continue just after the header and the
oldest ones are overwritten. A record may itself be split across the end.

usage: make_evt.py OUT.evt [--records N] [--seed S] [--wrap] [--size BYTES]
"""
import argparse
import random
import struct

HEADER = 0x30
SIG = 0x654C664C  # "LfLe"

SOURCES = ["Service Control Manager", "EventLog", "Application Error", "MsiInstaller", "Security",
           "Userenv", "W32Time", "Tcpip", "Srv", "evtxlib-test"]
TYPES = [0, 1, 2, 4, 8, 16]  # success, error, warning, information, audit success, audit failure
SIDS = [None, "S-1-5-18", "S-1-5-19", "S-1-5-21-1004336348-1177238915-682003330-512"]


def sid_bytes(text):
    parts = text.split("-")
    rev, auth, subs = int(parts[1]), int(parts[2]), [int(x) for x in parts[3:]]
    return bytes([rev, len(subs)]) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in subs)


def utf16z(s):
    return s.encode("utf-16-le") + b"\0\0"


def record(number, rng, base_time, odd_type=None):
    source = rng.choice(SOURCES)
    computer = rng.choice(["XPBOX", "SRV2003", "WORKSTATION-07"])
    sid = rng.choice(SIDS)
    nstrings = rng.randrange(0, 6)
    strings = []
    for i in range(nstrings):
        kind = rng.randrange(5)
        if kind == 0: s = ""
        elif kind == 1: s = f"value {i} of record {number}"
        elif kind == 2: s = "line one\r\nline two é中 \"quoted\" <angle> & amp"
        elif kind == 3: s = "x" * rng.randrange(1, 300)
        else: s = f"%%{rng.randrange(1, 9999)}"
        strings.append(s)
    data = bytes(rng.randrange(256) for _ in range(rng.choice([0, 0, 4, 17, 64])))
    event_id = rng.choice([7036, 6005, 6006, 1000, 11707, 1704, 35, 4]) | (rng.choice([0, 0x4000, 0x8000, 0xC000]) << 16)
    etype = rng.choice(TYPES)
    if odd_type is not None:
        etype = odd_type
    category = rng.randrange(0, 20)
    t_gen = base_time + number * 37
    t_written = t_gen + rng.randrange(0, 3)

    body = utf16z(source) + utf16z(computer)
    fixed = 0x38
    # SID right after the names, 4-byte aligned
    pad = (-(fixed + len(body))) % 4
    body += b"\0" * pad
    sid_off = fixed + len(body) if sid else 0
    sid_raw = sid_bytes(sid) if sid else b""
    body += sid_raw
    str_off = fixed + len(body)
    for s in strings:
        body += utf16z(s)
    data_off = fixed + len(body)
    body += data
    body += b"\0" * ((-(fixed + len(body) + 4)) % 4)
    length = fixed + len(body) + 4
    head = struct.pack("<IIIIIIHHHHIIIIII", length, SIG, number, t_gen, t_written, event_id, etype, nstrings,
                       category, 0, 0, str_off, len(sid_raw), sid_off, len(data), data_off)
    assert len(head) == fixed
    return head + body + struct.pack("<I", length)


def eof_record(begin, end, next_number, oldest):
    return struct.pack("<IIIIIIIIII", 0x28, 0x11111111, 0x22222222, 0x33333333, 0x44444444,
                       begin, end, next_number, oldest, 0x28)


def header(start, end, next_number, oldest, max_size, flags):
    return struct.pack("<IIIIIIIIIIII", HEADER, SIG, 1, 1, start, end, next_number, oldest, max_size, flags, 0,
                       HEADER)


def build(n, seed, wrap, size):
    rng = random.Random(seed)
    base = 1_100_000_000  # 2004-11-09
    recs = [record(i, rng, base) for i in range(1, n + 1)]
    if not wrap:
        body = b"".join(recs)
        end = HEADER + len(body)
        out = header(HEADER, end, n + 1, 1, HEADER + len(body) + 40, 0) + body + eof_record(HEADER, end, n + 1, 1)
        return out
    # A ring of `size` bytes: write records in order, wrapping past the end;
    # overwritten records drop out of the oldest end.
    ring = bytearray(size)
    pos = HEADER
    live = []  # (offset, length, number)
    for i, r in enumerate(recs, start=1):
        for k, b in enumerate(r):
            at = pos + k
            if at >= size:
                at = HEADER + (at - size)
            ring[at] = b
        live.append((pos, len(r), i))
        pos += len(r)
        if pos >= size:
            pos = HEADER + (pos - size)
        # Drop records the write has overlapped (keep the ring honest).
        used = sum(l for _, l, _ in live) + 40
        while used > size - HEADER:
            live.pop(0)
            used = sum(l for _, l, _ in live) + 40
    eof = eof_record(live[0][0], pos, n + 1, live[0][2])
    for k, b in enumerate(eof):
        at = pos + k
        if at >= size:
            at = HEADER + (at - size)
        ring[at] = b
    ring[0:HEADER] = header(live[0][0], pos, n + 1, live[0][2], size, 0x2)  # wrapped
    return bytes(ring)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--records", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--wrap", action="store_true")
    ap.add_argument("--size", type=int, default=65536)
    a = ap.parse_args()
    open(a.out, "wb").write(build(a.records, a.seed, a.wrap, a.size))


if __name__ == "__main__":
    main()
