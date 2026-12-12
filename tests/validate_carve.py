#!/usr/bin/env python3
"""Validate `evtxdump --carve` on synthetic images built from a real log.

Each scenario damages the log the way real evidence is damaged, carves the
result, and compares every recovered record with what a normal parse of the
intact log produces for the same EventRecordID:

  shifted  no file header; chunks at unaligned offsets between random bytes,
           as in unallocated space. Everything should come back intact.
  wiped    the first 512 bytes of every chunk zeroed. No chunk can be found by
           its signature, so every record is an orphan that has to be decoded
           against an inferred chunk start.
  pages    physical memory: the odd-numbered chunks cut into 4 KiB pages,
           shuffled among random pages. Records that cross a page boundary are
           lost; the rest have to be reconstructed with templates borrowed
           from the even-numbered chunks, passed with --templates.

The figure that matters is `wrong`: a recovered record whose content matches
no version of that record in the log. Anything else is merely incomplete.

usage: validate_carve.py <file.evtx> [evtxdump.exe] [--keep DIR]
"""
import json
import os
import random
import struct
import subprocess
import sys
import tempfile

CHUNK = 65536
PAGE = 4096
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TOOL = os.path.join(HERE, "..", "build", "Release", "evtxdump.exe")


def run(tool, *args):
    out = subprocess.run([tool, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if out.returncode != 0:
        sys.exit(f"{tool} {' '.join(args)} failed ({out.returncode}):\n{out.stderr.decode(errors='replace')}")
    return out.stdout, out.stderr.decode("utf-8", errors="replace")


def records(stdout):
    """(meta, body) per JSON line."""
    for line in stdout.split(b"\n"):
        if not line.strip():
            continue
        doc = json.loads(line)
        meta = doc.pop("_evtx", {})
        yield meta, doc


def reference(tool, path):
    """Record id -> every complete body the log holds for it, live and
    superseded. A record decoded only partly (decode_error) is no ground truth:
    a complete recovery of it can only be checked by hand."""
    ref = {}
    live = set()
    stdout, _ = run(tool, "-m", "-r", "-q", path)
    for meta, body in records(stdout):
        if meta.get("decode_error"):
            continue
        key = json.dumps(body, sort_keys=True)
        ref.setdefault(meta["record_id"], set()).add(key)
        if meta["origin"] == "sequential":
            live.add(meta["record_id"])
    return ref, live


def chunks_of(data):
    return [data[o:o + CHUNK] for o in range(4096, len(data) - CHUNK + 1, CHUNK)
            if data[o:o + 8] == b"ElfChnk\0"]


def live_records(chunk):
    """(offset, size, record id) of the records in a chunk's record list."""
    free = struct.unpack_from("<I", chunk, 48)[0]
    pos, out = 512, []
    while pos + 28 <= min(free, CHUNK) and chunk[pos:pos + 4] == b"**\0\0":
        size = struct.unpack_from("<I", chunk, pos + 4)[0]
        if size < 28 or pos + size > CHUNK:
            break
        out.append((pos, size, struct.unpack_from("<Q", chunk, pos + 8)[0]))
        pos += size
    return out


def scenario_shifted(chunks, rng):
    parts = [rng.randbytes(100_003)]
    for c in chunks:
        parts.append(c)
        parts.append(rng.randbytes(rng.randrange(1, 5000)))
    return b"".join(parts), None, None


def scenario_wiped(chunks, rng):
    parts = [rng.randbytes(4096)]
    for c in chunks:
        parts.append(b"\0" * 512 + c[512:])
    return b"".join(parts), None, None


def scenario_pages(chunks, rng):
    donors = b"".join(chunks[0::2])
    victims = chunks[1::2]
    pages = [c[i:i + PAGE] for c in victims for i in range(0, CHUNK, PAGE)]
    pages += [rng.randbytes(PAGE) for _ in range(len(pages) // 2)]
    rng.shuffle(pages)
    # The best any carver can do: records wholly inside one page.
    reachable = set()
    for c in victims:
        for pos, size, rid in live_records(c):
            if pos // PAGE == (pos + size - 1) // PAGE:
                reachable.add(rid)
    return b"".join(pages), donors, reachable


def evaluate(name, tool, image, donors, reachable, ref, live, workdir, extra=()):
    img = os.path.join(workdir, f"{name.split()[0]}.bin")
    with open(img, "wb") as f:
        f.write(image)
    args = ["--carve", "-q", *extra, img]
    if donors is not None:
        don = os.path.join(workdir, f"{name.split()[0]}-templates.bin")
        with open(don, "wb") as f:
            f.write(donors)
        args = ["--templates", don] + args
    stdout, stderr = run(tool, *args)

    by_origin = {}
    identical = wrong = unresolved = partial = unverifiable = 0
    recovered = set()
    wrong_examples = []
    for meta, body in records(stdout):
        origin = meta.get("origin", "?")
        by_origin[origin] = by_origin.get(origin, 0) + 1
        if "UnreconstructedRecord" in body:
            unresolved += 1
            continue
        if meta.get("decode_error"):
            partial += 1
            continue
        rid = meta["record_id"]
        if json.dumps(body, sort_keys=True) in ref.get(rid, ()):
            identical += 1
            recovered.add(rid)
        elif rid not in ref:
            unverifiable += 1   # nothing complete to compare with
        else:
            wrong += 1
            if len(wrong_examples) < 3:
                wrong_examples.append((rid, origin, meta.get("file_offset")))

    target = reachable if reachable is not None else live
    got = len(target & recovered)
    print(f"{name:8} image {len(image) / 1048576:6.1f} MiB | " + stderr.strip().splitlines()[-2].split(": ", 1)[1])
    print(f"{'':8} by origin {dict(sorted(by_origin.items()))}")
    print(f"{'':8} recovered {got}/{len(target)} {'reachable' if reachable is not None else 'live'} records"
          f" ({100.0 * got / max(1, len(target)):.2f}%), identical {identical}, partial {partial},"
          f" unresolved {unresolved}, no complete reference {unverifiable},"
          f" WRONG {wrong} {wrong_examples if wrong_examples else ''}")
    return wrong


def main():
    args = sys.argv[1:]
    keep = None
    if "--keep" in args:
        i = args.index("--keep")
        keep = args[i + 1]
        del args[i:i + 2]
    if not args:
        sys.exit(__doc__)
    path = args[0]
    tool = args[1] if len(args) > 1 else DEFAULT_TOOL

    data = open(path, "rb").read()
    chunks = chunks_of(data)
    ref, live = reference(tool, path)
    print(f"{os.path.basename(path)}: {len(chunks)} chunks, {len(live)} live records")

    wrong = 0
    with tempfile.TemporaryDirectory() as tmp:
        workdir = keep or tmp
        os.makedirs(workdir, exist_ok=True)
        # (name, scenario, extra evtxdump flags, counts toward the verdict).
        # The last run shows what the page rule prevents: a page-shuffled
        # image carved as if it were contiguous.
        runs = (("shifted", scenario_shifted, (), True),
                ("wiped", scenario_wiped, (), True),
                ("wiped --contiguous", scenario_wiped, ("--contiguous",), True),
                ("pages", scenario_pages, (), True),
                ("pages --contiguous (unsafe here, not counted)", scenario_pages, ("--contiguous",), False))
        for name, build, extra, counts in runs:
            if name.startswith("pages") and len(chunks) < 2:
                print(f"{name:8} skipped: needs two chunks, one to borrow templates from")
                continue
            image, donors, reachable = build(chunks, random.Random(20261210))
            w = evaluate(name, tool, image, donors, reachable, ref, live, workdir, extra)
            if counts:
                wrong += w
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
