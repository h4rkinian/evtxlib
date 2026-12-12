#!/usr/bin/env python3
"""Seed corpora for the fuzz targets added with carving, integrity checks,
.evt logs, PE resources and registry hives.

  fuzz/corpus/carve      chunks, alone and inside junk, some with the header
                         wiped, some page-shuffled -- from fuzz/corpus/chunk
  fuzz/corpus/integrity  whole files -- from fuzz/corpus/file
  fuzz/corpus/evt        legacy logs from tests/make_evt.py, plain and wrapped
  fuzz/corpus/pe         this machine's small MUI satellites (Windows), which
                         carry message tables and MUI resources
  fuzz/corpus/registry   minimal hives built here: lf/lh/li/ri lists, inline,
                         single-cell and big-data values

Run make_fuzz_corpus.py first for the chunk and file corpora.

usage: make_extra_corpus.py [--out DIR]
"""
import argparse
import os
import random
import shutil
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tests"))
import make_evt  # noqa: E402


def carve_and_integrity(out: Path) -> None:
    rng = random.Random(1)
    chunks = sorted((out / "chunk").glob("*"))[:40]
    files = sorted((out / "file").glob("*"))[:40]
    carve = out / "carve"
    carve.mkdir(parents=True, exist_ok=True)
    for i, c in enumerate(chunks):
        data = c.read_bytes()
        (carve / f"seed-chunk-{i:02d}").write_bytes(data)
        if i % 3 == 0:  # inside junk, unaligned
            (carve / f"seed-junk-{i:02d}").write_bytes(rng.randbytes(777) + data + rng.randbytes(333))
        if i % 3 == 1:  # header wiped: orphans only
            (carve / f"seed-wiped-{i:02d}").write_bytes(bytes(512) + data[512:])
        if i % 3 == 2:  # pages shuffled
            pages = [data[p:p + 4096] for p in range(0, len(data), 4096)]
            rng.shuffle(pages)
            (carve / f"seed-pages-{i:02d}").write_bytes(b"".join(pages))
    integrity = out / "integrity"
    integrity.mkdir(parents=True, exist_ok=True)
    for i, f in enumerate(files):
        shutil.copyfile(f, integrity / f"seed-file-{i:02d}")
    print(f"carve: {len(list(carve.iterdir()))} seeds, integrity: {len(list(integrity.iterdir()))}")


def evt(out: Path) -> None:
    d = out / "evt"
    d.mkdir(parents=True, exist_ok=True)
    configs = [(5, 1, False, 0), (40, 2, False, 0), (120, 3, True, 16384), (300, 4, True, 32768), (60, 5, True, 8192)]
    for i, (n, seed, wrap, size) in enumerate(configs):
        (d / f"seed-evt-{i}").write_bytes(make_evt.build(n, seed, wrap, size))
    print(f"evt: {len(configs)} seeds")


def pe(out: Path) -> None:
    d = out / "pe"
    d.mkdir(parents=True, exist_ok=True)
    root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    taken = 0
    # The languages installed here, English first.
    langs = sorted({p.parent.name for p in root.glob("??-??/*.mui")}, key=lambda lang: (lang != "en-US", lang))
    for lang in langs:
        folder = root / lang
        for f in sorted(folder.glob("*.mui")):
            if taken >= 40:
                break
            try:
                if 1024 < f.stat().st_size <= 65536:
                    shutil.copyfile(f, d / f"seed-{lang}-{f.name}")
                    taken += 1
            except OSError:
                pass
    print(f"pe: {taken} seeds" + ("" if taken else " (no MUI files found: not on Windows?)"))


# -- registry: a hive built cell by cell -------------------------------------

def hive(subkeys: int, list_kind: bytes, big: bool) -> bytes:
    bins = bytearray(32)

    def cell(content: bytes) -> int:
        at = len(bins)
        size = (len(content) + 4 + 7) & ~7
        bins.extend(struct.pack("<i", -size))
        bins.extend(content)
        bins.extend(bytes(at + size - len(bins)))
        return at

    def nk(name: bytes, flags: int, nsub: int, sub_list: int, nval: int, val_list: int) -> bytes:
        k = bytearray(b"nk" + struct.pack("<H", flags) + bytes(72))
        struct.pack_into("<I", k, 20, nsub)
        struct.pack_into("<I", k, 28, sub_list)
        struct.pack_into("<I", k, 32, 0xFFFFFFFF)
        struct.pack_into("<I", k, 36, nval)
        struct.pack_into("<I", k, 40, val_list)
        struct.pack_into("<I", k, 44, 0xFFFFFFFF)
        struct.pack_into("<I", k, 48, 0xFFFFFFFF)
        struct.pack_into("<H", k, 72, len(name))
        return bytes(k) + name

    def vk(name: bytes, size: int, data: int, typ: int) -> bytes:
        return b"vk" + struct.pack("<HIIIHH", len(name), size, data, typ, 1, 0) + name

    children = [cell(nk(b"k%04d" % i, 0x20, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF)) for i in range(subkeys)]
    if list_kind == b"ri":
        half = len(children) // 2
        parts = []
        for part in (children[:half], children[half:]):
            parts.append(cell(b"lh" + struct.pack("<H", len(part)) + b"".join(struct.pack("<II", c, 0) for c in part)))
        sub_list = cell(b"ri" + struct.pack("<H", 2) + b"".join(struct.pack("<I", p) for p in parts))
    elif list_kind == b"li":
        sub_list = cell(b"li" + struct.pack("<H", len(children)) + b"".join(struct.pack("<I", c) for c in children))
    else:
        sub_list = cell(list_kind + struct.pack("<H", len(children)) +
                        b"".join(struct.pack("<II", c, 0) for c in children))
    text = "hello".encode("utf-16-le") + b"\0\0"
    values = [cell(vk(b"Text", len(text), cell(text), 1)), cell(vk(b"Number", 0x80000004, 0x1234, 4))]
    if big:
        blob = bytes(i & 0xFF for i in range(40000))
        segs = [cell(blob[o:o + 16344]) for o in range(0, len(blob), 16344)]
        seg_list = cell(b"".join(struct.pack("<I", s) for s in segs))
        db = cell(b"db" + struct.pack("<HI", len(segs), seg_list))
        values.append(cell(vk(b"Big", len(blob), db, 3)))
    val_list = cell(b"".join(struct.pack("<I", v) for v in values))
    root = cell(nk(b"ROOT", 0x2C, len(children), sub_list, len(values), val_list))
    while len(bins) % 4096:
        bins.append(0)
    bins[0:4] = b"hbin"
    struct.pack_into("<I", bins, 8, len(bins))
    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<IIIIIIIII", base, 4, 1, 1, 0, 0, 1, 5, 0, 1, root)
    struct.pack_into("<I", base, 40, len(bins))
    return bytes(base) + bytes(bins)


def registry(out: Path) -> None:
    d = out / "registry"
    d.mkdir(parents=True, exist_ok=True)
    seeds = {"lf": hive(3, b"lf", False), "lh": hive(20, b"lh", True), "li": hive(5, b"li", False),
             "ri": hive(40, b"ri", True)}
    for name, data in seeds.items():
        (d / f"seed-{name}").write_bytes(data)
    print(f"registry: {len(seeds)} seeds")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE.parent / "fuzz" / "corpus"))
    out = Path(ap.parse_args().out)
    carve_and_integrity(out)
    evt(out)
    pe(out)
    registry(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
