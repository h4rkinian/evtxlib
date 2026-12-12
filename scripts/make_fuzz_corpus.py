#!/usr/bin/env python3
"""Build libFuzzer seed corpora from real logs.

Two corpora, one per target:
  fuzz/corpus/chunk - each written 64 KiB chunk, as its own file
  fuzz/corpus/file  - minimal single-chunk EVTX images (header + one chunk)

Real chunks are what make this worth doing: the fuzzer starts from valid
template definitions, name tables and record chains instead of having to
invent them, so its mutations land on parsing logic rather than on the
signature checks.

usage: make_fuzz_corpus.py [--samples DIR] [--out DIR] [--max-per-file N]
"""
import argparse
import sys
from pathlib import Path

HEADER = 4096
CHUNK = 65536
CHUNK_SIG = b"ElfChnk\x00"


def main() -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=str(here.parent / "tests" / "samples"))
    ap.add_argument("--out", default=str(here.parent / "fuzz" / "corpus"))
    ap.add_argument("--max-per-file", type=int, default=12)
    args = ap.parse_args()

    chunk_dir = Path(args.out) / "chunk"
    file_dir = Path(args.out) / "file"
    chunk_dir.mkdir(parents=True, exist_ok=True)
    file_dir.mkdir(parents=True, exist_ok=True)

    written = skipped = 0
    for path in sorted(Path(args.samples).glob("*.evtx")):
        data = path.read_bytes()
        if len(data) < HEADER + CHUNK:
            continue

        available = (len(data) - HEADER) // CHUNK
        kept = 0
        for i in range(available):
            if kept >= args.max_per_file:
                break
            off = HEADER + i * CHUNK
            chunk = data[off:off + CHUNK]
            # An unwritten chunk is all zeroes and teaches the fuzzer nothing.
            if not chunk.startswith(CHUNK_SIG):
                skipped += 1
                continue

            stem = "".join(c if c.isalnum() else "_" for c in f"{path.stem}_{i}")
            (chunk_dir / f"{stem}.bin").write_bytes(chunk)
            (file_dir / f"{stem}.evtx").write_bytes(data[:HEADER] + chunk)
            kept += 1
            written += 1

    print(f"seeds written : {written} chunk + {written} file")
    print(f"chunks skipped: {skipped} (unwritten)")
    print(f"  {chunk_dir}")
    print(f"  {file_dir}")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
