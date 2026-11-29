"""Remove zero-filled holes from a finished export segment and list the block ranges to fetch again.

When the storage quota ran out mid-export, a run of NUL bytes replaced the rows of some pages, while the
exporter kept going and wrote later pages normally. For each hole, the rows of the block just before it
(B1) and just after it (B2) are dropped too (they may be partial), and the range [B1, B2 + 1) is written
to <csv>.gaps for a gap export (collect.hypersync_type4 --from-block B1 --to-block B2+1). The rest of the
file is kept byte-for-byte; the original is kept as <csv>.with_holes until the gap rows are in place.

    python -m collect.excise_holes data/type4/auths_1_5.csv [--dry-run]
"""

from __future__ import annotations

import argparse
from pathlib import Path


def _block(line: bytes) -> int | None:
    parts = line.split(b",", 2)
    try:
        return int(parts[1])
    except (IndexError, ValueError):
        return None


def scan(path: Path) -> tuple[list[tuple[int, int]], int]:
    """Gaps [(B1, B2 + 1)] and the number of rows to keep."""
    gaps, kept = [], 0
    prev_block, in_hole, pending_b1 = None, False, None
    with path.open("rb") as fh:
        header = fh.readline()
        for line in fh:
            if b"\0" in line:
                if not in_hole:
                    in_hole, pending_b1 = True, prev_block
                continue
            b = _block(line)
            if in_hole:
                if b is None:
                    continue  # partial row right after the hole
                gaps.append((pending_b1 if pending_b1 is not None else b, b + 1))
                in_hole = False
                prev_block = b
                continue
            if b is not None:
                prev_block = b
                kept += 1
    if in_hole:  # hole at the very end: fetch from the last good block on
        gaps.append((pending_b1, None))
    return gaps, kept


def rewrite(path: Path, gaps: list[tuple[int, int | None]]) -> int:
    def dropped(b: int) -> bool:
        return any(lo <= b and (hi is None or b < hi) for lo, hi in gaps)

    tmp = path.with_suffix(path.suffix + ".tmp")
    n = 0
    with path.open("rb") as src, tmp.open("wb") as dst:
        dst.write(src.readline())
        for line in src:
            if b"\0" in line:
                continue
            b = _block(line)
            if b is None or dropped(b):
                continue
            dst.write(line)
            n += 1
    path.rename(path.with_suffix(path.suffix + ".with_holes"))
    tmp.rename(path)
    return n


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    gaps, kept = scan(args.csv)
    print(f"{args.csv}: {len(gaps)} hole(s), gaps {gaps}, about {kept} rows outside holes")
    if args.dry_run or not gaps:
        return
    n = rewrite(args.csv, gaps)
    args.csv.with_suffix(args.csv.suffix + ".gaps").write_text(
        "".join(f"{lo} {'' if hi is None else hi}\n" for lo, hi in gaps))
    print(f"kept {n} rows; gaps written to {args.csv}.gaps")


if __name__ == "__main__":
    main()
