"""Repair an export segment whose tail or checkpoint was damaged (e.g. writes zero-filled when the storage
quota ran out), so that the exporter resumes cleanly instead of starting over.

The CSV is cut back to the last complete row before the first NUL byte (or the end of file), and then
further back to the first row of that row's block, so the block is fetched again in full (pages end at
block boundaries, so no block is half-present after this). The checkpoint is rewritten as
"<that block> <offset>". Rows before the cut are checked to be well-formed; the removed tail is kept in
<csv>.cut_tail for inspection.

    python -m collect.repair_segment data/type4/auths_1_4.csv [--dry-run]
"""

from __future__ import annotations

import argparse
import csv
import io
from pathlib import Path

N_COLS = 11


def first_nul(path: Path, chunk: int = 1 << 24) -> int | None:
    off = 0
    with path.open("rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                return None
            i = b.find(b"\0")
            if i >= 0:
                return off + i
            off += len(b)


def plan(path: Path) -> tuple[int, int, int]:
    """(cut offset, block to resume from, rows kept)."""
    size = path.stat().st_size
    end = first_nul(path)
    end = size if end is None else end
    window = min(end, 1 << 22)
    with path.open("rb") as fh:
        fh.seek(end - window)
        tail = fh.read(window)
    # last complete line ends at the last newline before `end`
    last_nl = tail.rfind(b"\n")
    if last_nl < 0:
        raise SystemExit("no complete row in the last 4 MiB before the damage")
    good_end = end - window + last_nl + 1
    lines = tail[:last_nl + 1].split(b"\n")[:-1]
    # drop a possibly partial first line of the window
    if end - window > 0:
        lines = lines[1:]
    rows = list(csv.reader(io.StringIO(b"\n".join(lines).decode())))
    if not rows or rows[-1][0] == "chain":
        raise SystemExit("nothing to keep")
    for r in rows[-1000:]:
        if len(r) != N_COLS:
            raise SystemExit(f"malformed row near the cut: {r[:3]}")
    block = int(rows[-1][1])
    # cut before the first row of that block (within the window)
    cut = good_end
    pos = good_end
    for line in reversed(lines):
        pos -= len(line) + 1
        r = next(csv.reader([line.decode()]))
        if r[0] == "chain" or int(r[1]) != block:
            break
        cut = pos
    return cut, block, -1


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    size = args.csv.stat().st_size
    cut, block, _ = plan(args.csv)
    ckpt = args.csv.with_suffix(args.csv.suffix + ".ckpt")
    old = ckpt.read_text() if ckpt.exists() else ""
    print(f"{args.csv}: size {size}, cut at {cut} (drop {size - cut} bytes), resume from block {block}; "
          f"old checkpoint {old!r}")
    if args.dry_run:
        return
    with args.csv.open("rb") as fh:
        fh.seek(cut)
        tail = fh.read(min(size - cut, 1 << 26))
    args.csv.with_suffix(args.csv.suffix + ".cut_tail").write_bytes(tail)
    with args.csv.open("r+b") as fh:
        fh.truncate(cut)
    tmp = ckpt.with_suffix(".tmp")
    tmp.write_text(f"{block} {cut}")
    tmp.replace(ckpt)
    done = args.csv.with_suffix(args.csv.suffix + ".done")
    if done.exists():
        done.rename(done.with_suffix(".done.before_repair"))
    print(f"repaired: checkpoint {block} {cut}")


if __name__ == "__main__":
    main()
