"""Shrink Gigahorse work directories once results are written, so runs do not fill the storage quota.

Per contract, only the files the analysis and the experiments read are kept: the DelegaVet export
(DV_*), the selectors (PublicFunction.csv) and the TAC tables used by the BLOCK audit. Decompiler
internals (Analytics_*, intermediate facts) are removed. The decompile cache (ghcache) is kept, so
a later run with --rerun_clients needs no decompilation.

    python -m pipeline.prune_work runs/chain_10/shard_0/work [more dirs ...]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

KEEP_PREFIX = ("DV_",)
KEEP = {"PublicFunction.csv", "TAC_Def.csv", "TAC_Op.csv", "TAC_Use.csv", "TAC_Variable_Value.csv",
        "TAC_Block.csv", "bytecode.hex"}


def prune(work: Path) -> tuple[int, int]:
    files = freed = 0
    for out in work.glob("*/out"):
        if not out.is_dir() or out.parent.name == "ghcache":
            continue
        for f in out.iterdir():
            if f.is_file() and not (f.name.startswith(KEEP_PREFIX) or f.name in KEEP):
                freed += f.stat().st_size
                f.unlink()
                files += 1
    return files, freed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("work", type=Path, nargs="+")
    args = ap.parse_args(argv)
    for w in args.work:
        if not w.is_dir():
            print(f"skip {w}: not a directory", file=sys.stderr)
            continue
        n, b = prune(w)
        print(f"{w}: removed {n} files, {b / 2**20:.1f} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
