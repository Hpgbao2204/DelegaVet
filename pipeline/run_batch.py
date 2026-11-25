"""Decompile a directory of runtime bytecode files with Gigahorse + the DelegaVet client and analyse each.

Writes one JSON line per contract to --out. A contract that fails to decompile or times out gets
verdict ``undecided`` with the reason, as the paper prescribes for a missing graph.

    python -m pipeline.run_batch --hex-dir HEX --out results.jsonl --jobs 16 --timeout 120
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from delegavet.analysis import Verdict, analyze_code
from delegavet.gigahorse import load_program

CLIENT = Path(__file__).resolve().parent.parent / "datalog" / "delegavet.dl"


def run_gigahorse(gdir: Path, hex_files: list[Path], work: Path, jobs: int, timeout: int, extra: list[str]) -> None:
    shutil.copy(CLIENT, gdir / "clients" / "delegavet.dl")
    if "-M" not in extra:
        # Souffle 2.5 turns an empty macro list into a bare "-D", which the preprocessor rejects.
        extra = ["-M", "DELEGAVET=1", *extra]
    cmd = [
        "uv", "run", "--project", str(gdir), str(gdir / "gigahorse.py"),
        "-j", str(jobs), "-T", str(timeout), "-w", str(work), "-r", str(work / "results.json"),
        "-C", str(gdir / "clients" / "delegavet.dl"), *extra, *map(str, hex_files),
    ]
    print(" ".join(cmd), flush=True)
    subprocess.run(cmd, check=False, cwd=gdir)


def analyse(work: Path, name: str) -> dict:
    out = work / name / "out"
    rec: dict = {"name": name}
    t0 = time.perf_counter()
    try:
        program, dcalls = load_program(out, code_hash=name)
    except Exception as exc:  # missing or incomplete graph
        rec.update(verdict=str(Verdict.UNDECIDED), reasons=[f"no graph: {exc}"], top=True)
        return rec
    res = analyze_code(program)
    rec.update(
        verdict=str(res.verdict),
        reasons=res.reasons,
        blocks=len(program.nodes),
        effects=len(res.effects),
        unauthorized=len(res.unauthorized),
        owner_locations=sorted(res.owner_locations),
        key_locations=sorted(res.key_locations),
        delegatecall_constants=dcalls,
        storage_selected=program.storage_selected,
        top=any(n.top for n in program.nodes.values()),
        analysis_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
    if dcalls:  # resolution of constant delegate-call targets is done by the caller with merge_library
        rec["needs_resolution"] = True
    return rec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--work", type=Path, default=None)
    ap.add_argument("--gigahorse", type=Path, default=Path(os.environ.get("GIGAHORSE_DIR", "gigahorse")))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--skip-decompile", action="store_true")
    args, extra = ap.parse_known_args(argv)
    work = args.work or args.out.with_suffix(".work")
    work.mkdir(parents=True, exist_ok=True)
    hex_files = sorted(p for p in args.hex_dir.iterdir() if p.suffix == ".hex")
    if not args.skip_decompile:
        run_gigahorse(args.gigahorse.resolve(), hex_files, work.resolve(), args.jobs, args.timeout, extra)
    counts: dict[str, int] = {}
    with args.out.open("w") as fh:
        for h in hex_files:
            rec = analyse(work, h.stem)
            counts[rec["verdict"]] = counts.get(rec["verdict"], 0) + 1
            fh.write(json.dumps(rec) + "\n")
    print(json.dumps({"contracts": len(hex_files), **counts}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
