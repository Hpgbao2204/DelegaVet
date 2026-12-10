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
from delegavet.atoms import normalize_const
from delegavet.gigahorse import load_program, mark_unresolved, merge_library

CLIENT = Path(__file__).resolve().parent.parent / "datalog" / "delegavet.dl"
_commit_file = Path(__file__).resolve().parent.parent / "COMMIT"
COMMIT = _commit_file.read_text().strip() if _commit_file.exists() else "unknown"


def run_gigahorse(gdir: Path, hex_files: list[Path], work: Path, jobs: int, timeout: int, extra: list[str]) -> None:
    import hashlib
    import os

    # Concurrent jobs share the Gigahorse checkout. The client is written under a content-addressed name
    # (atomic rename), and each job uses a private cache seeded from the shared one: Gigahorse copies the
    # compiled binary next to the cache entry, which fails with "text file busy" while another job runs it.
    digest = hashlib.md5(CLIENT.read_bytes()).hexdigest()[:12]
    client = gdir / "clients" / f"delegavet_{digest}.dl"
    if not client.exists():
        tmp = client.with_suffix(f".tmp{os.getpid()}")
        shutil.copy(CLIENT, tmp)
        os.replace(tmp, client)
    shared = gdir / "cache"
    private = work / "ghcache"
    private.mkdir(parents=True, exist_ok=True)
    for f in shared.glob("*"):
        if f.is_file() and not f.name.endswith("_compiled") and not (private / f.name).exists():
            shutil.copy2(f, private / f.name)
    extra = ["--cache_dir", str(private), *extra]
    if "-M" not in extra:
        # Souffle 2.5 turns an empty macro list into a bare "-D", which the preprocessor rejects.
        extra = ["-M", "DELEGAVET=1", *extra]
    cmd = [
        "uv", "run", "--project", str(gdir), str(gdir / "gigahorse.py"),
        "-j", str(jobs), "-T", str(timeout), "-w", str(work), "-r", str(work / "results.json"),
        "-C", str(client), *extra, *map(str, hex_files),
    ]
    print(" ".join(cmd), flush=True)
    subprocess.run(cmd, check=False, cwd=gdir)
    for f in private.glob("*"):  # share newly compiled programs (content-addressed by Gigahorse)
        if f.is_file() and not f.name.endswith("_compiled") and not (shared / f.name).exists():
            tmp = shared / f".{f.name}.tmp{os.getpid()}"
            shutil.copy2(f, tmp)
            os.replace(tmp, shared / f.name)


def resolve(work: Path, name: str, addresses: dict[str, str], seen: frozenset[str] = frozenset(),
            call_strings: bool = True):
    """Program P of a contract: its code plus, transitively, the code of constant delegate-call targets."""
    program, dcalls = load_program(work / name / "out", code_hash=name, call_strings=call_strings)
    resolved = []
    variant = name[name.rfind("_v"):] if "_v" in name else ""
    for target, blocks in sorted(dcalls.items()):
        lib = addresses.get(target)
        if lib is not None and (work / f"{lib}{variant}").exists():
            lib = f"{lib}{variant}"
        if lib is None or lib in seen or lib == name:
            mark_unresolved(program, blocks)
            continue
        lib_program, lib_resolved = resolve(work, lib, addresses, seen | {name}, call_strings)
        merge_library(program, lib_program, lib, blocks)
        resolved += [lib, *lib_resolved]
    return program, resolved


_CODE_CACHE: dict[tuple[int, str], bool] = {}


def contract_constants(chain: int | None, consts: set[str], cache_path: str | None = None) -> frozenset[str]:
    """Which guard constants have code on the chain (T_c). Without a chain, none (conservative: block)."""
    if chain is None or not consts:
        return frozenset()
    from collect.rpc import RpcClient

    consts = {k for k in consts if len(k) == 42}  # only 20-byte constants can be callers with code
    todo = sorted(k for k in consts if (chain, k) not in _CODE_CACHE)
    if todo:
        rpc = RpcClient.from_env(chain, cache_path=cache_path)
        for k, code in zip(todo, rpc.get_code(todo)):
            _CODE_CACHE[(chain, k)] = bool(code) and code not in ("0x", "0x0")
    return frozenset(k for k in consts if _CODE_CACHE[(chain, k)])


def analyse(work: Path, name: str, addresses: dict[str, str] | None = None, chain: int | None = None,
            cache_path: str | None = None) -> dict:
    rec: dict = {"name": name, "commit": COMMIT}
    t0 = time.perf_counter()
    try:
        program, libs = resolve(work, name, addresses or {})
    except Exception as exc:  # missing or incomplete graph
        rec.update(verdict=str(Verdict.UNDECIDED), reasons=[f"no graph: {exc}"], top=True)
        return rec
    from delegavet.analysis import constant_callers

    consts = constant_callers(program)
    tc = contract_constants(chain, consts, cache_path)
    if consts:
        rec["constant_callers"] = {k: (k in tc) for k in sorted(consts)}
    res = analyze_code(program, contract_constants=tc)
    # verdict uses path classes (the method); verdict_intersection is the "no path classes" ablation.
    from dataclasses import replace as _replace

    from delegavet.options import FULL as _FULL

    ri = analyze_code(program, opts=_replace(_FULL, path_sets=False), contract_constants=tc)
    rec["verdict_intersection"] = str(ri.verdict)
    rec["verdict_paths"] = str(res.verdict)
    if res.unauthorized:
        from delegavet.witness import plans

        rec["witness"] = plans(res)[:20]
    if program.proxy_slots:
        # Both modes, so that either choice needs no rerun: without a resolver the verdict above stands
        # (undecided); with one, the code-level part is the proxy with its slot in the closure, here with
        # the slot unset. The implementation itself is resolved per account in the context stage.
        from delegavet.proxy import resolved_program

        r2 = analyze_code(resolved_program(program, {loc: None for loc in program.proxy_slots}))
        rec["proxy"] = {
            "slots": sorted(program.proxy_slots),
            "verdict_resolved_unset": str(r2.verdict),
            "upgrade_owner_bound": all(loc in r2.owner_locations for loc in program.proxy_slots),
            "reasons_resolved": r2.reasons,
        }
    rec.update(
        verdict=str(res.verdict),
        reasons=res.reasons,
        blocks=len(program.nodes),
        context_sensitive=program.context_sensitive,
        cs_fallback=program.cs_fallback,
        cs_shared=program.cs_shared,
        effects=len(res.effects),
        unauthorized=len(res.unauthorized),
        owner_locations=sorted(res.owner_locations),
        key_locations=sorted(res.key_locations),
        libraries=libs,
        storage_selected=program.storage_selected,
        top=any(n.top for n in program.nodes.values()),
        analysis_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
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
    ap.add_argument("--chain", type=int, default=None, help="chain id: read code of guard constants (T_c)")
    ap.add_argument("--rpc-cache", default=None)
    args, extra = ap.parse_known_args(argv)
    work = args.work or args.out.with_suffix(".work")
    work.mkdir(parents=True, exist_ok=True)
    hex_files = sorted(p for p in args.hex_dir.iterdir() if p.suffix == ".hex")
    if not args.skip_decompile:
        run_gigahorse(args.gigahorse.resolve(), hex_files, work.resolve(), args.jobs, args.timeout, extra)
    # Optional map from deployed address to hex-file stem, used to resolve constant delegate calls.
    addr_file = args.hex_dir / "addresses.json"
    addresses = {normalize_const(k): v for k, v in json.loads(addr_file.read_text()).items()} if addr_file.exists() else {}
    # A contract whose client failed keeps the outputs of an earlier run in its work directory: never
    # read them. Such a contract is undecided, and a batch in which many clients fail is an error.
    failed = client_errors(work)
    counts: dict[str, int] = {}
    with args.out.open("w") as fh:
        for h in hex_files:
            if h.stem in failed:
                rec = {"name": h.stem, "commit": COMMIT, "verdict": str(Verdict.UNDECIDED),
                       "reasons": [f"client error: {failed[h.stem]}"], "top": True}
            else:
                rec = analyse(work, h.stem, addresses, args.chain, args.rpc_cache)
            counts[rec["verdict"]] = counts.get(rec["verdict"], 0) + 1
            fh.write(json.dumps(rec) + "\n")
    print(json.dumps({"contracts": len(hex_files), "client_errors": len(failed), **counts}), flush=True)
    if hex_files and len(failed) > 0.05 * len(hex_files):
        print(f"client failed on {len(failed)} of {len(hex_files)} contracts", file=sys.stderr)
        return 1
    return 0


def client_errors(work: Path) -> dict[str, str]:
    """Contracts for which Gigahorse reports an error of the client (from its results.json)."""
    path = work / "results.json"
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    for row in json.loads(path.read_text()):
        name, errors = Path(row[0]).stem, row[2] if len(row) > 2 else []
        bad = [e for e in errors if "CLIENT" in str(e).upper()]
        if bad:
            out[name] = ",".join(map(str, bad))
    return out


if __name__ == "__main__":
    sys.exit(main())
