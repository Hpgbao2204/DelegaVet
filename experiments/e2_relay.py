"""E2 on the codes that the frame-based ablation makes permissive (M6): can a third party reach the
effect through a self-call relay on a real delegate?

For each code whose RQ3 verdict without the self context is more permissive than with it, the driver
loads the program from the chain run, names the relay functions (public selectors of blocks that call
A) and the effect functions whose effects are unauthorized only in the self context, and runs
experiments.e2_confirm.run_one with relay-shaped guided calls (relay(payload = effect call)) before the
random calls. A code is confirmed when a third-party call makes A perform an effect.

    python -m experiments.e2_relay --chain 10 --run runs/chain_10 --hex-dir data/chains/10/code/hex \
        --out runs/review/m6/e2_relay_10.jsonl
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import replace
from pathlib import Path

from experiments.e2_confirm import Anvil, run_one
from experiments.e2_real import bytecode_selectors, constant_addresses

ORDER = {"allow": 0, "undecided": 1, "block": 2}


def targets(run: Path) -> list[str]:
    v: dict[str, dict[str, str]] = {}
    for r in csv.DictReader((run / "rq3" / "verdicts.csv").open()):
        v.setdefault(r["code"], {})[r["variant"]] = r["verdict"]
    return sorted(n for n, d in v.items() if d.get("no self context") in ORDER and d.get("full") in ORDER
                  and ORDER[d["no self context"]] < ORDER[d["full"]])


def plan_for(run: Path, name: str, consts: frozenset[str]) -> dict:
    from delegavet.analysis import analyze_code
    from delegavet.facts import SELF
    from delegavet.options import FULL
    from pipeline.run_batch import resolve

    work = next((s / "work" for s in sorted(run.glob("shard_*")) if (s / "work" / name).exists()), None)
    if work is None:
        return {}
    p, _ = resolve(work, name, {})
    full = analyze_code(p, contract_constants=consts)
    frame = analyze_code(p, opts=replace(FULL, self_context=False), contract_constants=consts)
    only_self = {n for n, k in full.unauthorized if k == SELF} - {n for n, _ in frame.unauthorized}
    effect_nodes = only_self or {n for n, k in full.unauthorized if k == SELF}
    sel = lambda ns: sorted({s for n in ns for s in p.block_selectors.get(n, ())})  # noqa: E731
    relays = sel(n for n, node in p.nodes.items() if node.selfcall)
    return {"effect_selectors": sel(effect_nodes), "relay_selectors": relays, "writer_selectors": [],
            "keys": [], "computed_write": False}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--calls", type=int, default=2000)
    ap.add_argument("--entrypoints", type=Path, default=None)
    ap.add_argument("--rpc-cache", default=None)
    ap.add_argument("--anvil", default="anvil")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)
    recs = {json.loads(l)["name"]: json.loads(l) for l in (args.run / "results.jsonl").read_text().splitlines() if l.strip()}
    names = targets(args.run)
    codes = {n: (args.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n in names}
    consts = {n: constant_addresses(c) for n, c in codes.items()}
    from collect.rpc import RpcClient
    rpc = RpcClient.from_env(args.chain, cache_path=args.rpc_cache)
    addrs = sorted({a for v in consts.values() for a in v})
    code_at = {a: c.removeprefix("0x") for a, c in zip(addrs, rpc.call_many("eth_getCode", [[a, "latest"] for a in addrs]))
               if c and c != "0x" and not c.startswith("0xef0100")}
    eps = {p.stem.lower(): p.read_text().strip() for p in args.entrypoints.glob("0x*.hex")} if args.entrypoints else {}
    anvil = Anvil(args.anvil)
    try:
        with args.out.open("w") as fh:
            for n in names:
                tc = frozenset(k for k, has in (recs[n].get("constant_callers") or {}).items() if has)
                plan = plan_for(args.run, n, tc)
                libs = {a: code_at[a] for a in consts[n] if a in code_at}
                eoas = [a for a in consts[n] if a not in code_at and a.lower() not in eps and int(a, 16) > 0xffff]
                o = run_one(anvil, n, "block", codes[n], bytecode_selectors(codes[n]), args.calls,
                            random.Random(f"{args.seed}:{n}"), libs, eps, [plan] if plan else None, callers=eoas[:8])
                fh.write(json.dumps({**o.__dict__, "chain": args.chain, "full": recs[n]["verdict"],
                                     "relays": len(plan.get("relay_selectors", [])),
                                     "effect_selectors": len(plan.get("effect_selectors", []))}) + "\n")
                fh.flush()
                print(f"{n[:24]} effect={'yes' if o.effects else 'no '} mode={o.mode} {o.seconds}s", flush=True)
    finally:
        anvil.close()


if __name__ == "__main__":
    main()
