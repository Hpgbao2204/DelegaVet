"""E2 on real delegate code (RQ2): every ALLOW code of a chain and a stratified sample of BLOCK codes.

ALLOW codes are driven with witness-free random third-party calls (``--calls``, default 20k) and count
as *refuted* if any call makes the account perform an effect. BLOCK codes are sampled per audit bucket
(``audit.csv`` from ``experiments.audit_block``) with proportional allocation and at least
``--min-per-bucket`` per bucket, and count as *confirmed* if the guided witness or random calls make
the account perform an effect.

Chain runs keep no per-contract Gigahorse output, so selectors are read from the dispatcher in the
bytecode (PUSH4 c followed by EQ). Contracts that the code names as constants (PUSH20, e.g. libraries,
tokens, entry points) get the code they have on the chain now (``eth_getCode`` at latest, cached), so
delegate calls into libraries execute; their storage is not copied.

    python -m experiments.e2_real --chain 10 --results runs/chain_10/results.jsonl \
        --audit runs/chain_10/audit.csv --hex-dir data/chains/10/code/hex --out runs/chain_10/e2_real
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from experiments.e2_confirm import Anvil, run_one

EQ, PUSH1, PUSH32 = 0x14, 0x60, 0x7F


def _ops(code: bytes):
    i = 0
    while i < len(code):
        op = code[i]
        n = op - PUSH1 + 1 if PUSH1 <= op <= PUSH32 else 0
        yield i, op, code[i + 1:i + 1 + n]
        i += 1 + n


def bytecode_selectors(code_hex: str) -> list[str]:
    """Selectors compared in the dispatcher: PUSH4 c followed (within two ops, e.g. a DUP) by EQ."""
    ops = list(_ops(bytes.fromhex(code_hex)))
    sels = set()
    for j, (_, op, arg) in enumerate(ops):
        if op == 0x63 and len(arg) == 4 and any(o == EQ for _, o, _ in ops[j + 1:j + 3]):
            sels.add("0x" + arg.hex())
    return sorted(sels - {"0x00000000", "0xffffffff"})


def constant_addresses(code_hex: str, limit: int = 32) -> list[str]:
    """Addresses pushed as constants (PUSH20, or shorter pushes of 16..19 bytes as solc emits them)."""
    out: list[str] = []
    for _, op, arg in _ops(bytes.fromhex(code_hex)):
        if 16 <= len(arg) <= 20 and op != PUSH32:
            v = int.from_bytes(arg, "big")
            if v >> 120 and v < 1 << 160:  # at least 16 significant bytes: an address, not a mask/number
                a = f"0x{v:040x}"
                if a not in out:
                    out.append(a)
    return out[:limit]


def sample_blocks(audit: Path, block_names: set[str], n: int, min_per: int, rng: random.Random) -> dict[str, str]:
    """name -> audit bucket, proportional to bucket sizes with at least min_per per bucket."""
    bucket: dict[str, list[str]] = defaultdict(list)
    for r in csv.DictReader(audit.open()):
        if r["code"] in block_names:
            bucket[r["class"]].append(r["code"])
    total = sum(len(v) for v in bucket.values()) or 1
    chosen: dict[str, str] = {}
    for b, names in sorted(bucket.items()):
        k = min(len(names), max(min_per, round(n * len(names) / total)))
        for name in rng.sample(sorted(names), k):
            chosen[name] = b
    return chosen


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--audit", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True, help="output directory")
    ap.add_argument("--calls", type=int, default=20000, help="random calls per ALLOW code")
    ap.add_argument("--block-calls", type=int, default=2000, help="random calls per BLOCK code after the guided ones")
    ap.add_argument("--block-sample", type=int, default=100)
    ap.add_argument("--min-per-bucket", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--entrypoints", type=Path, default=None)
    ap.add_argument("--rpc-cache", default=None, help="SQLite cache for eth_getCode of constant addresses")
    ap.add_argument("--no-constants", action="store_true", help="do not load code of constant addresses")
    ap.add_argument("--anvil", default="anvil")
    ap.add_argument("--no-impersonation", action="store_true", help="only the attacker account sends calls")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1, help="split the selection over array tasks")
    ap.add_argument("--summarize", action="store_true", help="only merge the shard outputs into summary.json")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    if args.summarize:
        summarize(args)
        return

    recs = {}
    for line in args.results.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            recs[r["name"]] = r
    rng = random.Random(args.seed)
    allow = sorted(n for n, r in recs.items() if r["verdict"] == "allow")
    blocks = sample_blocks(args.audit, {n for n, r in recs.items() if r["verdict"] == "block"},
                           args.block_sample, args.min_per_bucket, rng)
    todo = [(n, "allow", "-") for n in allow] + [(n, "block", b) for n, b in sorted(blocks.items())]
    todo = todo[args.shard::args.shards]

    codes = {n: (args.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n, _, _ in todo}
    consts = {n: constant_addresses(c) for n, c in codes.items()}
    code_at: dict[str, str] = {}
    if not args.no_constants:
        from collect.rpc import RpcClient
        rpc = RpcClient.from_env(args.chain, cache_path=args.rpc_cache)
        addrs = sorted({a for v in consts.values() for a in v})
        for a, c in zip(addrs, rpc.call_many("eth_getCode", [[a, "latest"] for a in addrs])):
            if c and c != "0x" and not c.startswith("0xef0100"):
                code_at[a] = c.removeprefix("0x")
    eps = {}
    if args.entrypoints and args.entrypoints.exists():
        eps = {p.stem.lower(): p.read_text().strip() for p in args.entrypoints.glob("0x*.hex")}

    anvil = Anvil(args.anvil)
    try:
        with (args.out / f"e2_real.{args.shard}.jsonl").open("w") as fh:
            for name, v, b in todo:
                libs = {a: code_at[a] for a in consts[name] if a in code_at}
                # constants without code are EOAs (e.g. an operator key): impersonate them as senders
                eoas = [a for a in consts[name] if a not in code_at and a.lower() not in eps
                        and int(a, 16) > 0xffff] if not args.no_impersonation else []
                o = run_one(anvil, name, v, codes[name], bytecode_selectors(codes[name]),
                            args.calls if v == "allow" else args.block_calls,
                            random.Random(f"{args.seed}:{name}"), libs, eps,
                            recs[name].get("witness") if v == "block" else None, callers=eoas[:8],
                            tokens=[a for a in consts[name] if a in code_at and a.lower() not in eps][:16])
                fh.write(json.dumps({**o.__dict__, "bucket": b, "constants_loaded": len(libs), "impersonated": len(eoas[:8]),
                                     "commit": recs[name].get("commit", "unknown")}) + "\n")
                fh.flush()
                print(f"{name[:24]} {v:6s} {b:16s} effect={'yes' if o.effects else 'no '} {o.seconds}s", flush=True)
    finally:
        anvil.close()
    if args.shards == 1:
        summarize(args)


def summarize(args) -> None:
    stats: dict[str, Counter] = defaultdict(Counter)
    commits = set()
    for f in sorted(args.out.glob("e2_real.*.jsonl")):
        for line in f.read_text().splitlines():
            if not line.strip():
                continue
            o = json.loads(line)
            key = f"{o['verdict']}:{o['bucket']}"
            stats[key]["tested"] += 1
            stats[key]["effect"] += bool(o["effects"])
            stats[key]["value_moved"] += bool(o.get("value_moved"))
            stats[key]["flagged_pc"] += bool(o.get("flagged_pc"))
            if o.get("mode"):
                stats[key][o["mode"]] += 1
            commits.add(o.get("commit", "unknown"))
    allow_s = stats.get("allow:-", Counter())
    blk = Counter()
    for k, c in stats.items():
        if k.startswith("block:"):
            blk.update(c)
    summary = {
        "chain": args.chain, "commits": sorted(commits),
        "allow_tested": allow_s["tested"], "allow_refuted": allow_s["effect"],
        "block_tested": blk["tested"], "block_confirmed": blk["effect"],
        "block_confirmed_guided": blk["guided"], "block_confirmed_random": blk["random"],
        "block_confirmed_value_moved": blk["value_moved"], "block_confirmed_at_flagged_block": blk["flagged_pc"],
        "by_bucket": {k.split(":", 1)[1]: {"tested": c["tested"], "confirmed": c["effect"],
                                           "value_moved": c["value_moved"], "flagged_pc": c["flagged_pc"]}
                      for k, c in sorted(stats.items()) if k.startswith("block:")},
        "calls_allow": args.calls, "calls_block": args.block_calls, "seed": args.seed,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))

if __name__ == "__main__":
    main()
