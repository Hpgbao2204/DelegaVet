"""Why did E2 not confirm a BLOCK verdict? Replay the guided witness calls with struct-log traces and
classify where each attempt stops.

For every unconfirmed BLOCK code of a chain run (e2_real output), and every plan of its witness, the
guided calldata (experiments.e2_confirm.guided_sequences) is sent from the attacker and from the code's
constant EOAs. Each transaction is traced; the attempt that gets furthest decides the class:

  reached_effect_reverted   the flagged effect opcode ran, but the frame or transaction reverted later
                            (a post-condition such as a required return value or balance)
  reached_block_no_effect   execution entered the flagged block but stopped before the effect opcode
  stopped_before            execution never entered the flagged block; the guard that stopped it is
                            characterised by the opcodes executed shortly before the REVERT/INVALID:
                              time (TIMESTAMP/NUMBER), signature (ecrecover precompile / SHA3 + CALLER-free
                              compare), external_state (CALL/STATICCALL before the revert, e.g. balanceOf),
                              storage (SLOAD), caller (CALLER/ORIGIN compare), calldata (CALLDATALOAD/SIZE
                              only: ABI shape or a magic value), other
  dispatcher_miss           the call never left the dispatcher (no function body reached): witness/calldata

Output: one JSON line per code with the class, the guard features and the selector tried; a summary with
counts per class and per audit bucket.

    python -m experiments.e2_triage --chain 10 --run runs/chain_10 --hex-dir data/chains/10/code/hex --out runs/chain_10/e2_triage
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter
from pathlib import Path

from experiments.e2_confirm import ACCOUNT, ATTACKER, DELEGATE, FUND, Anvil, flagged_pcs, guided_sequences, receipt
from experiments.e2_real import bytecode_selectors, constant_addresses

RANK = {"dispatcher_miss": 0, "stopped_before": 1, "reached_block_no_effect": 2, "reached_effect_reverted": 3}
EFFECT_OPS = {"CALL", "CALLCODE", "DELEGATECALL", "CREATE", "CREATE2", "SELFDESTRUCT"}


def guard_features(ops: list[str]) -> list[str]:
    tail = ops[-60:]
    f = []
    if {"TIMESTAMP", "NUMBER"} & set(tail):
        f.append("time")
    if "STATICCALL" in tail or "CALL" in tail:
        f.append("external_state")
    if "SLOAD" in tail:
        f.append("storage")
    if {"CALLER", "ORIGIN"} & set(tail):
        f.append("caller")
    if "KECCAK256" in tail or "SHA3" in tail:
        f.append("hash")
    if not f and {"CALLDATALOAD", "CALLDATASIZE", "CALLDATACOPY"} & set(tail):
        f.append("calldata")
    return f or ["other"]


def classify(logs: list[dict], flagged: set[int], entry_pcs: set[int]) -> tuple[str, list[str]]:
    depth1 = [s for s in logs if s["depth"] == 1]
    pcs = {s["pc"] for s in depth1}
    ops = [s["op"] for s in depth1]
    hit_effect = any(s["pc"] in flagged and s["op"] in EFFECT_OPS for s in depth1)
    if hit_effect:
        return "reached_effect_reverted", []
    if pcs & flagged:
        return "reached_block_no_effect", guard_features(ops)
    if len(pcs - entry_pcs) < 3:
        return "dispatcher_miss", []
    return "stopped_before", guard_features(ops)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--entrypoints", type=Path, default=None)
    ap.add_argument("--max-seqs", type=int, default=20, help="guided sequences per plan to trace")
    ap.add_argument("--anvil", default="anvil")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    recs = {json.loads(l)["name"]: json.loads(l) for l in (args.run / "results.jsonl").read_text().splitlines() if l.strip()}
    unconfirmed = []
    for f in sorted((args.run / "e2_real").glob("e2_real.*.jsonl")):
        for l in f.read_text().splitlines():
            o = json.loads(l)
            if o["verdict"] == "block" and not o["effects"]:
                unconfirmed.append((o["name"], o["bucket"]))
    eps = {}
    if args.entrypoints and args.entrypoints.exists():
        eps = {p.stem.lower(): p.read_text().strip() for p in args.entrypoints.glob("0x*.hex")}
    a = Anvil(args.anvil)
    counts, by_bucket = Counter(), Counter()
    try:
        with (args.out / "triage.jsonl").open("w") as fh:
            for name, bucket in unconfirmed:
                code = (args.hex_dir / f"{name}.hex").read_text().strip().removeprefix("0x")
                plans = recs[name].get("witness") or []
                flagged = flagged_pcs(code, plans)
                sels = bytecode_selectors(code) or ["0x00000000"]
                eoas = [x for x in constant_addresses(code) if x.lower() not in eps and int(x, 16) > 0xFFFF][:4]
                best = ("dispatcher_miss", [], None)
                snap = a.rpc("evm_snapshot")
                a.rpc("anvil_setCode", DELEGATE, "0x" + code)
                a.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
                a.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
                for k, v in eps.items():
                    a.rpc("anvil_setCode", k, "0x" + v)
                senders = [ATTACKER]
                for e in eoas:
                    a.rpc("anvil_impersonateAccount", e)
                    a.rpc("anvil_setBalance", e, hex(10**24))
                    senders.append(e)
                a.rpc("anvil_setBalance", ATTACKER, hex(10**24))
                # pcs of the dispatcher: what a call executes with an unknown selector
                tx0 = a.rpc("eth_sendTransaction", {"from": ATTACKER, "to": ACCOUNT, "data": "0xdeadbeef", "gas": hex(1_000_000)})
                receipt(a, tx0)
                entry = {s["pc"] for s in a.rpc("debug_traceTransaction", tx0, {"disableStorage": True, "disableMemory": True}).get("structLogs", []) if s["depth"] == 1}
                tried = 0
                for plan in plans[:4]:
                    for seq in guided_sequences(plan, sels)[:args.max_seqs]:
                        for snd in senders:
                            s2 = a.rpc("evm_snapshot")
                            for data in seq:
                                tx = a.rpc("eth_sendTransaction", {"from": snd, "to": ACCOUNT, "data": data, "gas": hex(5_000_000)})
                                receipt(a, tx)
                                tried += 1
                                logs = a.rpc("debug_traceTransaction", tx, {"disableStorage": True, "disableMemory": True}).get("structLogs", [])
                                cls, feats = classify(logs, flagged, entry)
                                if RANK[cls] > RANK[best[0]]:
                                    best = (cls, feats, data[:10])
                            a.rpc("evm_revert", s2)
                            if best[0] == "reached_effect_reverted":
                                break
                a.rpc("evm_revert", snap)
                row = {"name": name, "bucket": bucket, "class": best[0], "features": best[1], "selector": best[2],
                       "tried": tried, "effects": [p.get("effect") for p in plans][:3]}
                counts[best[0]] += 1
                by_bucket[(bucket, best[0])] += 1
                fh.write(json.dumps(row) + "\n")
                fh.flush()
                print(name[:20], bucket, best[0], best[1], flush=True)
    finally:
        a.close()
    summary = {"chain": args.chain, "unconfirmed": len(unconfirmed), "classes": dict(counts),
               "by_bucket": {f"{b}:{c}": n for (b, c), n in sorted(by_bucket.items())}}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
