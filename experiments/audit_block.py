"""Audit block verdicts of one chain run: what guards and effects the blocked delegates have.

Per blocked code, from the Gigahorse TAC relations and the DelegaVet client output:
  origin_guard     a comparison involving ORIGIN guards some branch (DV_Guard kind origin)
  const_operator   caller or signer compared with a constant other than an entry point
  recognized       any recognized owner guard (caller==address, caller==sload, signer==...)
  value_calls      CALLs whose value operand is not the constant 0
  balance_drain    a CALL value computed from SELFBALANCE or BALANCE(ADDRESS)
  token_ops        token transfer / transferFrom / approve / setApprovalForAll selectors in constants
  selfdestruct, delegatecall, create   from DV_Effect
and a coarse class:
  drainer          no recognized owner guard and (balance_drain or token_ops)
  origin_guarded   origin guard and no recognized owner guard
  const_operator   const_operator guard and no recognized owner guard
  unguarded_bot    no guard of any kind, effects without balance drain or token ops
  guarded_partial  some owner guard is recognized but an effect is reachable without it (imprecision or a real hole)

    python -m experiments.audit_block --run runs/chain_10 --out runs/chain_10/audit.csv --sample 30
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter
from pathlib import Path

from delegavet.atoms import ENTRY_POINTS, normalize_const

TOKEN_SELECTORS = {"0xa9059cbb": "transfer", "0x23b872dd": "transferFrom", "0x095ea7b3": "approve",
                   "0xa22cb465": "setApprovalForAll", "0x42842e0e": "safeTransferFrom", "0xf242432a": "safeTransferFrom1155"}


def rows(out: Path, name: str) -> list[list[str]]:
    f = out / f"{name}.csv"
    if not f.exists():
        return []
    return [l.split("\t") for l in f.read_text().splitlines() if l.strip()]


def features(out: Path) -> dict:
    ops = {r[0]: r[1] for r in rows(out, "TAC_Op")}
    uses: dict[str, dict[int, str]] = {}
    for s, v, i in rows(out, "TAC_Use"):
        uses.setdefault(s, {})[int(i)] = v
    defs = {r[1]: r[0] for r in rows(out, "TAC_Def")}
    value = {}
    for r in rows(out, "TAC_Variable_Value"):
        value.setdefault(r[0], set()).add(r[1])
    consts = {v for vs in value.values() for v in vs}
    guards = rows(out, "DV_Guard")
    kinds = Counter(g[2] for g in guards)
    eps = {normalize_const(e) for e in ENTRY_POINTS}
    const_operator = any(g[2] in ("caller==const", "ecrecover==const") and normalize_const(g[4]) not in eps for g in guards)
    recognized = any(k in kinds for k in ("caller==address", "caller==sload", "ecrecover==address", "ecrecover==sload"))

    def from_balance(v: str, depth: int = 0) -> bool:
        s = defs.get(v)
        if s is None or depth > 6:
            return False
        if ops.get(s) in ("SELFBALANCE", "BALANCE"):
            return True
        return any(from_balance(u, depth + 1) for u in uses.get(s, {}).values())

    value_calls = balance_drain = 0
    for s, op in ops.items():
        if op in ("CALL", "CALLCODE"):
            val = uses.get(s, {}).get(2)
            if val is not None and value.get(val) != {"0x0"}:
                value_calls += 1
                balance_drain += from_balance(val)
    token_ops = sorted({TOKEN_SELECTORS[c] for c in consts if c in TOKEN_SELECTORS})
    effects = Counter(r[1] for r in rows(out, "DV_Effect"))
    if not recognized and (balance_drain or token_ops):
        cls = "drainer"
    elif not recognized and kinds.get("origin"):
        cls = "origin_guarded"
    elif not recognized and const_operator:
        cls = "const_operator"
    elif not recognized:
        cls = "unguarded_bot"
    else:
        cls = "guarded_partial"
    return {"class": cls, "origin_guard": kinds.get("origin", 0), "const_operator": int(const_operator),
            "recognized": int(recognized), "value_calls": value_calls, "balance_drain": balance_drain,
            "token_ops": "|".join(token_ops), "calls": effects.get("call", 0),
            "selfdestruct": effects.get("selfdestruct", 0), "delegatecall": effects.get("delegatecall", 0),
            "create": effects.get("create", 0)}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sample", type=int, default=30)
    ap.add_argument("--seed", type=int, default=3)
    args = ap.parse_args(argv)
    recs = []
    for shard in sorted(args.run.glob("shard_*")):
        for line in (shard / "results.jsonl").read_text().splitlines():
            r = json.loads(line)
            if r["verdict"] == "block":
                recs.append((shard, r))
    table = []
    for shard, r in recs:
        f = features(shard / "work" / r["name"] / "out")
        table.append({"code": r["name"], **f})
    with args.out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(table[0]))
        w.writeheader()
        w.writerows(table)
    print(json.dumps({"blocked": len(table), "classes": Counter(t["class"] for t in table),
                      "origin_guarded_any": sum(1 for t in table if t["origin_guard"]),
                      "const_operator_any": sum(1 for t in table if t["const_operator"]),
                      "with_value_calls": sum(1 for t in table if t["value_calls"]),
                      "with_token_ops": sum(1 for t in table if t["token_ops"]),
                      "only_zero_value_calls_no_token_ops": sum(1 for t in table if not t["value_calls"] and not t["token_ops"] and not t["selfdestruct"] and not t["delegatecall"])},
                     default=dict))
    rng = random.Random(args.seed)
    sample = rng.sample(table, min(args.sample, len(table)))
    (args.out.with_suffix(".sample.json")).write_text(json.dumps(sample, indent=1))


if __name__ == "__main__":
    main()
