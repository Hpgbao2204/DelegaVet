"""RQ1: protection and admission of DelegaVet against the baselines on labelled delegates.

For each method: share of malicious codes allowed, share of benign codes allowed (per distinct code and
per delegation, i.e. weighted by authorizations), and for DelegaVet the share of undecided benign codes.
95% intervals by bootstrap over codes (resampling unit configurable once deployer clusters exist).

Inputs: labels_by_code.csv (code_hash, label), DelegaVet results (one or more results.jsonl), per-chain
delegates.csv with n_auth for weighting, and optional baseline outputs keyed by code (B1-B3: learned.py,
B5: b5_llm.py). B0 allows exactly the codes of the vendor allow-list.

    python -m experiments.rq1 --labels labels_by_code.csv --results r1.jsonl r2.jsonl \
        --weights data/chains/*/code/delegates.csv --baselines b123.jsonl b5.jsonl --out rq1.json
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import defaultdict
from pathlib import Path


def rate(items: list[tuple[bool, float]], weighted: bool) -> float:
    tot = sum(w if weighted else 1 for _, w in items)
    return 100 * sum((w if weighted else 1) for ok, w in items if ok) / tot if tot else float("nan")


def ci(items: list[tuple[bool, float]], weighted: bool, n: int = 2000, seed: int = 1) -> tuple[float, float]:
    if not items:
        return (float("nan"), float("nan"))
    rng = random.Random(seed)
    vals = sorted(rate([rng.choice(items) for _ in items], weighted) for _ in range(n))
    return (round(vals[int(0.025 * n)], 2), round(vals[int(0.975 * n) - 1], 2))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--results", type=Path, nargs="+", required=True)
    ap.add_argument("--weights", type=Path, nargs="*", default=[])
    ap.add_argument("--baselines", type=Path, nargs="*", default=[])
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    labels, vendor = {}, set()
    for r in csv.DictReader(args.labels.open()):
        labels[r["code_hash"]] = r["label"]
        if "vendor:" in r.get("sources", ""):
            vendor.add(r["code_hash"])
    verdict, tc_moved = {}, set()
    for p in args.results:
        for line in p.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                key = r["name"].replace("sha3_", "sha3:")
                verdict[key] = r["verdict"]
                if r["verdict"] == "undecided" and any("cst_contract_caller" in x for x in r.get("reasons", [])):
                    tc_moved.add(key)
    weight = defaultdict(float)
    for p in args.weights:
        for r in csv.DictReader(p.open()):
            if r.get("code_hash"):
                weight[r["code_hash"]] += float(r.get("n_auth") or 1)
    decisions: dict[str, dict[str, str]] = defaultdict(dict)  # method -> code -> allow/block/undecided
    for c, v in verdict.items():
        decisions["DelegaVet"][c] = v
        decisions["B0 allow-list"][c] = "allow" if c in vendor else "block"
    for p in args.baselines:
        for line in p.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                c = r["name"].replace("sha3_", "sha3:")
                for k in ("B1", "B2", "B3", "B5"):
                    if k in r:
                        decisions[k][c] = r[k]

    out = {}
    for method, dec in decisions.items():
        mal = [(dec[c] == "allow", weight[c] or 1) for c in dec if labels.get(c) == "malicious"]
        ben = [(dec[c] == "allow", weight[c] or 1) for c in dec if labels.get(c) == "benign"]
        und = [(dec[c] == "undecided", 1.0) for c in dec if labels.get(c) == "benign"]
        # what the wallet does: reject = block or undecided; and block alone
        mal_reject = [(dec[c] != "allow", weight[c] or 1) for c in dec if labels.get(c) == "malicious"]
        mal_block = [(dec[c] == "block", weight[c] or 1) for c in dec if labels.get(c) == "malicious"]
        out[method] = {
            "malicious_codes": len(mal), "benign_codes": len(ben),
            "mal_allowed_pct": round(rate(mal, False), 2), "mal_allowed_ci": ci(mal, False),
            "ben_allowed_code_pct": round(rate(ben, False), 2), "ben_allowed_code_ci": ci(ben, False),
            "ben_allowed_deleg_pct": round(rate(ben, True), 2), "ben_allowed_deleg_ci": ci(ben, True),
            "ben_undecided_pct": round(rate(und, False), 2) if method == "DelegaVet" else None,
            "mal_reject_pct": round(rate(mal_reject, False), 2), "mal_block_only_pct": round(rate(mal_block, False), 2),
            "mal_moved_to_undecided_by_cst_contract_caller": sum(
                1 for c in dec if labels.get(c) == "malicious" and dec[c] == "undecided" and c in tc_moved),
            "malicious_allowed": sorted(c for c in dec if labels.get(c) == "malicious" and dec[c] == "allow"),
        }
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    for m, s in out.items():
        print(f"{m:16s} mal allowed {s['mal_allowed_pct']:6}% rejected {s['mal_reject_pct']:6}% blocked {s['mal_block_only_pct']:6}%  benign allowed {s['ben_allowed_code_pct']:6}% (codes) "
              f"{s['ben_allowed_deleg_pct']:6}% (delegations)  n={s['malicious_codes']}/{s['benign_codes']}")


if __name__ == "__main__":
    main()
