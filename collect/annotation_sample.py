"""Draw the stratified sample for manual double annotation and compute Cohen's kappa afterwards.

Sample: --n delegates (default 300), stratified by chain and DelegaVet verdict, proportional with a
minimum per non-empty stratum, from delegates without a label. Output columns leave annotator_1 and
annotator_2 empty (values: malicious | benign | unsure).

    python -m collect.annotation_sample sample --results results.jsonl --delegates delegates.csv \
        --labels labels_by_code.csv --out annotation_sample.csv
    python -m collect.annotation_sample kappa --sample annotation_sample.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def cohen_kappa(a: list[str], b: list[str]) -> float:
    n = len(a)
    if n == 0:
        return float("nan")
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def sample(results: Path, delegates: Path, labels: Path | None, out: Path, n: int, seed: int, min_per: int) -> None:
    verdict = {}
    for line in results.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            verdict[r["name"].replace("sha3_", "sha3:")] = r["verdict"]
    labelled = {r["code_hash"] for r in csv.DictReader(labels.open())} if labels else set()
    strata: dict[tuple, list] = defaultdict(list)
    seen = set()
    for r in csv.DictReader(delegates.open()):
        h = r["code_hash"]
        if not h or h in labelled or (r["chain_id"], h) in seen:
            continue
        seen.add((r["chain_id"], h))
        strata[(r["chain_id"], verdict.get(h, "missing"))].append((r["chain_id"], r["delegate"], h))
    total = sum(len(v) for v in strata.values())
    rng = random.Random(seed)
    picked = []
    for key, items in sorted(strata.items()):
        k = min(len(items), max(min_per, round(n * len(items) / max(1, total))))
        picked += [(key, it) for it in rng.sample(items, k)]
    rng.shuffle(picked)
    picked = picked[:n]
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "chain", "delegate", "code_hash", "stratum_verdict", "annotator_1", "annotator_2", "notes"])
        for i, ((chain, v), (c, d, h)) in enumerate(picked):
            w.writerow([i, c, d, h, v, "", "", ""])
    print(f"{len(picked)} delegates from {len(strata)} strata ({total} unlabelled codes)")


def kappa(path: Path) -> None:
    rows = [r for r in csv.DictReader(path.open()) if r["annotator_1"] and r["annotator_2"]]
    k = cohen_kappa([r["annotator_1"] for r in rows], [r["annotator_2"] for r in rows])
    print(json.dumps({"annotated": len(rows), "kappa": round(k, 3)}))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--results", type=Path, required=True)
    s.add_argument("--delegates", type=Path, required=True)
    s.add_argument("--labels", type=Path)
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--n", type=int, default=300)
    s.add_argument("--min-per-stratum", type=int, default=5)
    s.add_argument("--seed", type=int, default=7)
    k = sub.add_parser("kappa")
    k.add_argument("--sample", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.cmd == "sample":
        sample(args.results, args.delegates, args.labels, args.out, args.n, args.seed, args.min_per_stratum)
    else:
        kappa(args.sample)


if __name__ == "__main__":
    main()
