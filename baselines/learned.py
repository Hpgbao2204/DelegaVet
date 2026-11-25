"""Learned and list baselines on runtime bytecode.

B1  blocklist: a delegate is blocked if its code hash, or a byte signature, matches a known sweeper.
B2  code similarity: nearest-neighbour Jaccard similarity of opcode 3-grams to known malicious delegates;
    blocked above a threshold chosen on the training split.
B3  opcode classifier: gradient-boosted trees on opcode frequencies (style of generic malicious-contract
    detectors), threshold chosen on the training split.

The temporal split of the paper: train on delegates first seen before the cut-off, test on later ones.
Input: a CSV with columns name, label (malicious|benign), first_seen (ISO date), and a hex directory.
Output: one JSON line per test delegate with the decision of each baseline ("allow" or "block").

    python -m baselines.learned --labels labels.csv --hex-dir hex --cutoff 2026-01-01 --out baselines.jsonl
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from .opcodes import disassemble, frequency_vector, jaccard, ngrams


def best_threshold(scores: list[float], labels: list[int]) -> float:
    """Threshold maximizing balanced accuracy on the training split (malicious = 1 = high score)."""
    cands = sorted(set(scores))
    best, best_t = -1.0, 0.5
    pos = sum(labels) or 1
    neg = (len(labels) - sum(labels)) or 1
    for t in cands:
        tp = sum(1 for s, y in zip(scores, labels) if s >= t and y)
        tn = sum(1 for s, y in zip(scores, labels) if s < t and not y)
        bacc = (tp / pos + tn / neg) / 2
        if bacc > best:
            best, best_t = bacc, t
    return best_t


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--cutoff", default="2026-01-01")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)

    rows = list(csv.DictReader(args.labels.open()))
    code = {r["name"]: (args.hex_dir / f"{r['name']}.hex").read_text().strip() for r in rows}
    ops = {n: disassemble(c) for n, c in code.items()}
    grams = {n: ngrams(o) for n, o in ops.items()}
    train = [r for r in rows if r["first_seen"] < args.cutoff]
    test = [r for r in rows if r["first_seen"] >= args.cutoff]
    y_train = [int(r["label"] == "malicious") for r in train]
    mal_train = [r["name"] for r in train if r["label"] == "malicious"]

    # B1: exact code (and identical runtime) of known malicious delegates
    block_codes = {code[n] for n in mal_train}

    # B2: max Jaccard similarity to the malicious training set (leave-one-out on train)
    def sim(name: str, exclude: str | None = None) -> float:
        return max((jaccard(grams[name], grams[m]) for m in mal_train if m != exclude), default=0.0)

    t2 = best_threshold([sim(r["name"], r["name"]) for r in train], y_train)

    # B3: gradient boosting on opcode frequencies
    from sklearn.ensemble import HistGradientBoostingClassifier

    clf = HistGradientBoostingClassifier(random_state=args.seed, max_iter=300, learning_rate=0.05)
    clf.fit([frequency_vector(ops[r["name"]]) for r in train], y_train)
    t3 = best_threshold(list(clf.predict_proba([frequency_vector(ops[r["name"]]) for r in train])[:, 1]), y_train)

    with args.out.open("w") as fh:
        for r in test:
            n = r["name"]
            s2 = sim(n)
            s3 = float(clf.predict_proba([frequency_vector(ops[n])])[0, 1])
            fh.write(json.dumps({
                "name": n, "label": r["label"],
                "B1": "block" if code[n] in block_codes else "allow",
                "B2": "block" if s2 >= t2 else "allow", "B2_score": round(s2, 4),
                "B3": "block" if s3 >= t3 else "allow", "B3_score": round(s3, 4),
            }) + "\n")
    print(json.dumps({"train": len(train), "test": len(test), "t2": t2, "t3": t3}))


if __name__ == "__main__":
    main()
