"""B1-B3 under grouped, stratified k-fold cross-validation (the primary RQ1 protocol).

Labelled codes are pooled over all chains and deduplicated by code hash (rq1_prepare). Near-duplicates
form a family that never spans train and test:
  * identical runtime after stripping the solc CBOR metadata and zeroing PUSH immediates of 20 or 32 bytes
    (addresses, immutables, hashes), and
  * opcode 3-gram Jaccard similarity >= --family-sim (union-find).
For each seed, StratifiedGroupKFold splits the families; B1-B3 are trained on the training folds exactly as
in baselines.learned and decide each test code. Output: one line per (seed, fold, code).

    python -m baselines.learned_cv --labels runs/rq1/labels.csv --hex-dir runs/rq1/hex --out runs/rq1/b123_cv.jsonl
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

from .learned import best_threshold
from .opcodes import disassemble, frequency_vector, jaccard, ngrams


def strip_metadata(code: bytes) -> bytes:
    """Drop the trailing CBOR metadata (its length is the last two bytes) if it looks like solc's."""
    if len(code) > 2:
        n = int.from_bytes(code[-2:], "big")
        if 0 < n < len(code) - 2 and code[-2 - n] in (0xA1, 0xA2, 0xA3):
            return code[:-2 - n]
    return code


def skeleton(code_hex: str) -> str:
    code = strip_metadata(bytes.fromhex(code_hex.removeprefix("0x")))
    out, i = bytearray(), 0
    while i < len(code):
        op = code[i]
        n = op - 0x5F if 0x60 <= op <= 0x7F else 0
        out.append(op)
        imm = code[i + 1:i + 1 + n]
        out += (b"\0" * n) if n in (20, 32) else imm
        i += 1 + n
    return hashlib.sha256(bytes(out)).hexdigest()


def families(names: list[str], code: dict[str, str], grams: dict[str, set], sim: float) -> dict[str, int]:
    parent = {n: n for n in names}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    by_skel: dict[str, str] = {}
    for n in names:
        k = skeleton(code[n])
        if k in by_skel:
            union(n, by_skel[k])
        else:
            by_skel[k] = n
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            if find(a) != find(b) and jaccard(grams[a], grams[b]) >= sim:
                union(a, b)
    roots = {}
    return {n: roots.setdefault(find(n), len(roots)) for n in names}


def main(argv: list[str] | None = None) -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.model_selection import StratifiedGroupKFold

    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    ap.add_argument("--family-sim", type=float, default=0.9)
    args = ap.parse_args(argv)
    rows = list(csv.DictReader(args.labels.open()))
    names = [r["name"] for r in rows]
    y = {r["name"]: int(r["label"] == "malicious") for r in rows}
    code = {n: (args.hex_dir / f"{n}.hex").read_text().strip() for n in names}
    ops = {n: disassemble(c) for n, c in code.items()}
    grams = {n: ngrams(o) for n, o in ops.items()}
    fam = families(names, code, grams, args.family_sim)
    print(json.dumps({"codes": len(names), "families": len(set(fam.values())),
                      "malicious": sum(y.values()), "benign": len(names) - sum(y.values())}))
    with args.out.open("w") as fh:
        for seed in args.seeds:
            k = min(args.folds, len(set(fam[n] for n in names if not y[n])) or 2)
            cv = StratifiedGroupKFold(n_splits=max(2, k), shuffle=True, random_state=seed)
            for fold, (tr, te) in enumerate(cv.split(names, [y[n] for n in names], [fam[n] for n in names])):
                train = [names[i] for i in tr]
                test = [names[i] for i in te]
                y_tr = [y[n] for n in train]
                mal_train = [n for n in train if y[n]]
                block_codes = {code[n] for n in mal_train}

                def sim(n: str, exclude: str | None = None) -> float:
                    return max((jaccard(grams[n], grams[m]) for m in mal_train if m != exclude), default=0.0)

                t2 = best_threshold([sim(n, n) for n in train], y_tr)
                clf = HistGradientBoostingClassifier(random_state=seed, max_iter=300, learning_rate=0.05)
                clf.fit([frequency_vector(ops[n]) for n in train], y_tr)
                t3 = best_threshold(list(clf.predict_proba([frequency_vector(ops[n]) for n in train])[:, 1]), y_tr)
                for n in test:
                    s2, s3 = sim(n), float(clf.predict_proba([frequency_vector(ops[n])])[0, 1])
                    fh.write(json.dumps({
                        "seed": seed, "fold": fold, "name": n, "label": "malicious" if y[n] else "benign",
                        "family": fam[n],
                        "B1": "block" if code[n] in block_codes else "allow",
                        "B2": "block" if s2 >= t2 else "allow", "B2_score": round(s2, 4),
                        "B3": "block" if s3 >= t3 else "allow", "B3_score": round(s3, 4),
                    }) + "\n")


if __name__ == "__main__":
    main()
