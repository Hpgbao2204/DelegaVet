"""RQ1 tables under the grouped cross-validation protocol.

Positive class = malicious; a method "rejects" a code when it does not allow it. For DelegaVet two
readings are reported: reject = BLOCK or UNDECIDED (the deployed policy), and BLOCK-only. Per method:
precision, recall and F1 for each class, false-BLOCK rate on benign codes, and for DelegaVet the
UNDECIDED share. Two tables:

  all      DelegaVet, B0 and B5 (no training) on every labelled code;
  folds    every method on the test parts of the same (seed, fold) splits as B1-B3, averaged over
           seeds and folds with a 95% interval (normal approximation over the seed x fold runs).

    python -m experiments.rq1_cv --labels runs/rq1/labels.csv --delegavet runs/chain_*/results.jsonl \
        --vendor-codes data/labels/labels_by_code_10.csv --b123 runs/rq1/b123_cv.jsonl --b5 runs/rq1/b5.jsonl \
        --out runs/rq1/rq1_cv.json
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path


def metrics(pairs: list[tuple[int, int]]) -> dict:
    """pairs: (y, reject) with y = 1 malicious."""
    tp = sum(1 for y, r in pairs if y and r)
    fn = sum(1 for y, r in pairs if y and not r)
    fp = sum(1 for y, r in pairs if not y and r)
    tn = sum(1 for y, r in pairs if not y and not r)

    def prf(tp_, fp_, fn_):
        p = tp_ / (tp_ + fp_) if tp_ + fp_ else float("nan")
        r = tp_ / (tp_ + fn_) if tp_ + fn_ else float("nan")
        f = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
        return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}

    tpr = tp / (tp + fn) if tp + fn else float("nan")
    tnr = tn / (tn + fp) if tn + fp else float("nan")
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    # MCC is 0 when a row or column of the confusion matrix is empty (e.g. a method that rejects all)
    mcc = (tp * tn - fp * fn) / den if den else (0.0 if tp + fn and tn + fp else float("nan"))
    return {"malicious": prf(tp, fp, fn), "benign": prf(tn, fn, fp),
            "false_block_rate_benign": round(fp / (fp + tn), 4) if fp + tn else float("nan"),
            "balanced": {"tpr": round(tpr, 4), "tnr": round(tnr, 4),
                         "balanced_accuracy": round((tpr + tnr) / 2, 4), "mcc": round(mcc, 4)},
            "n": len(pairs), "tp": tp, "fn": fn, "fp": fp, "tn": tn}


def mean_ci(vals: list[float]) -> list[float]:
    v = [x for x in vals if x == x]
    if not v:
        return [float("nan")] * 3
    m = sum(v) / len(v)
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / max(1, len(v) - 1))
    h = 1.96 * sd / math.sqrt(len(v))
    return [round(m, 4), round(m - h, 4), round(m + h, 4)]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--delegavet", type=Path, nargs="+", required=True)
    ap.add_argument("--vendor-codes", type=Path, nargs="*", default=[], help="labels_by_code files (vendor sources)")
    ap.add_argument("--b123", type=Path, required=True)
    ap.add_argument("--b5", type=Path, default=None)
    ap.add_argument("--b6", type=Path, default=None, help="B6 per (seed, fold, name), from baselines.b6_llm_cv")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    y = {r["name"]: int(r["label"] == "malicious") for r in csv.DictReader(args.labels.open())}
    dv = {}
    for p in args.delegavet:
        for line in p.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                dv[r["name"]] = r["verdict"]
    vendor = set()
    for p in args.vendor_codes:
        for r in csv.DictReader(p.open()):
            if "vendor:" in r.get("sources", ""):
                vendor.add(r["code_hash"].replace("sha3:", "sha3_"))
    b5 = {}
    if args.b5 and args.b5.exists():
        b5 = {json.loads(l)["name"]: json.loads(l)["B5"] for l in args.b5.read_text().splitlines() if l.strip()}
    untrained = {
        "DelegaVet (reject = BLOCK or UNDECIDED)": lambda n: dv.get(n, "undecided") != "allow",
        "DelegaVet (BLOCK only)": lambda n: dv.get(n, "undecided") == "block",
        "B0 allow-list": lambda n: n not in vendor,
    }
    if b5:
        untrained["B5 LLM"] = lambda n: b5.get(n, "block") != "allow"
    names = sorted(y)
    out = {"all": {m: metrics([(y[n], int(f(n))) for n in names]) for m, f in untrained.items()},
           "delegavet_undecided_share": {
               c: round(sum(1 for n in names if y[n] == k and dv.get(n) == "undecided") /
                        max(1, sum(1 for n in names if y[n] == k)), 4)
               for c, k in (("malicious", 1), ("benign", 0))},
           "missing_delegavet": sorted(n for n in names if n not in dv)}
    runs = defaultdict(list)  # (seed, fold) -> rows
    for line in args.b123.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            runs[(r["seed"], r["fold"])].append(r)
    b6 = {}
    if args.b6 and args.b6.exists():
        for line in args.b6.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                b6[(r["seed"], r["fold"], r["name"])] = r["B6"]
    per_method = defaultdict(lambda: defaultdict(list))
    for (seed, fold), rows in runs.items():
        test = [(r["name"], r) for r in rows if r["name"] in y]
        methods = {**{m: (lambda n, f=f: int(f(n))) for m, f in untrained.items()},
                   **{b: (lambda n, b=b, d=dict(test): int(d[n][b] != "allow")) for b in ("B1", "B2", "B3")}}
        if b6 and all((seed, fold, n) in b6 for n, _ in test):
            methods["B6 LLM (tuned)"] = lambda n, s=seed, f=fold: int(b6[(s, f, n)] != "allow")
        for m, f in methods.items():
            mt = metrics([(y[n], f(n)) for n, _ in test])
            for key in ("malicious", "benign", "balanced"):
                for k, v in mt[key].items():
                    per_method[m][f"{key}_{k}"].append(v)
            per_method[m]["false_block_rate_benign"].append(mt["false_block_rate_benign"])
    out["folds"] = {m: {k: mean_ci(v) for k, v in d.items()} for m, d in per_method.items()}
    out["folds_runs"] = len(runs)
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({m: v["malicious"] for m, v in out["all"].items()}))


if __name__ == "__main__":
    main()
