"""Statistics over finished runs (no reanalysis). Outputs hold aggregate counts only, no addresses.

  bootstrap  95% percentile intervals of TPR, TNR, balanced accuracy and MCC over resamples of code
             families (the families of baselines.learned_cv, read from b123_cv.jsonl)
  pairs      per chain: distinct (account, delegate) pairs and distinct accounts by verdict
  nonvendor  per chain: the allowed codes outside the vendor sources of the label file, and who delegated to them
  shift      codes whose verdict changed between two result files, by cause
  tuples     authorization tuples whose chain id cannot match, and tuples that repeat an (account, nonce)

    python -m experiments.review2 bootstrap --b123 b123_cv.jsonl --b5 b5.jsonl --b6 b6_all.jsonl \
        --delegavet r10.jsonl r42161.jsonl ... --vendor-codes labels_by_code_*.csv --out bootstrap.json
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

ZERO = "0x" + "0" * 40


def rows(path) -> list[dict]:
    with open(path) as fh:
        return [json.loads(x) for x in fh if x.strip()]


def rates(tp, fn, fp, tn):
    import numpy as np

    with np.errstate(divide="ignore", invalid="ignore"):
        tpr, tnr = tp / (tp + fn), tn / (tn + fp)
        den = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        mcc = np.where(den > 0, (tp * tn - fp * fn) / np.where(den > 0, den, 1), 0.0)
        mcc = np.where((tp + fn > 0) & (tn + fp > 0), mcc, np.nan)
    return {"tpr": tpr, "tnr": tnr, "balanced_accuracy": (tpr + tnr) / 2, "mcc": mcc}


def bootstrap(args) -> dict:
    import numpy as np

    cv = rows(args.b123)
    seeds = sorted({r["seed"] for r in cv})
    fam = {r["name"]: r["family"] for r in cv}
    y = {r["name"]: r["label"] == "malicious" for r in cv}
    names = sorted(fam)
    if len(cv) != len(seeds) * len(names):
        raise SystemExit("a code is not tested exactly once per seed")
    fams = sorted(set(fam.values()))
    fi = np.array([fams.index(fam[n]) for n in names])
    mal = np.array([y[n] for n in names])
    verdicts: dict[str, set] = {}
    for p in args.delegavet:
        for r in rows(p):
            verdicts.setdefault(r["name"], set()).add(r["verdict"])
    missing = [n for n in names if n not in verdicts]
    mixed = [n for n in names if len(verdicts.get(n, ())) > 1]
    if missing or mixed:
        raise SystemExit(f"{len(missing)} codes without a verdict, {len(mixed)} with chain-dependent verdicts")
    dv = {n: next(iter(verdicts[n])) for n in names}
    vendor = {r["code_hash"].replace("sha3:", "sha3_") for p in args.vendor_codes
              for r in csv.DictReader(open(p)) if "vendor:" in r.get("sources", "")}
    b5 = {r["name"]: r["B5"] for r in rows(args.b5)}
    # per method: reject decisions, one row per seed (untrained methods decide the same for every seed)
    same = lambda f: np.array([[f(n) for n in names]])
    dec = {"DelegaVet (reject = BLOCK or UNDECIDED)": same(lambda n: dv[n] != "allow"),
           "DelegaVet (BLOCK only)": same(lambda n: dv[n] == "block"),
           "B0": same(lambda n: n not in vendor)}
    at = {(r["seed"], r["name"]): r for r in cv}
    for b in ("B1", "B2", "B3"):
        dec[b] = np.array([[at[s, n][b] != "allow" for n in names] for s in seeds])
    dec["B5 (code name; untuned LLM)"] = same(lambda n: b5[n] != "allow")
    if args.b6:
        a6 = {(r["seed"], r["name"]): r["B6"] for r in rows(args.b6)}
        dec["B6 (code name; tuned LLM)"] = np.array([[a6[s, n] != "allow" for n in names] for s in seeds])
    rng = np.random.default_rng(args.seed)
    w = rng.multinomial(len(fams), np.full(len(fams), 1 / len(fams)), size=args.resamples).astype(float)
    ones = np.ones((1, len(fams)))
    out = {}
    for m, d in dec.items():
        def cells(weights):
            per_seed = []
            for row in d:
                c = [weights @ np.bincount(fi, (mask).astype(float), len(fams))
                     for mask in (mal & row, mal & ~row, ~mal & row, ~mal & ~row)]
                per_seed.append(rates(*c))
            return {k: np.mean([s[k] for s in per_seed], axis=0) for k in per_seed[0]}
        point, boot = cells(ones), cells(w)
        out[m] = {k: {"estimate": round(float(point[k][0]), 4),
                      "ci95": [round(float(q), 4) for q in np.nanpercentile(boot[k], [2.5, 97.5])],
                      "undefined_resamples": int(np.isnan(boot[k]).sum())} for k in point}
        out[m]["pooled_counts_over_seeds"] = {
            "tn": int((~mal & ~d).sum()), "fp": int((~mal & d).sum()), "tp": int((mal & d).sum()),
            "fn": int((mal & ~d).sum()), "seeds": len(d)}
    return {"resampled_unit": "family", "resamples": args.resamples, "rng_seed": args.seed,
            "codes": len(names), "malicious": int(mal.sum()), "benign": int((~mal).sum()), "families": len(fams),
            "families_with_benign": len({f for f, b in zip(fi, ~mal) if b}),
            "note": "metrics are computed on all codes pooled over the test folds of a seed, then averaged over "
                    "seeds; models are not retrained per resample; tnr is the pooled TNR",
            "delegavet_verdicts": {k: dict(Counter(dv[n] for n in names if y[n] == v))
                                   for k, v in (("malicious", True), ("benign", False))},
            "methods": out}


def _con(args):
    import duckdb

    con = duckdb.connect()
    con.execute(f"SET threads={args.threads}")
    con.execute(f"SET memory_limit='{args.memory}'")
    con.execute(f"SET temp_directory='{args.tmp}'")
    return con


def pairs(args) -> dict:
    con = _con(args)
    verdict = {r["name"].replace("sha3_", "sha3:"): r["verdict"] for r in rows(args.results)}
    m = [(r["delegate"].lower(), verdict.get(r["code_hash"], "missing") if r["code_hash"] else "block_empty_code")
         for r in csv.DictReader(open(args.delegates)) if r["delegate"].lower() != ZERO]
    con.execute("CREATE TABLE m(d VARCHAR, verdict VARCHAR)")
    con.executemany("INSERT INTO m VALUES (?,?)", m)
    con.execute(f"""CREATE TABLE p AS SELECT a.account, m.verdict, count(*) AS pairs FROM
        (SELECT DISTINCT account, lower(delegate) AS d FROM '{args.auths}'
         WHERE lower(delegate) <> '{ZERO}' AND account <> '') a LEFT JOIN m ON a.d = m.d GROUP BY 1, 2""")
    by = {v or "missing": {"pairs": int(p), "accounts": n} for v, p, n in con.execute(
        "SELECT verdict, sum(pairs), count(*) FROM p GROUP BY 1 ORDER BY 1").fetchall()}
    total_pairs, accounts = con.execute("SELECT sum(pairs), count(DISTINCT account) FROM p").fetchone()
    blk = con.execute("SELECT count(DISTINCT account) FROM p WHERE verdict IN ('block','block_empty_code')").fetchone()[0]
    k = dict(con.execute("SELECT k, count(*) FROM (SELECT count(*) k FROM p GROUP BY account) GROUP BY 1").fetchall())
    return {"chain": args.chain, "by_verdict": by, "pairs": int(total_pairs), "accounts": accounts,
            "accounts_block_with_empty_code": blk,
            "accounts_by_number_of_verdict_classes": {str(a): b for a, b in sorted(k.items())},
            "note": "exact counts; revocations (delegate zero) and unrecoverable signers left out; an account "
                    "counts once in every verdict class it delegated to and once in 'accounts'"}


def nonvendor(args) -> dict:
    vendor = {r["code_hash"].replace("sha3:", "sha3_") for r in csv.DictReader(open(args.labels))
              if "vendor:" in r.get("sources", "")}
    allow = {r["name"] for r in rows(args.results) if r["verdict"] == "allow"}
    rest = allow - vendor
    con = _con(args)
    con.execute("CREATE TABLE m(d VARCHAR)")
    con.executemany("INSERT INTO m VALUES (?)", [
        (r["delegate"].lower(),) for r in csv.DictReader(open(args.delegates))
        if r["code_hash"] and r["code_hash"].replace("sha3:", "sha3_") in rest])
    acc, prs, auths = con.execute(f"""SELECT count(DISTINCT account), count(DISTINCT (account, lower(delegate))), count(*)
        FROM '{args.auths}' WHERE lower(delegate) IN (SELECT d FROM m) AND account <> ''""").fetchone()
    return {"chain": args.chain, "allow_codes": len(allow), "allow_vendor_codes": len(allow & vendor),
            "allow_nonvendor_codes": len(rest), "allow_nonvendor_accounts": acc, "allow_nonvendor_pairs": prs,
            "allow_nonvendor_authorizations": auths, "note": "exact counts; unrecoverable signers left out"}


def cause(r: dict) -> str:
    text = " ".join(r.get("reasons") or [])
    for key, name in (("no graph", "no decompiled graph"), ("TIMEOUT", "client timeout"),
                      ("client error", "other client error"), ("unresolved control flow", "unresolved control flow"),
                      ("unbound signature", "unbound signature (sigw rule)")):
        if key in text:
            return name
    return re.sub(r"0x\w+", "#", (r.get("reasons") or ["-"])[0]).split(" at ")[0][:80]


def shift(args) -> dict:
    a, b = ({r["name"]: r for r in rows(p)} for p in (args.old, args.new))
    both = sorted(a.keys() & b.keys())
    trans, why = Counter(), {}
    for n in both:
        t = f"{a[n]['verdict']}->{b[n]['verdict']}"
        if a[n]["verdict"] != b[n]["verdict"]:
            trans[t] += 1
            why.setdefault(t, Counter())[cause(b[n])] += 1
    return {"chain": args.chain, "codes": len(both), "only_old": len(a) - len(both), "only_new": len(b) - len(both),
            "verdicts_old": dict(Counter(r["verdict"] for r in a.values())),
            "verdicts_new": dict(Counter(r["verdict"] for r in b.values())),
            "transitions": dict(trans), "causes_in_new": {t: dict(c) for t, c in why.items()},
            "no_graph_old": sum(cause(r) == "no decompiled graph" for r in a.values()),
            "no_graph_new": sum(cause(r) == "no decompiled graph" for r in b.values()),
            "no_graph_new_that_had_a_graph": sum(cause(b[n]) == "no decompiled graph" != cause(a[n]) for n in both)}


def tuples(args) -> dict:
    con = _con(args)
    c = args.chain
    q = f"""SELECT count(*), count(*) FILTER (account = '' OR account IS NULL),
        count(*) FILTER (auth_chain_id = '0'), count(*) FILTER (auth_chain_id = '{c}'),
        count(*) FILTER (auth_chain_id NOT IN ('0', '{c}')) FROM '{args.auths}'"""
    n, nosig, anyc, own, other = con.execute(q).fetchone()
    ok = f"account <> '' AND auth_chain_id IN ('0', '{c}')"
    good, distinct = con.execute(f"""SELECT sum(k), count(*) FROM
        (SELECT count(*) k FROM '{args.auths}' WHERE {ok} GROUP BY account, auth_nonce)""").fetchone()
    return {"chain": c, "tuples": n, "no_recoverable_signer": nosig, "chain_id_zero": anyc, "chain_id_this_chain": own,
            "chain_id_other": other, "signer_and_chain_id_ok": int(good),
            "repeated_account_nonce": int(good) - distinct,
            "upper_bound_valid": distinct,
            "missing": "the authority's nonce and code just before the transaction (archive eth_getTransactionCount and "
                       "eth_getCode, or a state diff); without them a nonce match at inclusion cannot be decided. "
                       "An accepted tuple increments the nonce, so of tuples with the same account and nonce at most "
                       "one is valid: repeated_account_nonce tuples are certainly rejected."}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("bootstrap")
    p.add_argument("--b123", required=True)
    p.add_argument("--b5", required=True)
    p.add_argument("--b6")
    p.add_argument("--delegavet", nargs="+", required=True)
    p.add_argument("--vendor-codes", nargs="+", required=True)
    p.add_argument("--resamples", type=int, default=10000)
    p.add_argument("--seed", type=int, default=1)
    p = sub.add_parser("shift")
    p.add_argument("--chain", type=int, required=True)
    p.add_argument("--old", required=True)
    p.add_argument("--new", required=True)
    for name in ("pairs", "nonvendor", "tuples"):
        p = sub.add_parser(name)
        p.add_argument("--chain", type=int, required=True)
        p.add_argument("--auths", required=True)
        p.add_argument("--threads", type=int, default=4)
        p.add_argument("--memory", default="36GB")
        p.add_argument("--tmp", default="/tmp/dv_duck")
        if name == "nonvendor":
            p.add_argument("--labels", required=True)
        if name != "tuples":
            p.add_argument("--results", required=True)
            p.add_argument("--delegates", required=True)
    for p in sub.choices.values():
        p.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    res = {"bootstrap": bootstrap, "pairs": pairs, "nonvendor": nonvendor, "shift": shift, "tuples": tuples}[args.cmd](args)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
