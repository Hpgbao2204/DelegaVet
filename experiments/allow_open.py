"""Openness of the admission (M2): the ALLOW codes that no vendor list covers.

Per chain: ALLOW codes, split into labelled vendor codes and the rest; for the rest, the delegate
addresses, authorizations and distinct accounts that use them, and their opcode 3-gram Jaccard
similarity to the closest labelled vendor code (any chain), as a measure of how many are near-copies
of a vendor delegate and how many are other code. Aggregate counts only.

    python -m experiments.allow_open --root /datastore/$USER/delegavet --results-glob 'runs/chain_{c}/results.jsonl' \
        --out runs/review/allow_open.json
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from baselines.opcodes import disassemble, jaccard, ngrams

CHAINS = (10, 42161, 8453, 1, 56)
ZERO = "0x" + "0" * 40


def main(argv: list[str] | None = None) -> None:
    import duckdb

    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--results-glob", default="runs/chain_{c}/results.jsonl")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    R = args.root
    vendor: set[str] = set()
    for c in CHAINS:
        for r in csv.DictReader((R / "data" / "labels" / f"labels_by_code_{c}.csv").open()):
            if r["label"] == "benign" and "vendor:" in r.get("sources", ""):
                vendor.add(r["code_hash"].replace("sha3:", "sha3_"))
    grams = {}
    for c in CHAINS:
        hx = R / "data" / "chains" / str(c) / "code" / "hex"
        for v in vendor:
            if v not in grams and (hx / f"{v}.hex").exists():
                grams[v] = ngrams(disassemble((hx / f"{v}.hex").read_text()))
    out = {}
    con = duckdb.connect()
    for c in CHAINS:
        cd = R / "data" / "chains" / str(c)
        res = [json.loads(l) for l in (R / args.results_glob.format(c=c)).read_text().splitlines() if l.strip()]
        allow = {r["name"] for r in res if r["verdict"] == "allow"}
        open_ = sorted(allow - vendor)
        sims = []
        for n in open_:
            g = ngrams(disassemble((cd / "code" / "hex" / f"{n}.hex").read_text()))
            sims.append(max((jaccard(g, vg) for vg in grams.values()), default=0.0))
        bins = Counter(">=0.9" if s >= 0.9 else "0.7-0.9" if s >= 0.7 else "0.5-0.7" if s >= 0.5 else "<0.5" for s in sims)
        dmap = [(r["delegate"].lower(), r["code_hash"].replace("sha3:", "sha3_"))
                for r in csv.DictReader((cd / "code" / "delegates.csv").open()) if r["code_hash"] and r["delegate"].lower() != ZERO]
        con.execute("CREATE OR REPLACE TABLE m(delegate VARCHAR, code VARCHAR)")
        con.executemany("INSERT INTO m VALUES (?, ?)", dmap)
        con.execute("CREATE OR REPLACE TABLE o(code VARCHAR)")
        con.executemany("INSERT INTO o VALUES (?)", [(n,) for n in open_])
        con.execute("CREATE OR REPLACE TABLE a(code VARCHAR)")
        con.executemany("INSERT INTO a VALUES (?)", [(n,) for n in allow])
        pq = (cd / "auths.parquet").as_posix()
        q = f"""SELECT count(DISTINCT x.delegate), count(*), count(DISTINCT x.account)
                FROM read_parquet('{pq}') x JOIN m ON lower(x.delegate) = m.delegate WHERE m.code IN (SELECT code FROM {{t}})"""
        d_o, n_o, a_o = con.execute(q.format(t="o")).fetchone()
        d_a, n_a, a_a = con.execute(q.format(t="a")).fetchone()
        out[str(c)] = {"allow_codes": len(allow), "vendor_codes": len(allow & vendor), "open_codes": len(open_),
                       "open_delegates": d_o, "open_authorizations": n_o, "open_accounts": a_o,
                       "allow_accounts": a_a, "allow_authorizations": n_a,
                       "open_similarity_to_closest_vendor": dict(bins)}
        print(c, json.dumps(out[str(c)]), flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
