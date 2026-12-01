"""Prepare the RQ1 labelled set across chains for the baselines.

For every chain with a run, take the labelled codes (labels_by_code_<chain>.csv, labels malicious or
benign; conflicts are left out) that occur among the chain's delegates, and write:

  <out>/labels.csv   name, label, first_seen (ISO date of the first authorization to any delegate with
                     that code on any chain), chains
  <out>/names.txt    one code name per line (for B5)
  <out>/hex/         <name>.hex copied from the chains' code directories

Block numbers map to dates by linear interpolation between the first and last block of the chain's
authorizations (two RPC block timestamps per chain), as in experiments.rq4.

    python -m experiments.rq1_prepare --root /datastore/$USER/delegavet --chains 10 42161 8453 1 56 --out runs/rq1
"""

from __future__ import annotations

import argparse
import csv
import shutil
from datetime import datetime, timezone
from pathlib import Path


def main(argv: list[str] | None = None) -> None:
    import duckdb

    from experiments.rq4 import block_times

    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--chains", type=int, nargs="+", required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    (args.out / "hex").mkdir(parents=True, exist_ok=True)
    first: dict[str, float] = {}
    label: dict[str, str] = {}
    chains: dict[str, set[int]] = {}
    con = duckdb.connect()
    for c in args.chains:
        cd = args.root / "data" / "chains" / str(c)
        lab = args.root / "data" / "labels" / f"labels_by_code_{c}.csv"
        pq = cd / "auths.parquet"
        if not (pq.exists() and lab.exists() and (cd / "code" / "delegates.csv").exists()):
            print(f"chain {c}: no data yet, skipped")
            continue
        code_of = {r["delegate"].lower(): r["code_hash"] for r in csv.DictReader((cd / "code" / "delegates.csv").open())
                   if r["code_hash"]}
        labs = {r["code_hash"]: r["label"] for r in csv.DictReader(lab.open()) if r["label"] in ("malicious", "benign")}
        b0, b1 = con.execute(f"SELECT min(block), max(block) FROM read_parquet('{pq.as_posix()}')").fetchone()
        b0, t0, b1, t1 = block_times(c, b0, b1)
        rate = (t1 - t0) / max(1, b1 - b0)
        for d, blk in con.execute(f"SELECT lower(delegate), min(block) FROM read_parquet('{pq.as_posix()}') GROUP BY 1").fetchall():
            h = code_of.get(d)
            if h not in labs:
                continue
            ts = t0 + (blk - b0) * rate
            first[h] = min(first.get(h, ts), ts)
            label[h] = labs[h]
            chains.setdefault(h, set()).add(c)
            src = cd / "code" / "hex" / f"{h.replace('sha3:', 'sha3_')}.hex"
            dst = args.out / "hex" / src.name
            if src.exists() and not dst.exists():
                shutil.copy(src, dst)
    with (args.out / "labels.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["name", "label", "first_seen", "chains"])
        for h in sorted(first):
            w.writerow([h.replace("sha3:", "sha3_"), label[h],
                        datetime.fromtimestamp(first[h], timezone.utc).date().isoformat(),
                        ";".join(map(str, sorted(chains[h])))])
    (args.out / "names.txt").write_text("".join(h.replace("sha3:", "sha3_") + "\n" for h in sorted(first)))
    n_mal = sum(1 for v in label.values() if v == "malicious")
    print(f"{len(first)} labelled codes ({n_mal} malicious, {len(first) - n_mal} benign)")


if __name__ == "__main__":
    main()
