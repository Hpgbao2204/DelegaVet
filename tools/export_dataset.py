"""Export the public code-level data set from existing results (no re-analysis).

On the cluster (reads the merged verdicts, the bytecode, the delegate tables, the labels, and the authorizations):

    python tools/export_dataset.py codes --root /datastore/$USER/delegavet --out <dir>

On any machine, from the pulled aggregates (artifacts/results):

    python tools/export_dataset.py aggregates --results ../artifacts/results --out dataset

`codes` writes <chain>.jsonl.gz (split below --max-mb), no_code_delegates.csv, aggregates/rq3_ablation_v3.2.json
and stats.json. The authorizations are read only to make sure that no account is written: an address in a
reason or in the list of delegates without code that signed an authorization or sent a type-4 transaction
on any of the chains is redacted (reasons) or left out (delegates).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

CHAINS = {"op": 10, "arb": 42161, "base": 8453, "eth": 1, "bsc": 56}
ADDR = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
CONTEXT = ("already holds", "current delegate", "mem_history", "proxy slot")  # reasons of delegavet/context.py


def push20(code: bytes) -> set[str]:
    """Addresses that the code pushes as 20-byte constants."""
    out, i = set(), 0
    while i < len(code):
        op = code[i]
        if op == 0x73:
            out.add("0x" + code[i + 1:i + 21].hex())
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return {a for a in out if len(a) == 42}


def load_chain(root: Path, chain: int) -> tuple[list[dict], list[tuple[str, int]]]:
    d = root / "data" / "chains" / str(chain)
    first_of = {r["delegate"].lower(): int(r["first_block"]) for r in csv.DictReader((d / "delegates.csv").open())}
    first_code: dict[str, int] = {}
    no_code = []
    for r in csv.DictReader((d / "code" / "delegates.csv").open()):
        a = r["delegate"].lower()
        if r["code_hash"]:
            first_code[r["code_hash"]] = min(first_of[a], first_code.get(r["code_hash"], first_of[a]))
        else:
            no_code.append((a, first_of[a]))
    labels = {r["code_hash"]: r for r in csv.DictReader(
        (root / "data" / "labels" / f"labels_by_code_{chain}.csv").open())}
    rows = []
    for line in (root / "runs" / "v33_merged" / f"chain_{chain}" / "results.jsonl").open():
        if not line.strip():
            continue
        r = json.loads(line)
        h = r["name"].replace("sha3_", "sha3:")
        code = (d / "code" / "hex" / f"{r['name']}.hex").read_text().strip().removeprefix("0x").lower()
        if "sha3:" + hashlib.sha3_256(bytes.fromhex(code)).hexdigest() != h:
            raise SystemExit(f"chain {chain}: bytecode of {h} does not match its hash")
        reasons = r.get("reasons") or []
        if any(k in x for x in reasons for k in CONTEXT):
            raise SystemExit(f"chain {chain}: {h} has a per-account reason")
        lab = labels.get(h)
        rows.append({"code_hash": h, "bytecode": "0x" + code, "first_block": first_code[h], "verdict": r["verdict"],
                     "reasons": reasons, "label": lab["label"] if lab else "none",
                     "label_source": lab["sources"].split(";") if lab else []})
    rows.sort(key=lambda x: x["code_hash"])
    if len({x["code_hash"] for x in rows}) != len(rows) or len(rows) != len(first_code):
        raise SystemExit(f"chain {chain}: {len(rows)} verdicts for {len(first_code)} codes")
    return rows, sorted(no_code)


def accounts_among(root: Path, candidates: set[str]) -> set[str]:
    """The candidates that appear as an authority or a transaction sender on one of the chains."""
    import duckdb

    con = duckdb.connect()
    con.execute("SET threads=4")
    con.execute("SET memory_limit='10GB'")
    con.execute("CREATE TABLE cand(a VARCHAR)")
    con.executemany("INSERT INTO cand VALUES (?)", [(a,) for a in sorted(candidates)])
    hit: set[str] = set()
    for c in CHAINS.values():
        f = (root / "data" / "chains" / str(c) / "auths.parquet").as_posix()
        for col in ("account", "sender"):
            hit |= {a for (a,) in con.execute(
                f"SELECT a FROM cand WHERE a IN (SELECT lower({col}) FROM read_parquet('{f}') "
                f"WHERE lower({col}) IN (SELECT a FROM cand))").fetchall()}
    return hit


def write_parts(out: Path, name: str, rows: list[dict], limit: int) -> dict[str, int]:
    """Write rows as gzip'd JSON lines; use as many parts as needed to keep every file under limit bytes."""
    lines = [json.dumps(r, separators=(",", ":")) + "\n" for r in rows]
    n = 1
    while True:
        step = -(-len(lines) // n)
        blobs = [gzip.compress("".join(lines[i:i + step]).encode(), 9, mtime=0) for i in range(0, len(lines), step)]
        if max(map(len, blobs)) < limit:
            break
        n += 1
    files = {}
    for i, b in enumerate(blobs, 1):
        f = out / (f"{name}.jsonl.gz" if len(blobs) == 1 else f"{name}.part{i}.jsonl.gz")
        f.write_bytes(b)
        files[f.name] = len(b)
    return files


def cmd_codes(args: argparse.Namespace) -> None:
    out = args.out
    (out / "aggregates").mkdir(parents=True, exist_ok=True)
    data = {k: load_chain(args.root, c) for k, c in CHAINS.items()}
    in_reasons = {a.lower() for rows, _ in data.values() for r in rows for x in r["reasons"] for a in ADDR.findall(x)}
    in_nocode = {a for _, nc in data.values() for a, _ in nc}
    in_code = {a for rows, _ in data.values() for r in rows for a in push20(bytes.fromhex(r["bytecode"][2:]))}
    accounts = accounts_among(args.root, in_reasons | in_nocode | in_code)
    stats: dict = {"chains": {}, "accounts_redacted_in_reasons": len(in_reasons & accounts),
                   "distinct_push20_constants": len(in_code), "push20_constants_that_are_accounts": len(in_code & accounts)}
    hide = accounts & in_reasons
    malicious, benign = set(), set()
    with (out / "no_code_delegates.csv").open("w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["chain", "delegate", "first_block"])
        for k, (rows, nc) in data.items():
            for r in rows:
                r["reasons"] = [ADDR.sub(lambda m: "<account>" if m.group(0).lower() in hide else m.group(0), x)
                                for x in r["reasons"]]
            keep = [(a, b) for a, b in nc if a not in accounts]
            w.writerows((k, a, b) for a, b in keep)
            malicious |= {r["code_hash"] for r in rows if r["label"] == "malicious"}
            benign |= {r["code_hash"] for r in rows if r["label"] == "benign"}
            stats["chains"][k] = {
                "chain_id": CHAINS[k], "codes": len(rows), "verdicts": dict(sorted(Counter(r["verdict"] for r in rows).items())),
                "labels": dict(sorted(Counter(r["label"] for r in rows).items())),
                "no_code_delegates": len(nc), "no_code_delegates_omitted_as_accounts": len(nc) - len(keep),
                "files": write_parts(out, k, rows, args.max_mb * 1_000_000)}
    stats["codes"] = sum(c["codes"] for c in stats["chains"].values())
    stats["distinct_codes"] = len({r["code_hash"] for rows, _ in data.values() for r in rows})
    stats["distinct_malicious"], stats["distinct_benign"] = len(malicious), len(benign)
    ablation = {k: json.loads((args.root / "runs" / f"chain_{c}" / "rq3" / "summary.json").read_text())
                for k, c in CHAINS.items()}
    (out / "aggregates" / "rq3_ablation_v3.2.json").write_text(json.dumps(ablation, indent=1) + "\n")
    (out / "stats.json").write_text(json.dumps(stats, indent=1) + "\n")
    print(json.dumps(stats, indent=1))


def cmd_aggregates(args: argparse.Namespace) -> None:
    dst = args.out / "aggregates"
    dst.mkdir(parents=True, exist_ok=True)
    for f in ("chart_data.json", "vendors.json", "rq1_cv_v33.json", "rq1_cv_v33_b6.json"):
        text = (args.results / "client-v3.3" / f).read_text(encoding="utf-8")
        if ADDR.search(text):
            raise SystemExit(f"{f} contains an address")
        (dst / f).write_text(text, encoding="utf-8", newline="\n")
    # The paper's timing is the complete v3.2 run: the perf block of the v3.3 file mixes in the partial rerun.
    d = json.loads((args.results / "client-v3.2" / "chart_data.json").read_text(encoding="utf-8"))
    perf = {"client": "v3.2", "all_chains": d["perf_all_chains"], "chains": {k: c["perf"] for k, c in d["chains"].items()}}
    (dst / "perf_v3.2.json").write_text(json.dumps(perf, indent=1) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(required=True)
    p = sub.add_parser("codes")
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--max-mb", type=int, default=45)
    p.set_defaults(fn=cmd_codes)
    p = sub.add_parser("aggregates")
    p.add_argument("--results", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(fn=cmd_aggregates)
    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
