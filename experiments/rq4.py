"""RQ4: ecosystem scan of one chain.

Joins the per-authorization Parquet with the delegate -> code map and the code-level verdicts and writes:

  summary.json        distinct delegates / codes / authorizations / accounts by verdict, top reasons
  monthly.csv         month, verdict, authorizations, delegations to distinct (account, delegate)
  unbound.csv         benign-labelled codes whose verdict is block (unbound init / signature): candidates
                      for disclosure, with the number of accounts that delegated to them

Block numbers map to months by linear interpolation between two block timestamps read over RPC (exact
for chains with fixed block times, within a day otherwise).

    python -m experiments.rq4 --chain 10 --chain-dir data/chains/10 --results runs/chain_10/results.jsonl \
        --labels data/labels/labels_by_code.csv --out runs/chain_10/rq4
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def category(reasons: list[str]) -> str:
    """Main reason class of an undecided code-level verdict."""
    text = " ".join(reasons)
    for key, label in (("no graph", "resolution"), ("unresolved control flow", "top"), ("unresolved jump", "top"),
                       ("cst_contract_caller", "cst_contract_caller"), ("module_validation", "module_validation"), ("module", "module"),
                       ("unbound signature", "sigw"), ("selected by storage", "StorSel"),
                       ("beacon or a mapping", "dynamic"), ("mem_history", "mem_history")):
        if key in text:
            return label
    return "other"


def block_times(chain: int, first: int, last: int) -> tuple[int, int, int, int]:
    from collect.rpc import RpcClient

    rpc = RpcClient.from_env(chain, cache_path=None)
    a, b = rpc.call_many("eth_getBlockByNumber", [[hex(first), False], [hex(last), False]])
    return first, int(a["timestamp"], 16), last, int(b["timestamp"], 16)


ZERO = "0x" + "0" * 40


def main(argv: list[str] | None = None) -> None:
    import duckdb

    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--chain-dir", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--labels", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--other-chains", type=int, nargs="*", default=[],
                    help="chains on which to look for code at empty-code delegates (cross-chain deploys)")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    verdict, reason, all_reasons, commits, cs = {}, {}, {}, set(), {}
    for line in args.results.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            key = r["name"].replace("sha3_", "sha3:")
            verdict[key] = r["verdict"]
            reason[key] = (r.get("reasons") or ["-"])[0].split(" at ")[0]
            all_reasons[key] = r.get("reasons") or []
            commits.add(r.get("commit", "unknown"))
            cs[key] = ("call_strings" if r.get("context_sensitive") else r.get("cs_fallback") or "unknown",
                       bool(r.get("cs_shared")))
    code_of = {}
    for r in csv.DictReader((args.chain_dir / "code" / "delegates.csv").open()):
        if r["delegate"].lower() != ZERO:
            code_of[r["delegate"].lower()] = r["code_hash"] or "nocode"
    label = {}
    if args.labels and args.labels.exists():
        label = {r["code_hash"]: r["label"] for r in csv.DictReader(args.labels.open())}

    con = duckdb.connect()
    con.execute("CREATE TABLE m(delegate VARCHAR, code VARCHAR, verdict VARCHAR)")
    con.executemany("INSERT INTO m VALUES (?,?,?)",
                    [(d, c, "block_empty_code" if c == "nocode" else verdict.get(c, "missing")) for d, c in code_of.items()])
    pq = args.chain_dir / "auths.parquet"
    first, last = con.execute(f"SELECT min(block), max(block) FROM '{pq}'").fetchone()
    b0, t0, b1, t1 = block_times(args.chain, first, last)
    rate = (t1 - t0) / max(1, b1 - b0)
    # D = 0x0 clears the delegation (EIP-7702 revocation): not a delegation, reported apart and left out
    # of every rate. Nonzero D with empty code is a BLOCK with reason empty_code ("block_empty_code" in the
    # authorization tables, so it can be summed with "block" or left out).
    con.execute(f"""CREATE VIEW j AS SELECT a.*, CASE WHEN lower(a.delegate) = '{ZERO}' THEN 'revocation'
        ELSE coalesce(m.verdict, 'missing') END AS verdict,
        strftime(to_timestamp({t0} + (a.block - {b0}) * {rate}), '%Y-%m') AS month
        FROM '{pq}' a LEFT JOIN m ON lower(a.delegate) = m.delegate""")
    with (args.out / "monthly.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["month", "verdict", "authorizations", "delegations"])
        for row in con.execute("""SELECT month, verdict, count(*), count(DISTINCT (account, delegate))
                                  FROM j GROUP BY 1, 2 ORDER BY 1, 2""").fetchall():
            w.writerow(row)
    by_verdict = con.execute("""SELECT verdict, count(DISTINCT delegate), count(*), count(DISTINCT account)
                                FROM j GROUP BY 1""").fetchall()
    codes = Counter(verdict.get(c, "missing") for c in set(code_of.values()) if c != "nocode")
    # Empty code at D on this chain: resolution exits with BLOCK (whoever deploys there decides what A
    # runs). Each such delegate is one unit next to the distinct codes; reported apart too.
    empty = sorted(d for d, c in code_of.items() if c == "nocode")
    codes_with_empty = codes + Counter({"block": len(empty)})
    ea = con.execute("""SELECT count(*), count(DISTINCT account) FROM j WHERE lower(delegate) IN
                        (SELECT delegate FROM m WHERE code = 'nocode')""").fetchone()
    elsewhere = {}
    for oc in args.other_chains:
        from collect.rpc import RpcClient
        got = RpcClient.from_env(oc, cache_path=None).call_many("eth_getCode", [[d, "latest"] for d in empty]) if empty else []
        elsewhere[oc] = {d for d, c in zip(empty, got) if c and c != "0x"}
    any_else = set().union(*elsewhere.values()) if elsewhere else set()
    reasons = Counter(category(all_reasons[c]) for c in set(code_of.values()) if c in all_reasons and verdict[c] == "undecided")
    n_codes = sum(codes.values()) or 1
    reject = sum(v for k, v in codes.items() if k in ("block", "undecided"))
    nb = sum(codes_with_empty.values()) or 1
    summary = {
        "chain": args.chain,
        "distinct_codes_by_verdict": dict(codes),
        "with_empty_code": {
            "units_by_verdict": dict(codes_with_empty),
            "reject_pct": round(100 * sum(v for k, v in codes_with_empty.items() if k in ("block", "undecided")) / nb, 2),
            "block_only_pct": round(100 * codes_with_empty.get("block", 0) / nb, 2),
        },
        "empty_code": {
            "delegates": len(empty), "authorizations": ea[0], "accounts": ea[1], "reason": "empty_code",
            "with_code_on_other_chain": {str(k): len(v) for k, v in elsewhere.items()},
            "with_code_on_any_other_chain": len(any_else) if args.other_chains else None,
            "no_code_anywhere_checked": len(empty) - len(any_else) if args.other_chains else None,
        },
        "by_verdict": {v: {"delegates": d, "authorizations": n, "accounts": a} for v, d, n, a in by_verdict},
        "undecided_reasons": dict(reasons),
        # how each code was analyzed: call strings (with or without a shared copy for recursion/depth),
        # or the context-insensitive graph and why (cap, safety_net, no_private_calls)
        "call_strings": dict(Counter(f"{m}{'+shared' if sh else ''}" for m, sh in cs.values())),
        "commits": sorted(commits),
        "reject_pct_codes": round(100 * reject / n_codes, 2),
        "block_only_pct_codes": round(100 * codes.get("block", 0) / n_codes, 2),
        "blocks": [first, last],
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    # Benign-labelled code that the analysis blocks: candidates for disclosure (checked by hand and by E2)
    with (args.out / "unbound.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["code_hash", "reason", "delegates", "accounts"])
        for c in sorted({c for c in code_of.values() if label.get(c) == "benign" and verdict.get(c) == "block"}):
            ds = [d for d, cc in code_of.items() if cc == c]
            acc = con.execute(f"SELECT count(DISTINCT account) FROM j WHERE lower(delegate) IN ({','.join('?' * len(ds))})",
                              ds).fetchone()[0]
            w.writerow([c, reason.get(c, "-"), len(ds), acc])
    if args.labels and args.labels.exists():
        with (args.out / "label_conflicts.csv").open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["code_hash", "sources", "delegates_labelled", "verdict"])
            for r in csv.DictReader(args.labels.open()):
                if r.get("conflict") == "1":
                    w.writerow([r["code_hash"], r["sources"], r["addresses"], verdict.get(r["code_hash"], "missing")])
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
