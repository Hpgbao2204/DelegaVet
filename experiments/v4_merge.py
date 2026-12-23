"""Merge the shards of the unified run.

  results   chain_<c>/results_code.jsonl (analysis verdicts), results.jsonl (an ALLOW code whose replay misses an
            edge outside a reverting tail becomes UNDECIDED, with verdict_code = allow) and audit.csv
  rq3       chain_<c>/rq3/{verdicts.csv,summary.json} from the shards' ablations

    python -m experiments.v4_merge results --root runs/v4 --plan runs/v4/plan.txt
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

M5_REASON = "trace replay: executed edge missing from the recovered graph"


def shards(root: Path, plan: Path) -> dict[int, list[Path]]:
    out: dict[int, list[Path]] = defaultdict(list)
    for line in plan.read_text().splitlines():
        c, i, _ = map(int, line.split())
        out[c].append(root / f"chain_{c}" / f"shard_{i}")
    return out


def lines(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]


def results(chain: int, dirs: list[Path], expected: int | None) -> dict:
    recs: dict[str, dict] = {}
    m5: dict[str, dict] = {}
    audit: list[str] = []
    for d in dirs:
        if not (d / ".done").exists():
            raise SystemExit(f"{d} is not finished")
        for r in lines(d / "results.jsonl"):
            if r["name"] in recs:
                raise SystemExit("a code occurs in two shards")
            recs[r["name"]] = r
        for r in lines(d / "m5.jsonl"):
            m5[r["name"]] = r
        head, *body = (d / "audit.csv").read_text().splitlines()
        audit += body if audit else [head, *body]
    if expected is not None and len(recs) != expected:
        raise SystemExit(f"chain {chain}: {len(recs)} codes, expected {expected}")
    allow = {n for n, r in recs.items() if r["verdict"] == "allow"}
    if allow - {n for n, r in m5.items() if "error" not in r}:
        raise SystemExit(f"chain {chain}: ALLOW codes without a replay")
    before = Counter(r["verdict"] for r in recs.values())
    run = dirs[0].parent
    (run / "results_code.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs.values()))
    for n in allow:
        if m5[n]["missing_not_revert"]:
            recs[n].update(verdict_code="allow", verdict="undecided", m5_missing_edge=True,
                           reasons=[M5_REASON, *recs[n]["reasons"]])
    (run / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs.values()))
    (run / "audit.csv").write_text("\n".join(audit) + "\n")
    return {"codes": len(recs), "analysis_verdicts": dict(before),
            "final_verdicts": dict(Counter(r["verdict"] for r in recs.values())),
            "no_graph": sum(str((r.get("reasons") or [""])[0]).startswith("no graph") for r in recs.values()),
            "commits": dict(Counter(r["commit"] for r in recs.values()))}


def rq3(chain: int, dirs: list[Path], labels: Path) -> dict:
    verdicts: dict[str, dict[str, str]] = defaultdict(dict)
    for d in dirs:
        with (d / "rq3" / "verdicts.csv").open() as fh:
            for r in csv.DictReader(fh):
                verdicts[r["code"]][r["variant"]] = r["verdict"]
    with labels.open() as fh:
        label = {r["code_hash"].replace("sha3:", "sha3_"): r["label"] for r in csv.DictReader(fh)}
    out = dirs[0].parent / "rq3"
    out.mkdir(exist_ok=True)
    with (out / "verdicts.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["code", "variant", "verdict"])
        w.writerows([n, v, x] for n, o in verdicts.items() for v, x in o.items())
    summary = {}
    for v in next(iter(verdicts.values())):
        per = defaultdict(Counter)
        for n, o in verdicts.items():
            if n in label:
                per[label[n]][o[v]] += 1
        summary[v] = {"codes": dict(Counter(o[v] for o in verdicts.values())), "malicious": dict(per["malicious"]),
                      "benign": dict(per["benign"]), "malicious_allowed": per["malicious"]["allow"],
                      "changed_vs_full": sum(o[v] != o["full"] for o in verdicts.values())}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return {v: (s["codes"], s["changed_vs_full"]) for v, s in summary.items()}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["results", "rq3"])
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--data", type=Path, required=True, help="data directory (chains/<c>/code/hex, labels)")
    ap.add_argument("--chains", type=int, nargs="*", default=None)
    args = ap.parse_args(argv)
    for c, dirs in shards(args.root, args.plan).items():
        if args.chains and c not in args.chains:
            continue
        if args.what == "results":
            n = sum(1 for f in (args.data / "chains" / str(c) / "code" / "hex").iterdir() if f.suffix == ".hex")
            print(c, json.dumps(results(c, dirs, n)))
        else:
            print(c, json.dumps(rq3(c, dirs, args.data / "labels" / f"labels_by_code_{c}.csv")))


if __name__ == "__main__":
    main()
