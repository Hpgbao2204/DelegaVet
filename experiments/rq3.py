"""RQ3: ablation of the analysis on the codes of one chain run, from the same decompile cache.

For every code in results.jsonl (shards' Gigahorse work directories) and every variant in
delegavet.options.ABLATIONS, the code-level verdict is recomputed; T_c uses the per-code record of which
guard constants have code (no RPC). Variants that act at vetting time (context check, proxy
resolution) are reported at code level too, where they change nothing by construction.

Writes <out>/verdicts.csv (code, variant, verdict) and <out>/summary.json (per variant: verdict counts,
malicious codes allowed, benign codes allowed, changed vs full).

    python -m experiments.rq3 --run runs/chain_10 --labels data/labels/labels_by_code_10.csv --out runs/chain_10/rq3
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from delegavet.options import ABLATIONS

HEAVY_MS = 20_000  # a code whose analysis took longer runs its variants as separate tasks, first


def _one(args):
    work, name, consts, variants = args
    from delegavet.analysis import analyze_code
    from pipeline.run_batch import resolve

    out = {}
    cache = {}
    for variant in variants:
        opts = ABLATIONS[variant]
        try:
            if opts.call_strings not in cache:
                cache[opts.call_strings] = resolve(Path(work), name, {}, call_strings=opts.call_strings)[0]
            out[variant] = str(analyze_code(cache[opts.call_strings], opts=opts, contract_constants=consts).verdict)
        except Exception as exc:  # pragma: no cover - reported, not fatal
            out[variant] = f"error:{type(exc).__name__}"
    return name, out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--labels", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    tasks = []
    fixed: dict[str, dict[str, str]] = {}
    for shard in sorted(args.run.glob("shard_*")):
        rf = shard / "results.jsonl"
        if not rf.exists():
            continue
        for line in rf.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                if r.get("top") and r.get("reasons", [""])[0].startswith("no graph"):
                    continue
                if any(str(x).startswith("client error") for x in r.get("reasons", [])):
                    # no complete Datalog output to ablate: undecided under every variant, as in run_batch
                    fixed[r["name"]] = {v: "undecided" for v in ABLATIONS}
                    continue
                consts = frozenset(k for k, has in (r.get("constant_callers") or {}).items() if has)
                ms = r.get("analysis_ms") or 0
                groups = [[v] for v in ABLATIONS] if ms > HEAVY_MS else [list(ABLATIONS)]
                tasks += [(-ms, (str(shard / "work"), r["name"], consts, g)) for g in groups]
    tasks = [t for _, t in sorted(tasks, key=lambda x: x[0])]
    label = {}
    if args.labels and args.labels.exists():
        label = {r["code_hash"].replace("sha3:", "sha3_"): r["label"] for r in csv.DictReader(args.labels.open())}
    verdicts: dict[str, dict[str, str]] = defaultdict(dict, fixed)
    with ProcessPoolExecutor(args.jobs) as ex, (args.out / "verdicts.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["code", "variant", "verdict"])
        for name, out in ex.map(_one, tasks):
            verdicts[name] |= out
        for name, out in verdicts.items():
            w.writerows([name, v, out[v]] for v in ABLATIONS)
    summary = {}
    for variant in ABLATIONS:
        c = Counter(o[variant] for o in verdicts.values())
        per = defaultdict(Counter)
        for n, o in verdicts.items():
            if n in label:
                per[label[n]][o[variant]] += 1
        summary[variant] = {
            "codes": dict(c),
            "malicious": dict(per["malicious"]), "benign": dict(per["benign"]),
            "malicious_allowed": per["malicious"]["allow"],
            "changed_vs_full": sum(1 for o in verdicts.values() if o[variant] != o["full"]),
        }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: (v["codes"], v["malicious_allowed"]) for k, v in summary.items()}))


if __name__ == "__main__":
    main()
