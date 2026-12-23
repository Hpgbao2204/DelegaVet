"""Compare a re-analysis of the shards' archives with the verdicts of the unified run (results_code.jsonl).

    python experiments/v4_reanalyse.py --root runs/v4 --new runs/v4/deadend --labels data/labels --out FILE
"""
import argparse
import collections
import csv
import json
import re
from pathlib import Path


def lines(p: Path) -> dict:
    return {r["name"]: r for r in map(json.loads, filter(str.strip, p.open()))}


def kinds(r: dict) -> list[str]:
    return sorted({re.sub(r" at .*| in /tmp.*", "", str(x)) for x in r.get("reasons") or []})


ap = argparse.ArgumentParser()
for a in ("--root", "--new", "--labels", "--out"):
    ap.add_argument(a, type=Path, required=True)
a = ap.parse_args()
out = {}
for c in (10, 42161, 8453, 1, 56):
    old, new = lines(a.root / f"chain_{c}/results_code.jsonl"), {}
    for f in sorted((a.new / f"chain_{c}").glob("shard_*.jsonl")):
        new.update(lines(f))
    label = {r["code_hash"].replace("sha3:", "sha3_"): r["label"] for r in csv.DictReader((a.labels / f"labels_by_code_{c}.csv").open())}
    dead = {n for n, r in new.items() if any(str(x).startswith("unresolved jump") for x in r.get("reasons") or [])}
    tr = collections.Counter(f"{old[n]['verdict']}->{new[n]['verdict']}" for n in old if n in new and old[n]["verdict"] != new[n]["verdict"])
    out[c] = {"codes": len(old), "reanalysed": len(new), "missing": len(set(old) - set(new)), "commits": sorted({r["commit"] for r in new.values()}),
              "verdicts_old": dict(collections.Counter(r["verdict"] for r in old.values())),
              "verdicts_new": dict(collections.Counter(r["verdict"] for r in new.values())), "transitions": dict(tr),
              "transitions_without_dead_end": sum(old[n]["verdict"] != new[n]["verdict"] and n not in dead for n in new),
              "transitions_on_labeled_codes": dict(collections.Counter(label[n] for n in new if n in label and old[n]["verdict"] != new[n]["verdict"])),
              "undecided_with_dead_end": len(dead),
              "same_verdict_other_reasons": sum(old[n]["verdict"] == new[n]["verdict"] and kinds(old[n]) != kinds(new[n]) for n in new)}
a.out.write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out))
