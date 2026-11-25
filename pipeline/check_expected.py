"""Compare verdicts in a results JSONL file with an expected map; exit 1 on any mismatch."""

from __future__ import annotations

import json
import sys


def main(results: str, expected: str, variants: bool = False) -> int:
    exp = json.loads(open(expected).read())
    if variants:  # expand each name to the variants present in the results
        names = [json.loads(l)["name"] for l in open(results) if l.strip()]
        exp = {n: exp[n.rsplit("_v", 1)[0]] for n in names if n.rsplit("_v", 1)[0] in exp}
    got = {json.loads(l)["name"]: json.loads(l) for l in open(results) if l.strip()}
    bad = 0
    for name, verdict in exp.items():
        rec = got.get(name)
        v = rec["verdict"] if rec else "missing"
        ok = v == verdict
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {name:20s} expected {verdict:9s} got {v:9s} {'' if ok else rec and rec.get('reasons')}")
    print(f"{len(exp) - bad}/{len(exp)} as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], "--variants" in sys.argv[3:]))
