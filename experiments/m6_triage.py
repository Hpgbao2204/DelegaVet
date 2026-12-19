"""Why the frame-based ablation is permissive on a code (M6): the path classes at the self-call sites.

For each code of experiments.e2_relay.targets, the full analysis gives the classes that reach each
self-call site in the external context. A site reached by the empty class is an unguarded relay; a
site reached only with cst(E) is a relay behind the entry point (the third party must pass validation);
cst(k) for another contract k is a relay behind a contract caller; own/key/sig are owner-guarded.
The report counts codes by the weakest kind of relay they have, with the E2 outcome next to it.

    python -m experiments.m6_triage --run runs/chain_10 --e2 runs/review/m6/e2_relay_10.jsonl --out t.json
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from experiments.e2_relay import targets


def kind(d, eps) -> str:
    kinds = {a.kind for a in d}
    if not ({"own", "sig", "key", "mem", "cst", "sigw", "modg"} & kinds):
        return "unguarded"
    if kinds & {"own", "sig", "key", "mem"}:
        return "owner"
    if "modg" in kinds:
        return "module"
    if "sigw" in kinds:
        return "unbound_signature"
    if any(a.kind == "cst" and a.arg in eps for a in d):
        return "entry_point"
    return "contract_caller"


ORDER = ["unguarded", "entry_point", "contract_caller", "module", "unbound_signature", "owner"]


def main(argv: list[str] | None = None) -> None:
    from delegavet.analysis import analyze_code
    from delegavet.atoms import ENTRY_POINTS, normalize_const
    from delegavet.facts import EXT
    from delegavet.paths import infer_paths
    from pipeline.run_batch import resolve

    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--e2", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    eps = {normalize_const(e) for e in ENTRY_POINTS}
    e2 = {}
    if args.e2 and args.e2.exists():
        e2 = {json.loads(l)["name"]: bool(json.loads(l)["effects"]) for l in args.e2.read_text().splitlines() if l.strip()}
    rows = []
    for n in targets(args.run):
        work = next((s / "work" for s in sorted(args.run.glob("shard_*")) if (s / "work" / n).exists()), None)
        if work is None:
            continue
        p, _ = resolve(work, n, {})
        _, paths = infer_paths(p)
        sites = [m for m, node in p.nodes.items() if node.selfcall and (m, EXT) in paths]
        ks = {kind(d, eps) for m in sites for d in paths[(m, EXT)]}
        weakest = next((k for k in ORDER if k in ks), "none")
        res = analyze_code(p)
        rows.append({"name": n, "relay": weakest, "sites": len(sites), "full": str(res.verdict), "e2_effect": e2.get(n)})
    summary = Counter((r["relay"], r["full"], r["e2_effect"]) for r in rows)
    out = {"codes": len(rows), "by_relay_kind": dict(Counter(r["relay"] for r in rows)),
           "by_relay_full_e2": {f"{a}|{b}|{c}": v for (a, b, c), v in sorted(summary.items(), key=str)}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out))


if __name__ == "__main__":
    main()
