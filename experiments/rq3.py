"""RQ3: ablation of the analysis on the codes of one chain run, from the same decompile cache.

For every code in results.jsonl (shards' Gigahorse work directories) and every variant in
delegavet.options.ABLATIONS, the code-level verdict is recomputed; T_c uses the per-code record of which
guard constants have code (no RPC). Variants that act at vetting time (context check, proxy
resolution) are reported at code level too, where they change nothing by construction.

A variant gets LIMIT_FACTOR times the analysis time of the code, at least --limit seconds. A variant that needs more
is undecided, as a tool failure is in run_batch, with "timeout" in the note column and in "timed_out" of the summary.
With --checkpoint, finished verdicts are appended to that file at once and a later run continues from it.

Writes <out>/verdicts.csv (code, variant, verdict, note) and <out>/summary.json (per variant: verdict counts,
malicious codes allowed, benign codes allowed, changed vs full).

    python -m experiments.rq3 --run runs/chain_10 --labels data/labels/labels_by_code_10.csv --out runs/chain_10/rq3
"""

from __future__ import annotations

import argparse
import csv
import json
import signal
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from delegavet.options import ABLATIONS

HEAVY_MS = 20_000  # a code whose analysis took longer runs its variants as separate tasks, first
LIMIT_FACTOR = 4


class _Timeout(BaseException):  # not an Exception, so no handler inside the analysis can swallow it
    pass


def _expired(*_):
    raise _Timeout


def _one(args):
    work, name, consts, variants, limit = args
    from delegavet.analysis import analyze_code
    from pipeline.run_batch import resolve

    out = {}
    cache = {}
    timer = limit and hasattr(signal, "setitimer")  # not on Windows
    if timer:
        signal.signal(signal.SIGALRM, _expired)
    for variant in variants:
        opts = ABLATIONS[variant]
        try:
            if timer:
                signal.setitimer(signal.ITIMER_REAL, limit)
            if opts.call_strings not in cache:
                cache[opts.call_strings] = resolve(Path(work), name, {}, call_strings=opts.call_strings)[0]
            out[variant] = str(analyze_code(cache[opts.call_strings], opts=opts, contract_constants=consts).verdict)
        except _Timeout:
            out[variant] = "timeout"
        except Exception as exc:  # pragma: no cover - reported, not fatal
            out[variant] = f"error:{type(exc).__name__}"
        finally:
            if timer:
                signal.setitimer(signal.ITIMER_REAL, 0)
    return name, out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--labels", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--limit", type=float, default=3600, help="least time limit of a variant in seconds; 0: none")
    ap.add_argument("--checkpoint", type=Path, default=None)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    tasks = []
    fixed: dict[str, dict[str, str]] = {}
    done: dict[str, dict[str, str]] = defaultdict(dict)
    if args.checkpoint and args.checkpoint.exists():
        for line in args.checkpoint.read_text().splitlines():
            try:
                name, out = json.loads(line)
            except ValueError:  # cut off when the job was stopped
                continue
            done[name] |= out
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
                todo = [v for v in ABLATIONS if v not in done.get(r["name"], {})]
                groups = [[v] for v in todo] if ms > HEAVY_MS else [todo] if todo else []
                limit = args.limit and max(args.limit, LIMIT_FACTOR * ms / 1000)
                tasks += [(-ms, (str(shard / "work"), r["name"], consts, g, limit)) for g in groups]
    tasks = [t for _, t in sorted(tasks, key=lambda x: x[0])]
    label = {}
    if args.labels and args.labels.exists():
        label = {r["code_hash"].replace("sha3:", "sha3_"): r["label"] for r in csv.DictReader(args.labels.open())}
    raw: dict[str, dict[str, str]] = defaultdict(dict, fixed)
    for name, out in done.items():
        raw[name] |= out
    ck = args.checkpoint.open("a") if args.checkpoint else None
    with ProcessPoolExecutor(args.jobs) as ex:
        for fut in as_completed([ex.submit(_one, t) for t in tasks]):
            name, out = fut.result()
            raw[name] |= out
            if ck:
                ck.write("\n" + json.dumps([name, out]))  # the newline first ends a line that was cut off
                ck.flush()
    if ck:
        ck.close()
    verdicts = {n: {v: "undecided" if o[v] == "timeout" else o[v] for v in ABLATIONS} for n, o in raw.items()}
    with (args.out / "verdicts.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["code", "variant", "verdict", "note"])
        w.writerows([n, v, verdicts[n][v], "timeout" if o[v] == "timeout" else ""] for n, o in raw.items() for v in ABLATIONS)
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
            "timed_out": sum(1 for o in raw.values() if o[variant] == "timeout"),
        }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: (v["codes"], v["malicious_allowed"]) for k, v in summary.items()}))


if __name__ == "__main__":
    main()
