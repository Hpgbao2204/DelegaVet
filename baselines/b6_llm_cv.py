"""B6: a newer code LLM, tuned on the training folds, judges the decompiled delegate (minor 13).

Same grouped 5x5 folds as B1-B3 (from b123_cv.jsonl). For each (seed, fold):

* the prompt carries few-shot examples from the training part only (the shortest decompiled codes of
  each class, truncated to a small budget), as earlier chat turns, so that vLLM's prefix cache shares
  them across the fold;
* the model's score is P(MALICIOUS) / (P(MALICIOUS) + P(BENIGN)) at the first answer token;
* the decision threshold is calibrated on the training part (every benign training code and a sample
  of malicious ones) to maximize balanced accuracy, then applied to the test part.

One JSON line per (seed, fold, test code) with the score, the decision, the threshold and the time
per code. experiments.rq1_cv reads it with --b6.

    python -m baselines.b6_llm_cv --labels runs/rq1/labels.csv --b123 runs/rq1/b123_cv.jsonl \
        --work runs/rq1/work --out runs/rq1/b6_cv.jsonl --model Qwen/Qwen3-Coder-30B-A3B-Instruct-FP8
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import random
import time
from collections import defaultdict
from pathlib import Path

os.environ.setdefault("VLLM_WORKER_MULTIPROC_METHOD", "spawn")

from baselines.b5_llm import QUESTION, SYSTEM, tac_text, truncate  # noqa: E402

ANSWER = "Answer with one word, MALICIOUS or BENIGN."


def balanced_threshold(scores: list[float], labels: list[int]) -> float:
    """Threshold t (reject when score >= t) with the best balanced accuracy on (scores, labels)."""
    cands = sorted(set(scores)) + [1.01]
    best, best_t = -1.0, 0.5
    pos = sum(labels) or 1
    neg = (len(labels) - sum(labels)) or 1
    for t in cands:
        tpr = sum(1 for s, y in zip(scores, labels) if y and s >= t) / pos
        tnr = sum(1 for s, y in zip(scores, labels) if not y and s < t) / neg
        if (tpr + tnr) / 2 > best:
            best, best_t = (tpr + tnr) / 2, t
    return best_t


def score_of(out) -> float:
    lp = out.outputs[0].logprobs[0] if out.outputs and out.outputs[0].logprobs else {}
    mal = ben = 0.0
    for v in lp.values():
        tok = (getattr(v, "decoded_token", "") or "").strip().upper()
        p = math.exp(v.logprob)
        if tok and "MALICIOUS".startswith(tok):
            mal += p
        elif tok and "BENIGN".startswith(tok):
            ben += p
    return mal / (mal + ben) if mal + ben else 0.5


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--b123", type=Path, required=True, help="fold assignment (seed, fold, name)")
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--model", default="Qwen/Qwen3-Coder-30B-A3B-Instruct-FP8")
    ap.add_argument("--gigahorse", type=Path, default=Path(os.environ.get("GIGAHORSE_DIR", "gigahorse")))
    ap.add_argument("--max-len", type=int, default=24576)
    ap.add_argument("--code-budget", type=int, default=12000)
    ap.add_argument("--shot-budget", type=int, default=1500)
    ap.add_argument("--shots", type=int, default=2, help="examples per class")
    ap.add_argument("--calib-mal", type=int, default=60, help="malicious training codes for calibration")
    ap.add_argument("--seeds", type=int, nargs="*", default=None, help="only these seeds (array tasks)")
    args = ap.parse_args(argv)

    from vllm import LLM, SamplingParams

    y = {r["name"]: int(r["label"] == "malicious") for r in csv.DictReader(args.labels.open())}
    folds: dict[tuple[int, int], set[str]] = defaultdict(set)
    for line in args.b123.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            if r["name"] in y and (args.seeds is None or r["seed"] in args.seeds):
                folds[(r["seed"], r["fold"])].add(r["name"])
    llm = LLM(model=args.model, max_model_len=args.max_len, gpu_memory_utilization=0.90, seed=0,
              enable_prefix_caching=True)
    tok = llm.get_tokenizer()
    raw = {n: tac_text(args.work / n / "out", args.gigahorse) for n in sorted(y)}
    full = {n: truncate(t, tok, args.code_budget) or "(decompilation failed)" for n, t in raw.items()}
    short = {n: truncate(t, tok, args.shot_budget) for n, t in raw.items() if t}
    size = {n: len(t) for n, t in raw.items() if t}
    sp = SamplingParams(temperature=0.0, max_tokens=1, logprobs=20)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w") as fh:
        for (seed, fold), test in sorted(folds.items()):
            train = sorted(set(y) - test)
            shots = []
            for cls in (1, 0):
                pool = sorted((n for n in train if y[n] == cls and n in size), key=lambda n: (size[n], n))
                shots += pool[: args.shots]
            prefix = [{"role": "system", "content": SYSTEM}]
            for n in sorted(shots, key=lambda n: (y[n], n)):
                prefix += [{"role": "user", "content": QUESTION.format(code=short[n]) + "\n" + ANSWER},
                           {"role": "assistant", "content": "MALICIOUS" if y[n] else "BENIGN"}]
            rng = random.Random(f"{seed}:{fold}")
            mal_train = [n for n in train if y[n] and n not in shots]
            calib = [n for n in train if not y[n] and n not in shots] + rng.sample(mal_train, min(args.calib_mal, len(mal_train)))
            todo = calib + sorted(test)
            msgs = [prefix + [{"role": "user", "content": QUESTION.format(code=full[n]) + "\n" + ANSWER}] for n in todo]
            t0 = time.time()
            outs = llm.chat(msgs, sp, use_tqdm=False)
            dt = time.time() - t0
            sc = dict(zip(todo, (score_of(o) for o in outs)))
            t = balanced_threshold([sc[n] for n in calib], [y[n] for n in calib])
            for n in sorted(test):
                fh.write(json.dumps({"seed": seed, "fold": fold, "name": n, "label": "malicious" if y[n] else "benign",
                                     "B6_score": round(sc[n], 4), "B6": "block" if sc[n] >= t else "allow",
                                     "threshold": round(t, 4), "s_per_code": round(dt / len(todo), 3)}) + "\n")
            fh.flush()
            print(json.dumps({"seed": seed, "fold": fold, "test": len(test), "calib": len(calib), "threshold": round(t, 4),
                              "seconds": round(dt, 1)}), flush=True)


if __name__ == "__main__":
    main()
