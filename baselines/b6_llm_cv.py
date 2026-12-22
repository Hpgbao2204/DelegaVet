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

Two engines score the same prompts: vLLM (default), or llama.cpp with --gguf, for a GPU slice too small
for the model (--n-cpu-moe keeps the experts of the first layers on the CPU). For llama.cpp the prompt is
built with the tokenizer and chat template of --model and sent as token ids.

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
import subprocess
import time
import urllib.request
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


def score_tokens(top: list[tuple[str, float]]) -> float:
    """Score from the (token, log-probability) pairs at the first answer token."""
    mal = ben = 0.0
    for tok, logprob in top:
        tok = (tok or "").strip().upper()
        p = math.exp(logprob)
        if tok and "MALICIOUS".startswith(tok):
            mal += p
        elif tok and "BENIGN".startswith(tok):
            ben += p
    return mal / (mal + ben) if mal + ben else 0.5


class VllmEngine:
    def __init__(self, args):
        from vllm import LLM, SamplingParams

        self.llm = LLM(model=args.model, max_model_len=args.max_len, gpu_memory_utilization=0.90, seed=0,
                       enable_prefix_caching=True)
        self.sp = SamplingParams(temperature=0.0, max_tokens=1, logprobs=20)
        self.tokenizer = self.llm.get_tokenizer()

    def score(self, msgs: list[list[dict]]) -> tuple[list[float], float]:
        t0 = time.time()
        outs = self.llm.chat(msgs, self.sp, use_tqdm=False)
        dt = time.time() - t0
        res = []
        for o in outs:
            lp = o.outputs[0].logprobs[0] if o.outputs and o.outputs[0].logprobs else {}
            res.append(score_tokens([(getattr(v, "decoded_token", ""), v.logprob) for v in lp.values()]))
        return res, dt

    def close(self) -> None:
        pass


class LlamaEngine:
    """llama-server on a local port, one prompt at a time; a repeated prompt reuses its score and time."""

    def __init__(self, args):
        from transformers import AutoTokenizer

        self.tokenizer = AutoTokenizer.from_pretrained(args.model)
        self.url = f"http://127.0.0.1:{args.port}"
        self.max_len = args.max_len
        self.seen: dict[tuple[int, ...], tuple[float, float]] = {}
        cmd = [str(args.llama_server), "-m", str(args.gguf), "-c", str(args.max_len), "-np", "1", "-ngl", "99",
               "--n-cpu-moe", str(args.n_cpu_moe), "-fa", "on", "-b", "2048", "-ub", "2048",
               "-t", os.environ.get("SLURM_CPUS_PER_TASK", "4"), "--host", "127.0.0.1", "--port", str(args.port)]
        print(json.dumps({"server": cmd}), flush=True)
        self.proc = subprocess.Popen(cmd)
        for _ in range(900):
            if self.proc.poll() is not None:
                raise RuntimeError(f"llama-server exited with {self.proc.returncode}")
            try:
                with urllib.request.urlopen(self.url + "/health", timeout=5) as resp:
                    if resp.status == 200:
                        return
            except OSError:
                pass
            time.sleep(1)
        self.close()
        raise RuntimeError("llama-server did not become ready")

    def one(self, msg: list[dict]) -> tuple[float, float]:
        text = self.tokenizer.apply_chat_template(msg, tokenize=False, add_generation_prompt=True)
        ids = tuple(self.tokenizer.encode(text, add_special_tokens=False))
        if len(ids) >= self.max_len:
            raise ValueError(f"prompt of {len(ids)} tokens does not fit in {self.max_len}")
        if ids not in self.seen:
            body = {"prompt": list(ids), "n_predict": 1, "temperature": 0.0, "n_probs": 20, "cache_prompt": True}
            req = urllib.request.Request(self.url + "/completion", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=1800) as resp:
                r = json.load(resp)
            dt = time.time() - t0
            top = r["completion_probabilities"][0]["top_logprobs"]
            self.seen[ids] = (score_tokens([(v["token"], v["logprob"]) for v in top]), dt)
        return self.seen[ids]

    def score(self, msgs: list[list[dict]]) -> tuple[list[float], float]:
        res = [self.one(m) for m in msgs]
        return [s for s, _ in res], sum(dt for _, dt in res)

    def close(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=60)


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
    ap.add_argument("--gguf", type=Path, default=None, help="score with llama.cpp on this GGUF file")
    ap.add_argument("--llama-server", type=Path, default=Path("llama-server"))
    ap.add_argument("--n-cpu-moe", type=int, default=0, help="layers whose experts stay on the CPU")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--probe", type=int, default=0, help="score and time about this many codes, spread over the first fold, and stop")
    args = ap.parse_args(argv)

    y = {r["name"]: int(r["label"] == "malicious") for r in csv.DictReader(args.labels.open())}
    folds: dict[tuple[int, int], set[str]] = defaultdict(set)
    for line in args.b123.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            if r["name"] in y and (args.seeds is None or r["seed"] in args.seeds):
                folds[(r["seed"], r["fold"])].add(r["name"])
    engine = LlamaEngine(args) if args.gguf else VllmEngine(args)
    try:
        run(args, y, folds, engine)
    finally:
        engine.close()


def run(args, y: dict[str, int], folds: dict[tuple[int, int], set[str]], engine) -> None:
    tok = engine.tokenizer
    raw = {n: tac_text(args.work / n / "out", args.gigahorse) for n in sorted(y)}
    full = {n: truncate(t, tok, args.code_budget) or "(decompilation failed)" for n, t in raw.items()}
    short = {n: truncate(t, tok, args.shot_budget) for n, t in raw.items() if t}
    size = {n: len(t) for n, t in raw.items() if t}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(os.devnull if args.probe else args.out, "w") as fh:  # a probe never touches the results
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
            if args.probe:
                for n, m in list(zip(todo, msgs))[:: max(1, len(todo) // args.probe)]:
                    (s,), dt = engine.score([m])
                    print(json.dumps({"probe": n, "label": y[n], "score": round(s, 4), "benign_share": f"{1 - s:.3e}", "seconds": round(dt, 2),
                                      "code_tokens": len(tok.encode(full[n]))}), flush=True)
                return
            scores, dt = engine.score(msgs)
            sc = dict(zip(todo, scores))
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
