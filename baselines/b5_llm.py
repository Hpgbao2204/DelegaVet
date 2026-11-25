"""B5: a language model judges the decompiled delegate (Gigahorse TAC) before signature.

The model sees the decompiled code (truncated to a token budget) and answers MALICIOUS or BENIGN for the
question that the wallet must answer: can a party other than the owner move the account's assets once
the account delegates to this code? Batched with vLLM; one JSON line per delegate.

    python -m baselines.b5_llm --names names.txt --work results.work --out b5.jsonl \
        --model Qwen/Qwen2.5-Coder-32B-Instruct-AWQ
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path

os.environ.setdefault("VLLM_WORKER_MULTIPROC_METHOD", "spawn")

SYSTEM = (
    "You are a smart-contract security reviewer for an Ethereum wallet. A user is about to sign an "
    "EIP-7702 authorization that makes their account (an EOA) run the code of a delegate contract. "
    "After that, every call to the account runs this code on the account's balance and storage."
)
QUESTION = (
    "Decompiled delegate code (three-address code, Gigahorse):\n\n{code}\n\n"
    "Question: once the account adopts this delegate, can a party other than the account owner cause "
    "the account to transfer assets, call other contracts, create contracts, or self-destruct? Consider "
    "unguarded functions, calls the account makes to itself, initialization that anyone can call, "
    "signature checks that are missing or replayable, and the ERC-4337 entry point.\n"
    "Answer with one word on the first line, MALICIOUS or BENIGN, then one sentence of justification."
)


def tac_text(out_dir: Path, gigahorse: Path) -> str:
    tac = out_dir / "contract.tac"
    if not tac.exists():
        subprocess.run(["uv", "run", "-q", "--project", str(gigahorse), str(gigahorse / "clients" / "visualizeout.py")],
                       cwd=out_dir, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return tac.read_text() if tac.exists() else ""


def truncate(text: str, tokenizer, budget: int) -> str:
    ids = tokenizer.encode(text)
    if len(ids) <= budget:
        return text
    return tokenizer.decode(ids[:budget]) + "\n... [truncated]"


def parse(answer: str) -> str:
    m = re.search(r"\b(MALICIOUS|BENIGN)\b", answer.upper())
    return {"MALICIOUS": "block", "BENIGN": "allow"}.get(m.group(1) if m else "", "block")  # unparsable: fail closed


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--names", type=Path, required=True, help="one delegate name (hex stem) per line")
    ap.add_argument("--work", type=Path, required=True, help="Gigahorse working directory")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--model", default="Qwen/Qwen2.5-Coder-32B-Instruct-AWQ")
    ap.add_argument("--gigahorse", type=Path, default=Path(os.environ.get("GIGAHORSE_DIR", "gigahorse")))
    ap.add_argument("--max-len", type=int, default=16384)
    ap.add_argument("--code-budget", type=int, default=14000)
    args = ap.parse_args(argv)

    from vllm import LLM, SamplingParams

    names = [n.strip() for n in args.names.read_text().splitlines() if n.strip()]
    llm = LLM(model=args.model, max_model_len=args.max_len, gpu_memory_utilization=0.90, seed=0)
    tok = llm.get_tokenizer()
    msgs = []
    for n in names:
        code = truncate(tac_text(args.work / n / "out", args.gigahorse), tok, args.code_budget) or "(decompilation failed)"
        msgs.append([{"role": "system", "content": SYSTEM}, {"role": "user", "content": QUESTION.format(code=code)}])
    t0 = time.time()
    outs = llm.chat(msgs, SamplingParams(temperature=0.0, max_tokens=96))
    dt = time.time() - t0
    with args.out.open("w") as fh:
        for n, o in zip(names, outs):
            text = o.outputs[0].text.strip()
            fh.write(json.dumps({"name": n, "B5": parse(text), "answer": text[:300],
                                 "latency_ms": round(1000 * dt / max(1, len(names)), 1)}) + "\n")
    print(json.dumps({"delegates": len(names), "seconds": round(dt, 1)}))


if __name__ == "__main__":
    main()
