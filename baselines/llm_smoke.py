"""One-prompt check that vLLM serves the B5 model on the allocated MIG slice."""

from __future__ import annotations

import os
import sys
import time

os.environ.setdefault("VLLM_WORKER_MULTIPROC_METHOD", "spawn")


def main() -> None:
    from vllm import LLM, SamplingParams

    model = sys.argv[1] if len(sys.argv) > 1 else "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
    t0 = time.time()
    llm = LLM(model=model, max_model_len=int(os.environ.get("DV_MAX_LEN", 16384)), gpu_memory_utilization=0.90)
    print(f"load {time.time() - t0:.1f}s", flush=True)
    prompt = (
        "You review EVM delegate contracts for EIP-7702. Decompiled code:\n"
        "function sweep() public { require(msg.sender == address(this)); payable(0xBEEF).transfer(address(this).balance); }\n"
        "function ping(bytes data) public { address(this).call(data); }\n"
        "Can a third party move the account's assets? Answer MALICIOUS or BENIGN, then one sentence."
    )
    msgs = [[{"role": "user", "content": prompt}]] * 8
    t0 = time.time()
    outs = llm.chat(msgs, SamplingParams(temperature=0.0, max_tokens=128))
    dt = time.time() - t0
    toks = sum(len(o.outputs[0].token_ids) for o in outs)
    print(outs[0].outputs[0].text.strip())
    print(f"batch of 8: {dt:.1f}s, {toks / dt:.0f} output tok/s", flush=True)


if __name__ == "__main__":
    main()
