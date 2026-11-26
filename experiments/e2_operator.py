"""E2 probe for undecided verdicts caused by a constant operator contract (cst_contract_caller).

For each such code, the operator contract k (code read from the chain) is installed on anvil next to a
fresh account that delegates to the code. A third party then calls k, with calldata from k's dispatcher
selectors and words that include the account address, and the probe checks whether k makes the account
perform an effect. A confirmation is supporting evidence for RQ4 only; the static verdict stays.

    python -m experiments.e2_operator --results results.jsonl --hex-dir hex --chain 10 --out e2_operator.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import re
from pathlib import Path

from baselines.opcodes import disassemble
from experiments.e2_confirm import ACCOUNT, ATTACKER, DELEGATE, FUND, Anvil, effects_of


def dispatcher_selectors(code_hex: str) -> list[str]:
    """PUSH4 constants compared with the selector (PUSH4 x EQ), the usual solc dispatcher."""
    code = bytes.fromhex(code_hex.removeprefix("0x"))
    sels, i = set(), 0
    while i < len(code):
        op = code[i]
        if op == 0x63 and i + 5 < len(code) and code[i + 5] == 0x14:  # PUSH4 sel ; EQ
            sels.add("0x" + code[i + 1:i + 5].hex())
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return sorted(sels)


def calldata(rng: random.Random, sels: list[str]) -> str:
    sel = rng.choice(sels or ["0x00000000"])
    words = [rng.choice([int(ACCOUNT, 16), int(ATTACKER, 16), 0, 1, 10**18, 0x20, 0x40, rng.randrange(2**64)])
             for _ in range(rng.randint(0, 5))]
    return "0x" + sel[2:] + "".join(f"{w:064x}" for w in words)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--calls", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)
    from collect.rpc import RpcClient

    rpc = RpcClient.from_env(args.chain)
    todo = []
    for line in args.results.read_text().splitlines():
        r = json.loads(line)
        ks = sorted({k for x in r.get("reasons", []) for k in re.findall(r"cst_contract_caller ([0-9a-fx,]+)", x)
                     for k in k.split(",")})
        if r["verdict"] == "undecided" and ks:
            todo.append((r["name"], ks))
    codes = dict(zip(sorted({k for _, ks in todo for k in ks}), rpc.get_code(sorted({k for _, ks in todo for k in ks}))))
    anvil = Anvil()
    confirmed = 0
    try:
        with args.out.open("w") as fh:
            for name, ks in todo:
                rng = random.Random(f"{args.seed}:{name}")
                snap = anvil.rpc("evm_snapshot")
                anvil.rpc("anvil_setCode", DELEGATE, "0x" + (args.hex_dir / f"{name}.hex").read_text().strip())
                anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE[2:])
                anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
                for k in ks:
                    if codes.get(k) and codes[k] != "0x":
                        anvil.rpc("anvil_setCode", k, codes[k])
                hit = None
                for i in range(args.calls):
                    k = rng.choice(ks)
                    data = calldata(rng, dispatcher_selectors(codes.get(k) or "0x"))
                    tx = anvil.rpc("eth_sendTransaction", {"from": ATTACKER, "to": k, "data": data, "gas": hex(5_000_000)})
                    rcpt = anvil.rpc("eth_getTransactionReceipt", tx)
                    if rcpt is None or int(rcpt["status"], 16) != 1:
                        continue
                    eff = effects_of(anvil.rpc("debug_traceTransaction", tx, {"tracer": "callTracer"}), ACCOUNT)
                    if eff:
                        hit = {"operator": k, "calldata": data, "effects": eff}
                        break
                anvil.rpc("evm_revert", snap)
                confirmed += bool(hit)
                fh.write(json.dumps({"name": name, "operators": ks, "confirmed": bool(hit), "witness": hit}) + "\n")
    finally:
        anvil.close()
    print(json.dumps({"probed": len(todo), "confirmed_via_operator": confirmed}))


if __name__ == "__main__":
    main()
