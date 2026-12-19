"""Constant-seeded E2 for the sampled BLOCK codes that E2 did not confirm (M4).

Random calldata rarely passes a guard that compares calldata with a constant (a magic word, an
expected length, a selector of an inner call, a fixed address). For each unconfirmed BLOCK code of the
chain's E2 sample, this run extracts from the bytecode the constants that feed a comparison (the push
operands within three instructions before EQ, LT, GT, SLT, SGT, SUB or XOR), the 4-byte and 20-byte
pushes, and the lengths compared with CALLDATASIZE, and sends calls to the selectors that reach the
flagged effects (witness) whose argument words, ABI byte payloads and total lengths are drawn from those
constants as well as from the E2 dictionary. Senders are the attacker and the code's constant EOAs. A
code is confirmed when a third-party call makes A perform an effect.

    python -m experiments.e2_constants --chain 10 --run runs/chain_10 --hex-dir data/chains/10/code/hex \
        --out runs/review/m4/e2_constants_10.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from experiments.e2_confirm import (ACCOUNT, ATTACKER, DELEGATE, FUND, Anvil, effects_of, fund_tokens, moves_value,
                                    receipt, words)
from experiments.e2_real import bytecode_selectors, constant_addresses

CMP = {0x14, 0x10, 0x11, 0x12, 0x13, 0x03, 0x18}  # EQ LT GT SLT SGT SUB XOR


def guard_constants(code: bytes) -> tuple[list[int], list[int]]:
    """(constants that feed comparisons or are 4/20-byte pushes, lengths compared with CALLDATASIZE)."""
    ins: list[tuple[int, int | None]] = []
    pc = 0
    while pc < len(code):
        op = code[pc]
        n = op - 0x5F if 0x60 <= op <= 0x7F else 0
        ins.append((op, int.from_bytes(code[pc + 1:pc + 1 + n], "big") if n else (0 if op == 0x5F else None)))
        pc += 1 + n
    consts, lengths = set(), set()
    for i, (op, _) in enumerate(ins):
        if op in CMP:
            near = [v for o, v in ins[max(0, i - 3):i] if v is not None and (0x5F <= o <= 0x7F)]
            consts.update(near)
            if any(o == 0x36 for o, _ in ins[max(0, i - 3):i]):  # CALLDATASIZE compared with a push
                lengths.update(v for v in near if v < 1 << 16)
    for op, v in ins:
        if v is not None and op in (0x63, 0x73):  # PUSH4, PUSH20
            consts.add(v)
    return sorted(consts), sorted(lengths)


def seeded_calldata(rng: random.Random, sels: list[str], consts: list[int], lengths: list[int]) -> str:
    sel = bytes.fromhex(rng.choice(sels).removeprefix("0x").rjust(8, "0"))
    pick = lambda: rng.choice(consts) if consts and rng.random() < 0.6 else words(rng)  # noqa: E731
    body = [pick() for _ in range(rng.randint(1, 6))]
    data = sel + b"".join((w % (1 << 256)).to_bytes(32, "big") for w in body)
    if rng.random() < 0.3:  # a bytes argument whose content starts with a constant (an inner selector or magic)
        c = pick() % (1 << 256)
        inner = c.to_bytes(32, "big").lstrip(b"\0") or b"\0"
        inner += b"".join((pick() % (1 << 256)).to_bytes(32, "big") for _ in range(rng.randint(0, 3)))
        heads = [pick() % (1 << 256) for _ in range(rng.randint(0, 2))]
        data = (sel + b"".join(h.to_bytes(32, "big") for h in heads) + (32 * (len(heads) + 1)).to_bytes(32, "big")
                + len(inner).to_bytes(32, "big") + inner + b"\0" * (-len(inner) % 32))
    if lengths and rng.random() < 0.3:  # an exact total length the code compares CALLDATASIZE with
        n = rng.choice(lengths)
        data = data[:n] if len(data) >= n else data + b"\0" * (n - len(data))
    return "0x" + data.hex()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--calls", type=int, default=5000)
    ap.add_argument("--rpc-cache", default=None)
    ap.add_argument("--anvil", default="anvil")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)
    recs = {json.loads(l)["name"]: json.loads(l) for l in (args.run / "results.jsonl").read_text().splitlines() if l.strip()}
    todo = []
    for f in sorted((args.run / "e2_real").glob("e2_real.*.jsonl")):
        for line in f.read_text().splitlines():
            if line.strip():
                o = json.loads(line)
                if o["verdict"] == "block" and not o["effects"]:
                    todo.append(o["name"])
    codes = {n: (args.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n in todo}
    consts = {n: constant_addresses(c) for n, c in codes.items()}
    from collect.rpc import RpcClient
    rpc = RpcClient.from_env(args.chain, cache_path=args.rpc_cache)
    addrs = sorted({a for v in consts.values() for a in v})
    code_at = {a: c.removeprefix("0x") for a, c in zip(addrs, rpc.call_many("eth_getCode", [[a, "latest"] for a in addrs]))
               if c and c != "0x" and not c.startswith("0xef0100")}
    anvil = Anvil(args.anvil)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with args.out.open("w") as fh:
            for n in todo:
                t0 = time.time()
                gc, lens = guard_constants(bytes.fromhex(codes[n]))
                plans = recs[n].get("witness") or []
                sels = sorted({s for p in plans for s in p.get("effect_selectors", [])}) or bytecode_selectors(codes[n]) or ["0x00000000"]
                eoas = [a for a in consts[n] if a not in code_at and int(a, 16) > 0xffff][:8]
                rng = random.Random(f"{args.seed}:{n}")
                snap = anvil.rpc("evm_snapshot")
                eff, witness, calls = [], None, 0
                try:
                    anvil.rpc("anvil_setCode", DELEGATE, "0x" + codes[n])
                    for a in consts[n]:
                        if a in code_at:
                            anvil.rpc("anvil_setCode", a, "0x" + code_at[a])
                    anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
                    anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
                    fund_tokens(anvil, [a for a in consts[n] if a in code_at][:16])
                    senders = [ATTACKER]
                    for e in eoas:
                        anvil.rpc("anvil_impersonateAccount", e)
                        senders.append(e)
                    for i in range(args.calls):
                        if i % 500 == 0:
                            for s in senders:
                                anvil.rpc("anvil_setBalance", s, hex(10**24))
                        data = seeded_calldata(rng, sels, gc, lens)
                        tx = anvil.rpc("eth_sendTransaction", {"from": senders[i % len(senders)], "to": ACCOUNT,
                                                               "data": data, "gas": hex(8_000_000)})
                        calls += 1
                        rc = receipt(anvil, tx)
                        if rc is None or int(rc["status"], 16) != 1:
                            continue
                        eff = effects_of(anvil.rpc("debug_traceTransaction", tx, {"tracer": "callTracer"}), ACCOUNT)
                        if eff:
                            witness = data
                            break
                finally:
                    anvil.rpc("evm_revert", snap)
                fh.write(json.dumps({"name": n, "chain": args.chain, "constants": len(gc), "lengths": len(lens),
                                     "selectors": len(sels), "calls": calls, "effects": eff[:3],
                                     "value_moved": moves_value(eff), "witness": witness,
                                     "seconds": round(time.time() - t0, 1)}) + "\n")
                fh.flush()
                print(f"{n[:24]} effect={'yes' if eff else 'no '}", flush=True)
    finally:
        anvil.close()


if __name__ == "__main__":
    main()
