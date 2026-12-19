"""E2 for ERC-1271 answers: does a delegated account answer a third party's isValidSignature with the
magic value for a hash and a signature that its owner never produced?

For each code, a fresh EOA ``A`` adopts the delegate through ``0xef0100 || D`` on anvil (as in
experiments.e2_confirm), with the code of its constant addresses loaded from the chain. A third party
then calls ``A.isValidSignature(hash, sig)`` (0x1626ba7e) and the legacy ``isValidSignature(bytes,bytes)``
(0x20c13b0b) with random hashes and signatures of several shapes (empty, 64, 65 bytes, a 65-byte
signature with v in {27, 28}, a long blob), from a random sender and from the Permit2 address. A code is
*confirmed* if any call returns the magic value of the selector it was asked with.

    python -m experiments.e2_1271 --chain 1 --names names.txt --hex-dir hex --out out.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from experiments.e2_confirm import ACCOUNT, DELEGATE, FUND, Anvil
from experiments.e2_real import constant_addresses

PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
MAGIC = {"0x1626ba7e": "1626ba7e", "0x20c13b0b": "20c13b0b"}


def _enc_bytes(b: bytes) -> bytes:
    pad = (32 - len(b) % 32) % 32
    return len(b).to_bytes(32, "big") + b + b"\0" * pad


def query(sel: str, h: bytes, sig: bytes) -> str:
    if sel == "0x1626ba7e":  # (bytes32 hash, bytes sig)
        body = h + (64).to_bytes(32, "big") + _enc_bytes(sig)
    else:  # (bytes data, bytes sig)
        a = _enc_bytes(h)
        body = (64).to_bytes(32, "big") + (64 + len(a)).to_bytes(32, "big") + a + _enc_bytes(sig)
    return sel + body.hex()


def signatures(rng: random.Random) -> list[bytes]:
    r = lambda n: bytes(rng.getrandbits(8) for _ in range(n))  # noqa: E731
    return [b"", r(64), r(65), r(64) + bytes([27]), r(64) + bytes([28]), r(200)]


def check(anvil: Anvil, code_hex: str, libs: dict[str, str], rng: random.Random, trials: int) -> dict:
    snap = anvil.rpc("evm_snapshot")
    t0 = time.time()
    out = {"magic": False, "calls": 0, "witness": None}
    try:
        anvil.rpc("anvil_setCode", DELEGATE, "0x" + code_hex)
        for a, c in libs.items():
            anvil.rpc("anvil_setCode", a, "0x" + c)
        anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
        anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
        for i in range(trials):
            h = bytes(rng.getrandbits(8) for _ in range(32))
            for sig in signatures(rng):
                for sel in MAGIC:
                    sender = PERMIT2 if i % 2 else "0x" + bytes(rng.getrandbits(8) for _ in range(20)).hex()
                    data = query(sel, h, sig)
                    out["calls"] += 1
                    try:
                        ret = anvil.rpc("eth_call", {"from": sender, "to": ACCOUNT, "data": data, "gas": hex(5_000_000)})
                    except RuntimeError:
                        continue  # reverted: no answer
                    if ret.removeprefix("0x")[:8].lower() == MAGIC[sel]:
                        out.update(magic=True, witness={"selector": sel, "sender": sender, "sig_len": len(sig)})
                        return out
    finally:
        anvil.rpc("evm_revert", snap)
        out["seconds"] = round(time.time() - t0, 2)
    return out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--names", type=Path, required=True, help="one code name per line")
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--trials", type=int, default=20, help="random hashes per selector")
    ap.add_argument("--rpc-cache", default=None)
    ap.add_argument("--no-constants", action="store_true")
    ap.add_argument("--anvil", default="anvil")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)
    names = [n.strip() for n in args.names.read_text().splitlines() if n.strip()]
    codes = {n: (args.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n in names}
    consts = {n: constant_addresses(c) for n, c in codes.items()}
    code_at: dict[str, str] = {}
    if not args.no_constants and names:
        from collect.rpc import RpcClient
        rpc = RpcClient.from_env(args.chain, cache_path=args.rpc_cache)
        addrs = sorted({a for v in consts.values() for a in v})
        for a, c in zip(addrs, rpc.call_many("eth_getCode", [[a, "latest"] for a in addrs])):
            if c and c != "0x" and not c.startswith("0xef0100"):
                code_at[a] = c.removeprefix("0x")
    anvil = Anvil(args.anvil)
    try:
        with args.out.open("w") as fh:
            for n in names:
                libs = {a: code_at[a] for a in consts[n] if a in code_at}
                o = check(anvil, codes[n], libs, random.Random(f"{args.seed}:{n}"), args.trials)
                fh.write(json.dumps({"name": n, "chain": args.chain, **o}) + "\n")
                fh.flush()
                print(f"{n[:24]} magic={'yes' if o['magic'] else 'no '} {o['seconds']}s", flush=True)
    finally:
        anvil.close()


if __name__ == "__main__":
    main()
