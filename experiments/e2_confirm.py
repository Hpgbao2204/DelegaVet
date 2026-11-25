"""E2 (RQ2): check verdicts in execution on a local anvil chain.

For each delegate, a fresh EOA ``A`` adopts the delegate through an EIP-7702 delegation designator
(``0xef0100 || D``) and is funded. A third party then sends calls to ``A``:

* BLOCK verdicts are *confirmed* when some third-party transaction succeeds and makes ``A`` perform an
  effect (a non-static call or value transfer to another address, a create, or a self-destruct);
* ALLOW verdicts are *refuted* if any third-party transaction makes ``A`` perform an effect.

Calls are drawn from the public selectors of the delegate (from the Gigahorse output) with argument
words from a dictionary (attacker, account, zero, small and large numbers, ABI offsets) and with
payloads that encode calls to other selectors, so that self-call relays and initialize-then-execute
sequences are exercised. Effects are read from ``debug_traceTransaction`` with the call tracer.

    python -m experiments.e2_confirm --results results.jsonl --work results.work --hex-dir hex \
        --out e2.jsonl --calls 100000 --seed 1
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ATTACKER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"  # anvil account 0 (unlocked)
ACCOUNT = "0x00000000000000000000000000000000000a11ce"
DELEGATE = "0x00000000000000000000000000000000000de1e9"
FUND = 10**20
PRECOMPILES = {"0x" + f"{i:040x}" for i in range(1, 0x12)}
EFFECT_TYPES = {"CALL", "CALLCODE", "CREATE", "CREATE2", "SELFDESTRUCT", "DELEGATECALL"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Anvil:
    def __init__(self, anvil: str = "anvil") -> None:
        self.port = free_port()
        self.proc = subprocess.Popen(
            [anvil, "--port", str(self.port), "--hardfork", "prague", "--silent", "--steps-tracing",
             "--gas-limit", "100000000", "--code-size-limit", "1000000"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.url = f"http://127.0.0.1:{self.port}"
        self._id = 0
        for _ in range(100):
            try:
                self.rpc("eth_chainId")
                return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("anvil did not start")

    def rpc(self, method: str, *params):
        self._id += 1
        req = urllib.request.Request(self.url, data=json.dumps(
            {"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            out = json.loads(r.read())
        if "error" in out:
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def close(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)


def effects_of(trace: dict, account: str) -> list[str]:
    """Effects performed in the context of ``account`` (frames whose executing address is the account)."""
    # The call tracer reports as `from` the address that executes the calling code, which for frames
    # reached by delegate calls is still the account. So an effect is any frame issued from the account
    # to another address that can change state.
    found: list[str] = []

    def walk(frame: dict) -> None:
        typ = frame.get("type", "").upper()
        to = (frame.get("to") or "").lower()
        if (frame.get("from") or "").lower() == account and typ in EFFECT_TYPES - {"DELEGATECALL"} \
                and to != account and to not in PRECOMPILES:
            found.append(f"{typ} {to} value={frame.get('value', '0x0')}")
        for c in frame.get("calls", []) or []:
            walk(c)

    walk(trace)
    return found


# ---------------------------------------------------------------- calldata generation

def words(rng: random.Random) -> int:
    return rng.choice([0, 1, 2, 0x20, 0x40, 0x60, 0x80, 10**18, 2**256 - 1, int(ATTACKER, 16), int(ACCOUNT, 16),
                       rng.randrange(2**32), rng.randrange(2**256)])


def calldata(rng: random.Random, selectors: list[str], depth: int = 0) -> str:
    sel = rng.choice(selectors)
    n = rng.randint(0, 6)
    body = [words(rng) for _ in range(n)]
    data = bytes.fromhex(sel.removeprefix("0x").rjust(8, "0")) + b"".join(w.to_bytes(32, "big") for w in body)
    if depth < 2 and rng.random() < 0.35:
        # an ABI `bytes` argument that encodes a call to another selector (relay payloads)
        inner = bytes.fromhex(calldata(rng, selectors, depth + 1).removeprefix("0x"))
        head_words = rng.randint(0, 3)
        heads = [words(rng) for _ in range(head_words)]
        offset = 32 * (head_words + 1)
        data = (bytes.fromhex(sel.removeprefix("0x").rjust(8, "0"))
                + b"".join(w.to_bytes(32, "big") for w in heads)
                + offset.to_bytes(32, "big") + len(inner).to_bytes(32, "big")
                + inner + b"\0" * (-len(inner) % 32))
    return "0x" + data.hex()


@dataclass
class Outcome:
    name: str
    verdict: str
    calls: int = 0
    effects: list[str] = field(default_factory=list)
    witness: str | None = None
    seconds: float = 0.0


def run_one(anvil: Anvil, name: str, verdict: str, code_hex: str, selectors: list[str], calls: int,
            rng: random.Random, libraries: dict[str, str]) -> Outcome:
    snap = anvil.rpc("evm_snapshot")
    t0 = time.time()
    out = Outcome(name, verdict)
    try:
        anvil.rpc("anvil_setCode", DELEGATE, "0x" + code_hex)
        for addr, lib_hex in libraries.items():
            anvil.rpc("anvil_setCode", addr, "0x" + lib_hex)
        anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
        anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
        sels = selectors or ["0x00000000"]
        for i in range(calls):
            data = calldata(rng, sels)
            tx = anvil.rpc("eth_sendTransaction", {"from": ATTACKER, "to": ACCOUNT, "data": data, "gas": hex(5_000_000)})
            out.calls += 1
            rcpt = anvil.rpc("eth_getTransactionReceipt", tx)
            if rcpt is None or int(rcpt["status"], 16) != 1:
                continue
            trace = anvil.rpc("debug_traceTransaction", tx, {"tracer": "callTracer"})
            eff = effects_of(trace, ACCOUNT)
            if eff:
                out.effects += eff
                out.witness = data
                break  # one third-party effect decides both cases
    finally:
        anvil.rpc("evm_revert", snap)
        out.seconds = round(time.time() - t0, 2)
    return out


def selectors_of(out_dir: Path) -> list[str]:
    f = out_dir / "PublicFunction.csv"
    if not f.exists():
        return []
    return sorted({row.split("\t")[1].strip() for row in f.read_text().splitlines() if "\t" in row} - {"0x00000000"})


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--calls", type=int, default=2000, help="third-party calls per delegate (paper: 1e5 for allow)")
    ap.add_argument("--block-calls", type=int, default=2000, help="budget to confirm a block verdict")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--anvil", default=os.environ.get("ANVIL", "anvil"))
    args = ap.parse_args(argv)
    recs = [json.loads(l) for l in args.results.read_text().splitlines() if l.strip()]
    addr_file = args.hex_dir / "addresses.json"
    lib_names = json.loads(addr_file.read_text()) if addr_file.exists() else {}
    anvil = Anvil(args.anvil)
    summary = {"allow": [0, 0], "block": [0, 0]}  # [tested, effect observed]
    try:
        with args.out.open("w") as fh:
            for rec in recs:
                v = rec["verdict"]
                if v not in summary:
                    continue
                name = rec["name"]
                code = (args.hex_dir / f"{name}.hex").read_text().strip()
                variant = name[name.rfind("_v"):] if "_v" in name else ""
                libs = {}
                for addr, lib in lib_names.items():
                    p = args.hex_dir / f"{lib}{variant}.hex"
                    if p.exists():
                        libs[addr] = p.read_text().strip()
                rng = random.Random(f"{args.seed}:{name}")
                budget = args.calls if v == "allow" else args.block_calls
                o = run_one(anvil, name, v, code, selectors_of(args.work / name / "out"), budget, rng, libs)
                summary[v][0] += 1
                summary[v][1] += bool(o.effects)
                fh.write(json.dumps(o.__dict__) + "\n")
                fh.flush()
                print(f"{name:40s} {v:6s} calls={o.calls:6d} effect={'yes' if o.effects else 'no '} {o.seconds}s", flush=True)
    finally:
        anvil.close()
    a, b = summary["allow"], summary["block"]
    print(json.dumps({"allow_tested": a[0], "allow_refuted": a[1], "block_tested": b[0], "block_confirmed": b[1]}))


if __name__ == "__main__":
    main()
