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
    # to another address that can change state. Exception (Def. 1): in the account's external frame, a
    # caller-funded depositTo(account) at a canonical entry point with value == msg.value.
    found: list[str] = []
    top_value = int(trace.get("value") or "0x0", 16)
    deposit_input = "0xb760faf9" + account.removeprefix("0x").rjust(64, "0")
    eps = {e.lower() for e in ENTRY_POINTS} | {"0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789"}

    def walk(frame: dict, in_self: bool) -> None:
        typ = frame.get("type", "").upper()
        to = (frame.get("to") or "").lower()
        frm = (frame.get("from") or "").lower()
        if frm == account and typ in EFFECT_TYPES - {"DELEGATECALL"} and to != account and to not in PRECOMPILES:
            deposit = (typ == "CALL" and not in_self and to in eps
                       and (frame.get("input") or "0x").lower() in (deposit_input, "0x")
                       and int(frame.get("value") or "0x0", 16) == top_value)
            if not deposit:
                found.append(f"{typ} {to} value={frame.get('value', '0x0')} sel={(frame.get('input') or '0x')[:10]}")
        child_self = in_self or (typ in ("CALL", "CALLCODE") and frm == account and to == account)
        for c in frame.get("calls", []) or []:
            walk(c, child_self)

    walk(trace, False)
    return found


# ---------------------------------------------------------------- calldata generation

def words(rng: random.Random) -> int:
    return rng.choice([0, 1, 2, 0x20, 0x40, 0x60, 0x80, 10**18, 2**256 - 1, int(ATTACKER, 16), int(ACCOUNT, 16),
                       rng.randrange(2**32), rng.randrange(2**256)])


def calldata(rng: random.Random, selectors: list[str], depth: int = 0) -> str:
    sel = rng.choice(selectors)
    if rng.random() < 0.3:
        # the common (address, uint256, bytes) shape of execute-style functions, well formed
        body = [int(ATTACKER, 16), rng.choice([0, 1, 10**18]), 0x60, 0]
        return "0x" + (bytes.fromhex(sel.removeprefix("0x").rjust(8, "0"))
                       + b"".join(w.to_bytes(32, "big") for w in body)).hex()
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


# ---------------------------------------------------------------- ERC-4337 entry point

VALIDATE_SELECTORS = {"0x19822f7c"}  # validateUserOp(PackedUserOperation,bytes32,uint256), v0.7 and v0.8
# entry points that take a PackedUserOperation (v0.7+): the canonical list minus v0.6
from delegavet.atoms import ENTRY_POINTS as _CANONICAL_EPS  # noqa: E402

ENTRY_POINTS = sorted(a for a in _CANONICAL_EPS if a != "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789")


def _word(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _bytes(b: bytes) -> bytes:
    return _word(len(b)) + b + b"\0" * (-len(b) % 32)


def handle_ops_calldata(sender: str, call_data: bytes, signature: bytes, beneficiary: str, nonce: int = 0) -> str:
    """handleOps([PackedUserOperation], beneficiary) with no fees and no paymaster (nothing to prefund)."""
    from Crypto.Hash import keccak

    sig = "handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"
    selector = keccak.new(data=sig.encode(), digest_bits=256).digest()[:4]
    gas_limits = (1_000_000 << 128) | 1_000_000  # verificationGasLimit | callGasLimit
    tails = [b"", call_data, b"", signature]  # initCode, callData, paymasterAndData, signature
    head_len = 9 * 32
    offs, body, pos = [], b"", head_len
    for t in tails:
        offs.append(pos)
        enc = _bytes(t)
        body += enc
        pos += len(enc)
    tuple_enc = (_word(int(sender, 16)) + _word(nonce) + _word(offs[0]) + _word(offs[1]) + _word(gas_limits)
                 + _word(0) + _word(0) + _word(offs[2]) + _word(offs[3]) + body)
    array_enc = _word(1) + _word(32) + tuple_enc
    return "0x" + (selector + _word(64) + _word(int(beneficiary, 16)) + array_enc).hex()


def keccak256(data: bytes) -> bytes:
    from Crypto.Hash import keccak

    return keccak.new(data=data, digest_bits=256).digest()


def flagged_pcs(code_hex: str, plans: list[dict] | None) -> set[int]:
    """Program counters of the basic blocks of the BLOCK verdict's effects (node names start with the
    block's start pc; clones and phi copies add suffixes; library nodes are skipped)."""
    import re

    pcs: set[int] = set()
    for pl in plans or []:
        m = re.match(r"(0x[0-9a-f]+)", pl.get("effect", ""))
        if m and ":" not in pl.get("effect", ""):
            pcs |= block_pcs(code_hex, int(m.group(1), 16))
    return pcs


TOKEN_MOVES = {"0xa9059cbb", "0x23b872dd", "0x095ea7b3", "0x39509351", "0xd505accf"}  # transfer(From), approve, increaseAllowance, permit


def moves_value(effects: list[str]) -> bool:
    """An effect that moves value: native value, a token transfer/approval, a create or a self-destruct."""
    for e in effects:
        typ, _, rest = e.partition(" ")
        val = rest.split("value=")[1].split(" ")[0] if "value=" in rest else "0x0"
        sel = rest.split("sel=")[1] if "sel=" in rest else ""
        if typ in ("CREATE", "CREATE2", "SELFDESTRUCT") or int(val or "0x0", 16) > 0 or sel in TOKEN_MOVES:
            return True
    return False


def block_pcs(code_hex: str, start: int) -> set[int]:
    """Program counters of the straight-line basic block that starts at `start`."""
    code = bytes.fromhex(code_hex)
    pcs, pc = set(), start
    while pc < len(code):
        op = code[pc]
        if pc != start and op == 0x5B:  # JUMPDEST starts the next block
            break
        pcs.add(pc)
        if op in (0x56, 0x57, 0x00, 0xF3, 0xFD, 0xFE, 0xFF):  # JUMP JUMPI STOP RETURN REVERT INVALID SELFDESTRUCT
            break
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return pcs


EFFECT_OPS = {"CALL", "CALLCODE", "DELEGATECALL", "CREATE", "CREATE2", "SELFDESTRUCT"}


def effect_pcs_reached(anvil, tx: str, code_hex: str, flagged: set[int]) -> bool:
    """Whether an effect opcode at a flagged pc of the delegate's code ran in the account's context, in a
    frame that did not revert (struct logs; frames tracked by depth and the address whose code runs)."""
    tr = anvil.rpc("debug_traceTransaction", tx, {"disableStorage": True, "disableMemory": True})
    logs = tr.get("structLogs") or []
    ctx = {1: True}  # depth -> the frame runs the delegate's code for the account
    hits: list[tuple[int, int]] = []  # (log index, depth)
    for i, st in enumerate(logs):
        d, op = st["depth"], st["op"]
        if ctx.get(d) and op in EFFECT_OPS and st["pc"] in flagged:
            hits.append((i, d))
        if op in ("CALL", "CALLCODE", "STATICCALL", "DELEGATECALL"):
            stack = st.get("stack") or []
            tgt = f"0x{int(stack[-2], 16):040x}" if len(stack) >= 2 else ""
            ctx[d + 1] = (tgt == ACCOUNT and op in ("CALL", "STATICCALL")) or (op == "DELEGATECALL" and ctx.get(d) and tgt == ACCOUNT)
    for i, d in hits:  # the frame must end without REVERT/INVALID
        j = i + 1
        while j < len(logs) and logs[j]["depth"] >= d:
            if logs[j]["depth"] == d and logs[j]["op"] in ("REVERT", "INVALID"):
                break
            if logs[j]["depth"] == d and logs[j]["op"] in ("STOP", "RETURN", "SELFDESTRUCT"):
                return True
            j += 1
        else:
            return True
    return False


def fund_tokens(anvil, tokens: list[str], amount: int = 10**24) -> int:
    """Give the account a balance of each token contract (code loaded from the chain, no storage): try the
    usual mapping slots of balanceOf and keep the first one that balanceOf(account) reads back."""
    funded = 0
    sel = "0x70a08231" + ACCOUNT.removeprefix("0x").rjust(64, "0")
    for t in tokens:
        for slot in list(range(0, 10)) + [51, 101]:
            key = "0x" + keccak256(bytes.fromhex(ACCOUNT.removeprefix("0x").rjust(64, "0") + f"{slot:064x}")).hex()
            try:
                anvil.rpc("anvil_setStorageAt", t, key, "0x" + f"{amount:064x}")
                got = anvil.rpc("eth_call", {"to": t, "data": sel})
            except Exception:
                break
            if got and got != "0x" and int(got[:66], 16) == amount:
                funded += 1
                break
            anvil.rpc("anvil_setStorageAt", t, key, "0x" + "0" * 64)
    return funded


@dataclass
class Outcome:
    name: str
    verdict: str
    calls: int = 0
    effects: list[str] = field(default_factory=list)
    witness: str | None = None
    mode: str | None = None  # "guided" (from the block verdict's witness plan) or "random"
    guided_calls: int = 0
    seconds: float = 0.0
    value_moved: bool = False  # the observed effect moved value (native, token transfer/approval, create)
    flagged_pc: bool | None = None  # the confirming tx ran an effect opcode in a flagged block (BLOCK only)
    tokens_funded: int = 0


def relay_sequences(plan: dict, all_selectors, effect_args, enc) -> list[list[str]]:
    """Self-call relays: a relay function of A that calls A with caller-supplied data carries a call to
    the effect function, in the shapes ping(bytes), execute(A, 0, bytes), execute(A, bytes) and
    multicall(bytes[])."""
    acc = int(ACCOUNT, 16)
    out = []
    for r in plan.get("relay_selectors") or []:
        for e in plan.get("effect_selectors") or (all_selectors or []):
            for ea in effect_args[:4]:
                inner = bytes.fromhex(enc(e, ea)[2:])
                tail = [len(inner)]
                body = inner.hex() + "00" * (-len(inner) % 32)
                for words_ in ([0x20] + tail, [acc, 0, 0x60] + tail, [acc, 0x40] + tail, [0x20, 1, 0x20] + tail):
                    out.append(["0x" + r.removeprefix("0x").rjust(8, "0") + "".join(f"{w:064x}" for w in words_) + body])
    return out


def guided_sequences(plan: dict, all_selectors: list[str] | None = None) -> list[list[str]]:
    """Call sequences from a witness plan: install the attacker through each writer, then the effect."""
    att = int(ATTACKER, 16)
    arg_sets = [[att], [att, att], [att, att, att], [0, att], [att, 0], [0, att, 0]]
    # execute(target, value, data), batch of Call{target, value, data}[] (e.g. executeBatch), simple forms
    effect_args = [[att, 1, 0x60, 0], [0x20, 1, 0x20, att, 1, 0x60, 0], [att, 0, 0x60, 0], [att], [att, 1], []]
    if plan.get("computed_write"):
        arg_sets += [[slot, att] for slot in range(0, 6)]

    def enc(sel: str, words: list[int]) -> str:
        return "0x" + sel.removeprefix("0x").rjust(8, "0") + "".join(f"{w:064x}" for w in words)

    seqs = relay_sequences(plan, all_selectors, effect_args, enc)
    # initializers that take a list of owners as bytes[] (e.g. initialize(bytes[] owners) with
    # owners[i] = abi.encode(owner)): install the attacker that way too
    owners_arg = [0x20, 1, 0x20, 0x20, att]
    for sel in (all_selectors or []):
        for e in plan.get("effect_selectors") or (all_selectors or []):
            for ea in effect_args[:3]:
                seqs.append([enc(sel, owners_arg), enc(e, ea)])
    writers = plan.get("writer_selectors") or [None]
    for w in writers:
        for wa in (arg_sets if w else [None]):
            # if the effect's selectors are unknown (no block-selector relation), try every selector
            for e in plan.get("effect_selectors") or (all_selectors or []):
                for ea in effect_args:
                    seqs.append(([enc(w, wa)] if w else []) + [enc(e, ea)])
    return seqs[:1200]


def run_one(anvil: Anvil, name: str, verdict: str, code_hex: str, selectors: list[str], calls: int,
            rng: random.Random, libraries: dict[str, str], entry_points: dict[str, str] | None = None,
            plans: list[dict] | None = None, callers: list[str] = (), tokens: list[str] = ()) -> Outcome:
    flagged = flagged_pcs(code_hex, plans) if verdict == "block" else set()
    """callers: further third-party senders besides ATTACKER, impersonated on anvil -- e.g. the constant
    EOAs a delegate compares msg.sender or tx.origin with (an operator key is a third party too)."""
    snap = anvil.rpc("evm_snapshot")
    t0 = time.time()
    out = Outcome(name, verdict)
    try:
        anvil.rpc("anvil_setCode", DELEGATE, "0x" + code_hex)
        for addr, lib_hex in libraries.items():
            anvil.rpc("anvil_setCode", addr, "0x" + lib_hex)
        anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
        anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
        # the attacker pays gas (and sometimes value) for every call: refill it for each code, or a long
        # run exhausts anvil's default balance and later codes fail with "insufficient funds"
        anvil.rpc("anvil_setBalance", ATTACKER, hex(10**24))
        if int(anvil.rpc("eth_getBalance", ATTACKER, "latest"), 16) < 10**21:
            raise RuntimeError("attacker balance was not refilled")
        out.tokens_funded = fund_tokens(anvil, list(tokens)) if tokens else 0
        senders = [ATTACKER]
        for c in callers:
            if c.lower() not in (ACCOUNT, DELEGATE):
                anvil.rpc("anvil_impersonateAccount", c)
                anvil.rpc("anvil_setBalance", c, hex(10**24))
                senders.append(c)
        sels = selectors or ["0x00000000"]
        # Witness-guided first: the calls that the block verdict names, each sequence on a fresh state.
        for plan, sender in [(pl, s) for pl in (plans or []) for s in senders]:
            for seq in guided_sequences(plan, sels):
                snap2 = anvil.rpc("evm_snapshot")
                for data in seq:
                    tx = anvil.rpc("eth_sendTransaction", {"from": sender, "to": ACCOUNT, "data": data, "gas": hex(5_000_000)})
                    out.guided_calls += 1
                    rcpt = receipt(anvil, tx)
                    if rcpt is None or int(rcpt["status"], 16) != 1:
                        continue
                    eff = effects_of(anvil.rpc("debug_traceTransaction", tx, {"tracer": "callTracer"}), ACCOUNT)
                    if eff:
                        out.effects += eff
                        out.witness, out.mode = " ; ".join(seq), "guided"
                        if flagged:
                            out.flagged_pc = effect_pcs_reached(anvil, tx, code_hex, flagged)
                        break
                anvil.rpc("evm_revert", snap2)
                if out.effects:
                    return out
        # An account-abstraction delegate is also driven through the entry point it trusts: the third
        # party submits a user operation for the account with an arbitrary signature.
        # solc pushes the constant without leading zero bytes (PUSH16 for the v0.7 address)
        eps = [a for a in (entry_points or {}) if a.removeprefix("0x").lstrip("0") in code_hex.lower()]
        for a in eps:
            anvil.rpc("anvil_setCode", a, "0x" + entry_points[a])
        use_ep = bool(eps) and bool(VALIDATE_SELECTORS & set(sels))
        for i in range(calls):
            data = calldata(rng, sels)
            to = ACCOUNT
            if use_ep and i % 2 == 1:
                sig = bytes(rng.getrandbits(8) for _ in range(65))
                inner = bytes.fromhex(calldata(rng, sels).removeprefix("0x"))
                to = rng.choice(eps)
                # getNonce(sender, key 0): a user operation that passed validation consumed the nonce
                # even if its execution failed, so read it before every attempt
                nonce = int(anvil.rpc("eth_call", {"to": to, "data": "0x35567e1a" + ACCOUNT[2:].rjust(64, "0") + "0" * 64}), 16)
                data = handle_ops_calldata(ACCOUNT, inner, sig, ATTACKER, nonce)
            if i % 500 == 0:  # keep every sender funded over long runs (fees add up)
                for snd in senders:
                    anvil.rpc("anvil_setBalance", snd, hex(10**24))
            sender = senders[i % len(senders)] if to == ACCOUNT else ATTACKER
            tx = anvil.rpc("eth_sendTransaction", {"from": sender, "to": to, "data": data, "gas": hex(8_000_000)})
            out.calls += 1
            rcpt = receipt(anvil, tx)
            if rcpt is None or int(rcpt["status"], 16) != 1:
                continue
            trace = anvil.rpc("debug_traceTransaction", tx, {"tracer": "callTracer"})
            eff = effects_of(trace, ACCOUNT)
            if eff:
                out.effects += eff
                out.witness, out.mode = data, "random"
                if flagged and to == ACCOUNT:
                    out.flagged_pc = effect_pcs_reached(anvil, tx, code_hex, flagged)
                break  # one third-party effect decides both cases
    finally:
        anvil.rpc("evm_revert", snap)
        out.seconds = round(time.time() - t0, 2)
    out.value_moved = moves_value(out.effects)
    return out


def receipt(anvil: Anvil, tx: str, timeout: float = 5.0) -> dict | None:
    """The receipt of a sent transaction. anvil mines asynchronously: the receipt can be missing for a
    moment after eth_sendTransaction returns, so poll briefly (a missing receipt used to count as a
    failed call, which lost confirmations at random)."""
    t0 = time.time()
    while True:
        r = anvil.rpc("eth_getTransactionReceipt", tx)
        if r is not None or time.time() - t0 > timeout:
            return r
        time.sleep(0.01)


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
    ap.add_argument("--entrypoints", type=Path, default=None, help="directory with <address>.hex entry-point code")
    args = ap.parse_args(argv)
    recs = [json.loads(l) for l in args.results.read_text().splitlines() if l.strip()]
    addr_file = args.hex_dir / "addresses.json"
    lib_names = json.loads(addr_file.read_text()) if addr_file.exists() else {}
    eps = {}
    if args.entrypoints and args.entrypoints.exists():
        eps = {p.stem.lower(): p.read_text().strip() for p in args.entrypoints.glob("0x*.hex")}
    anvil = Anvil(args.anvil)
    summary = {"allow": [0, 0], "block": [0, 0]}  # [tested, effect observed]
    modes = {"guided": 0, "random": 0}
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
                o = run_one(anvil, name, v, code, selectors_of(args.work / name / "out"), budget, rng, libs, eps,
                            rec.get("witness") if v == "block" else None)
                summary[v][0] += 1
                summary[v][1] += bool(o.effects)
                if o.mode:
                    modes[o.mode] += 1
                fh.write(json.dumps(o.__dict__) + "\n")
                fh.flush()
                print(f"{name:40s} {v:6s} calls={o.calls:6d} effect={'yes' if o.effects else 'no '} {o.seconds}s", flush=True)
    finally:
        anvil.close()
    a, b = summary["allow"], summary["block"]
    print(json.dumps({"allow_tested": a[0], "allow_refuted": a[1], "block_tested": b[0], "block_confirmed": b[1],
                      "confirmed_guided": modes["guided"], "confirmed_random": modes["random"]}))


if __name__ == "__main__":
    main()
