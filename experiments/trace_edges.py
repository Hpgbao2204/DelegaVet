"""Check Assumption 1 in execution (M5): every control transfer that a concrete run takes is an edge of
the graph that Gigahorse recovered.

For each code, a fresh EOA adopts the delegate on anvil (as in experiments.e2_confirm) and receives the
first N calls of the E2 random generator with the same seed, sent directly to the account. Each call is
traced with the struct logger (stack on, memory and storage off). In every frame that runs the delegate's
code (the account's own frames and its self-calls; not library or other contracts' frames) each JUMP or
JUMPI at pc p followed by pc t is an executed transition. Transitions are compared at the level of
basic blocks of the bytecode: the recovered graph (DV_Edge and DV_LocalEdge, all clones) is projected
through TAC_Block (statement -> block, statement ids carry the bytecode pc) onto pairs
(block of the last statement of B, block of the first statement of B'), plus consecutive basic blocks
inside one TAC block. A transition (BB(p), BB(t)) missing from the projection is a lost edge.

    python -m experiments.trace_edges --chain 10 --run runs/chain_10 --hex-dir data/chains/10/code/hex \
        --verdict allow --calls 200 --out out.jsonl --shard 0 --shards 4
"""

from __future__ import annotations

import argparse
import bisect
import csv
import json
import re
import random
import time
from pathlib import Path

from experiments.e2_confirm import ACCOUNT, ATTACKER, DELEGATE, FUND, Anvil, calldata, receipt
from experiments.e2_real import bytecode_selectors, constant_addresses

ENDS = {0x00, 0x56, 0x57, 0xF3, 0xFD, 0xFE, 0xFF}  # STOP JUMP JUMPI RETURN REVERT INVALID SELFDESTRUCT
CALLS = {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"}
CREATES = {"CREATE", "CREATE2"}


def basic_blocks(code: bytes) -> list[int]:
    """Start pcs of the basic blocks of the bytecode."""
    starts, pc, new = [], 0, True
    while pc < len(code):
        op = code[pc]
        if new or op == 0x5B:
            starts.append(pc)
        new = op in ENDS
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return starts


def ends_in_revert(code: bytes, starts: list[int], bb: int) -> bool:
    """The basic block ends with REVERT or INVALID: nothing it reaches is kept."""
    i = bisect.bisect_right(starts, bb)
    end = starts[i] if i < len(starts) else len(code)
    pc, last = bb, None
    while pc < end:
        last = code[pc]
        pc += 1 + (last - 0x5F if 0x60 <= last <= 0x7F else 0)
    return last in (0xFD, 0xFE)


def reachable_from(edges: set[tuple[int, int]], root: int) -> set[int]:
    succ: dict[int, list[int]] = {}
    for a, b in edges:
        succ.setdefault(a, []).append(b)
    seen, todo = {root}, [root]
    while todo:
        for b in succ.get(todo.pop(), []):
            if b not in seen:
                seen.add(b)
                todo.append(b)
    return seen


def bb_of(starts: list[int], pc: int) -> int:
    return starts[bisect.bisect_right(starts, pc) - 1]


def _pc(stmt: str) -> int:
    """Program counter of a TAC statement id: the first hex number of ids such as 0x2be, 0x2be0x32f
    (a context clone), 0x94cS0x707 (a split statement) or 0x1bd_0x0S0x8e."""
    return int(re.split(r"S|_|B|0x", stmt[2:], maxsplit=1)[0], 16)


def _rows(out: Path, name: str) -> list[list[str]]:
    f = out / f"{name}.csv"
    return [r for r in csv.reader(f.open(), delimiter="\t") if r] if f.exists() else []


def real_blocks(out: Path, starts: list[int], code_len: int) -> set[int]:
    """Basic blocks that hold at least one TAC statement."""
    return {bb_of(starts, pc) for stmt, _ in _rows(out, "TAC_Block") if (pc := _pc(stmt)) < code_len}


def projected_edges(out: Path, starts: list[int], code_len: int | None = None) -> set[tuple[int, int]]:
    """Recovered edges as basic-block pairs. Statements that Gigahorse synthesizes (ids past the end of
    the code) carry no program counter and are left out."""
    pcs: dict[str, list[int]] = {}
    for stmt, blk in _rows(out, "TAC_Block"):
        pc = _pc(stmt)
        if code_len is None or pc < code_len:
            pcs.setdefault(blk, []).append(pc)
    edges: set[tuple[int, int]] = set()
    for blk, ps in pcs.items():
        bbs = sorted({bb_of(starts, p) for p in ps})
        edges |= set(zip(bbs, bbs[1:]))  # basic blocks merged into one TAC block
    succ: dict[str, set[str]] = {}
    for a, b in _rows(out, "DV_Edge") + _rows(out, "DV_LocalEdge"):
        succ.setdefault(a, set()).add(b)
    # calls into private functions and the returns that match them (the context-sensitive supergraph)
    exits: dict[str, set[str]] = {}
    for x, e in _rows(out, "DV_Exit"):
        exits.setdefault(e, set()).add(x)
    for c, e, r in _rows(out, "DV_Call"):
        succ.setdefault(c, set()).add(e)
        for x in exits.get(e, ()):
            succ.setdefault(x, set()).add(r)
    # blocks made only of synthesized statements (the call and return blocks that Gigahorse puts between
    # the dispatcher and a public function) are passed through
    for a in pcs:
        seen, todo = set(), list(succ.get(a, ()))
        while todo:
            b = todo.pop()
            if b in seen:
                continue
            seen.add(b)
            if b in pcs:
                edges.add((bb_of(starts, max(pcs[a])), bb_of(starts, min(pcs[b]))))
            else:
                todo.extend(succ.get(b, ()))
    return edges


def jump_sequences(logs: list[dict]) -> list[list[tuple[int, int]]]:
    """The JUMP/JUMPI transitions of each frame that runs the delegate's code, in execution order."""
    seqs: list[list[tuple[int, int]]] = []
    stack: list[int | None] = [0]  # per depth: index of the frame's sequence, None if not the delegate
    seqs.append([])
    for i, lg in enumerate(logs):
        d = lg["depth"]
        del stack[d:]
        while len(stack) < d:
            stack.append(None)
        mine = stack[d - 1]
        op = lg["op"]
        if op in CALLS:
            st = lg.get("stack") or []
            tgt = int(st[-2], 16) if len(st) >= 2 else -1
            if tgt in (int(ACCOUNT, 16), int(DELEGATE, 16)):
                seqs.append([])
                stack.append(len(seqs) - 1)
            else:
                stack.append(None)
        elif op in CREATES:
            stack.append(None)
        elif mine is not None and op in ("JUMP", "JUMPI") and i + 1 < len(logs) and logs[i + 1]["depth"] == d:
            seqs[mine].append((lg["pc"], logs[i + 1]["pc"]))
    return seqs


def contracted_edges(seqs, starts: list[int], real: set[int]) -> set[tuple[int, int]]:
    """Executed edges between basic blocks that the decompiler keeps. A block made only of stack moves
    and a jump (a trampoline, a return stub) has no TAC statement, and the recovered graph goes past it:
    the executed path is contracted the same way."""
    out: set[tuple[int, int]] = set()
    for seq in seqs:
        last = None
        for pc, nxt in seq:
            a = bb_of(starts, pc)
            frm = a if a in real else last
            t = bb_of(starts, nxt)
            if t in real:
                if frm is not None:
                    out.add((frm, t))
                last = t
            else:
                last = frm
    return out


def transitions(logs: list[dict]) -> set[tuple[int, int]]:
    """JUMP/JUMPI transitions in the frames that run the delegate's code."""
    out: set[tuple[int, int]] = set()
    frames = [True]  # does the frame at depth k+1 run the delegate's code
    for i, lg in enumerate(logs):
        d = lg["depth"]
        del frames[d:]
        while len(frames) < d:
            frames.append(False)
        mine = frames[d - 1]
        op = lg["op"]
        if op in CALLS:
            st = lg.get("stack") or []
            tgt = int(st[-2], 16) if len(st) >= 2 else -1
            frames.append(tgt in (int(ACCOUNT, 16), int(DELEGATE, 16)))  # the account (designator) or D itself
        elif op in CREATES:
            frames.append(False)
        elif mine and op in ("JUMP", "JUMPI") and i + 1 < len(logs) and logs[i + 1]["depth"] == d:
            out.add((lg["pc"], logs[i + 1]["pc"]))
    return out


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--run", type=Path, required=True, help="chain run with shard_*/work and results.jsonl")
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--verdict", default="allow")
    ap.add_argument("--names", type=Path, default=None, help="restrict to these codes (one per line)")
    ap.add_argument("--calls", type=int, default=200)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--rpc-cache", default=None)
    ap.add_argument("--anvil", default="anvil")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    args = ap.parse_args(argv)
    recs = [json.loads(l) for l in (args.run / "results.jsonl").read_text().splitlines() if l.strip()]
    names = sorted(r["name"] for r in recs if r["verdict"] == args.verdict and not r.get("top"))
    if args.names:
        keep = {n.strip() for n in args.names.read_text().splitlines() if n.strip()}
        names = [n for n in names if n in keep]
    names = names[args.shard::args.shards]
    work = {}
    for s in sorted(args.run.glob("shard_*")):
        for n in names:
            if n not in work and (s / "work" / n / "out" / "TAC_Block.csv").exists():
                work[n] = s / "work" / n / "out"
    codes = {n: (args.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n in names}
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
            for n in names:
                if n not in work:
                    fh.write(json.dumps({"name": n, "chain": args.chain, "error": "no graph files"}) + "\n")
                    continue
                t0 = time.time()
                code = bytes.fromhex(codes[n])
                starts = basic_blocks(code)
                rec = projected_edges(work[n], starts, len(code))
                snap = anvil.rpc("evm_snapshot")
                seqs: list = []
                ok_calls = 0
                try:
                    anvil.rpc("anvil_setCode", DELEGATE, "0x" + codes[n])
                    for a in consts[n]:
                        if a in code_at:
                            anvil.rpc("anvil_setCode", a, "0x" + code_at[a])
                    anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
                    anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
                    anvil.rpc("anvil_setBalance", ATTACKER, hex(10**24))
                    rng = random.Random(f"{args.seed}:{n}")
                    sels = bytecode_selectors(codes[n]) or ["0x00000000"]
                    for _ in range(args.calls):
                        tx = anvil.rpc("eth_sendTransaction", {"from": ATTACKER, "to": ACCOUNT,
                                                               "data": calldata(rng, sels), "gas": hex(8_000_000)})
                        rc = receipt(anvil, tx)
                        if rc is None:
                            continue
                        ok_calls += int(rc["status"], 16) == 1
                        tr = anvil.rpc("debug_traceTransaction", tx, {"disableStorage": True, "disableMemory": True,
                                                                      "disableStack": False, "enableMemory": False})
                        seqs += jump_sequences(tr.get("structLogs") or [])
                finally:
                    anvil.rpc("evm_revert", snap)
                ex_bb = contracted_edges(seqs, starts, real_blocks(work[n], starts, len(code)))
                missing = sorted(ex_bb - rec)
                kept = [m for m in missing if not ends_in_revert(code, starts, m[1])]
                # Is the code behind a missing edge lost, or only the edge? A target block that the
                # recovered graph still reaches from the entry is analysed (through another edge).
                reach = reachable_from(rec, 0)
                lost = [m for m in kept if m[1] not in reach]
                fh.write(json.dumps({"name": n, "chain": args.chain, "calls": args.calls, "succeeded": ok_calls,
                                     "executed_edges": len(ex_bb), "recovered_edges": len(rec),
                                     "missing": len(missing), "missing_examples": [[hex(a), hex(b)] for a, b in missing[:5]],
                                     "missing_not_revert": len(kept),
                                     "missing_not_revert_examples": [[hex(a), hex(b)] for a, b in kept[:5]],
                                     "missing_target_unreached": len(lost),
                                     "missing_target_unreached_examples": [[hex(a), hex(b)] for a, b in lost[:5]],
                                     "seconds": round(time.time() - t0, 1)}) + "\n")
                fh.flush()
                print(f"{n[:24]} executed={len(ex_bb)} missing={len(missing)}", flush=True)
    finally:
        anvil.close()


if __name__ == "__main__":
    main()
