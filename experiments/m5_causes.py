"""Causes of the executed edges that the replay (experiments.trace_edges) misses, on every allowed code.

The replay of trace_edges is repeated (same seed and calls) and compared with two corrections:
  * a block whose label lies past the end of the code is synthesized by Gigahorse (the call and return
    blocks around private functions, clones of a shared halting block). It can hold a statement that keeps
    the pc of another block, and trace_edges then takes it for that block. Here it is passed through, and a
    clone made only of a halting instruction stands for every block made only of that instruction;
  * trace_edges contracts every executed block without a TAC statement as if it only moved the stack. Here
    such a block is reported as lost when it holds any other instruction.
For each remaining edge: the call that takes it first, its selector, and whether its frame was reverted.

    python -m experiments.m5_causes --chain 10 --graphs DIR --names FILE --hex-dir HEX --out out.jsonl
"""
from __future__ import annotations

import argparse
import collections
import json
import random
from pathlib import Path

from experiments.e2_confirm import ACCOUNT, ATTACKER, DELEGATE, FUND, Anvil, calldata, receipt
from experiments.e2_real import bytecode_selectors, constant_addresses
from experiments.trace_edges import (CALLS, CREATES, _pc, _rows, basic_blocks, bb_of, contracted_edges,
                                     ends_in_revert, projected_edges, real_blocks)

HALT = {"STOP", "RETURN", "REVERT", "INVALID", "SELFDESTRUCT", "RETURNPRIVATE", "THROW"}
# instructions that leave no TAC statement: POP, JUMP, JUMPDEST, PUSH0..PUSH32, DUP, SWAP, PC, STOP
STACK_ONLY = {0x00, 0x50, 0x56, 0x58, 0x5B, *range(0x5F, 0xA0)}
EFFECTS = {0x54, 0x55, 0x5C, 0x5D, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFA, 0xFF, *range(0xA0, 0xA5)}


NAMES = {0x01: "ADD", 0x03: "SUB", 0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x14: "EQ", 0x15: "ISZERO", 0x16: "AND", 0x20: "SHA3",
         0x33: "CALLER", 0x34: "CALLVALUE", 0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x3D: "RETURNDATASIZE",
         0x3E: "RETURNDATACOPY", 0x51: "MLOAD", 0x52: "MSTORE", 0x54: "SLOAD", 0x55: "SSTORE", 0x57: "JUMPI", 0x5C: "TLOAD",
         0x5D: "TSTORE", 0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE", 0xF3: "RETURN", 0xF4: "DELEGATECALL", 0xF5: "CREATE2",
         0xFA: "STATICCALL", 0xFF: "SELFDESTRUCT", **{0xA0 + i: f"LOG{i}" for i in range(5)}}


def block_ops(code: bytes, starts: list[int], bb: int) -> list[int]:
    i = starts.index(bb)
    end, pc, ops = (starts[i + 1] if i + 1 < len(starts) else len(code)), bb, []
    while pc < end:
        ops.append(code[pc])
        pc += 1 + (code[pc] - 0x5F if 0x60 <= code[pc] <= 0x7F else 0)
    return ops


class Graph:
    def __init__(self, out: Path, code: bytes, starts: list[int]):
        self.n, self.starts, self.code = len(code), starts, code
        ops = {r[0]: r[1] for r in _rows(out, "TAC_Op")}
        self.ops, self.pcs = collections.defaultdict(list), collections.defaultdict(list)
        for s, b in _rows(out, "TAC_Block"):
            self.ops[b].append(ops.get(s))
            if _pc(s) < self.n:
                self.pcs[b].append(_pc(s))
        self.succ = collections.defaultdict(set)
        for a, b in _rows(out, "DV_Edge") + _rows(out, "DV_LocalEdge"):
            self.succ[a].add(b)
        exits = collections.defaultdict(set)
        for x, e in _rows(out, "DV_Exit"):
            exits[e].add(x)
        self.calls = set()
        for c, e, r in _rows(out, "DV_Call"):
            self.succ[c].add(e)
            self.calls.add(c)
            for x in exits[e]:
                self.succ[x].add(r)
        self.blocks = set(self.pcs) | set(self.succ) | {b for v in self.succ.values() for b in v}
        self.src = collections.defaultdict(set)
        for x in self.blocks:
            if not self.syn(x):
                self.src[bb_of(starts, _pc(x))].add(x)
                if self.pcs[x]:
                    self.src[bb_of(starts, max(self.pcs[x]))].add(x)
        todo, self.reach = [r[0] for r in _rows(out, "DV_Entry")] or ["0x0"], set()
        while todo:
            x = todo.pop()
            if x not in self.reach:
                self.reach.add(x)
                todo += self.succ[x]

    def syn(self, b: str) -> bool:
        return _pc(b) >= self.n

    def dead_ends(self) -> list[str]:
        """Reached blocks with no way out that do not end the frame."""
        return sorted(b for b in self.reach if not self.succ[b] and not set(self.ops[b]) & HALT)

    def cloned(self, bb: int) -> bool:
        """A reached synthesized block holds every instruction of the basic block (a clone under new ids)."""
        want = {NAMES[o] for o in block_ops(self.code, self.starts, bb) if o in NAMES}
        return any(self.syn(y) and want <= set(self.ops[y]) for y in self.reach)

    def has(self, a: int, b: int) -> str | None:
        """How the recovered graph contains the step from basic block a to basic block b, if it does."""
        halt = {0x00: "STOP", 0xFE: "INVALID"}.get(next(iter(set(block_ops(self.code, self.starts, b)) - {0x5B}), -1)) \
            if len(set(block_ops(self.code, self.starts, b)) - {0x5B}) == 1 else None
        first = {y for x in self.src[a] for y in self.succ[x]}
        seen, todo, via = set(), [(y, False) for y in first], None
        while todo:
            y, s = todo.pop()
            if y in seen:
                continue
            seen.add(y)
            if not self.syn(y):
                if bb_of(self.starts, _pc(y)) == b:
                    return "synthesized block" if s else "direct"
                if self.pcs[y]:  # a block that keeps none of its own statements is passed through as well
                    continue
            if halt and set(self.ops[y]) == {halt}:
                via = "clone of a halting block"
            todo += [(z, True) for z in self.succ[y]]
        return via


def frames_of(logs: list[dict], failed: bool) -> list[dict]:
    """The frames that run the delegate's code: jumps, visited pcs, and whether their state was reverted."""
    allf, stack, mine = [], [], []

    def push(own: bool) -> None:
        allf.append({"own": own, "parent": stack[-1] if stack else None, "jumps": [], "pcs": set(), "bad": False})
        stack.append(len(allf) - 1)

    push(True)
    for i, lg in enumerate(logs):
        d = lg["depth"]
        del stack[d:]
        while len(stack) < d:
            push(False)
        f, op = allf[stack[d - 1]], lg["op"]
        if lg.get("error") or op in ("REVERT", "INVALID"):
            f["bad"] = True
        if f["own"]:
            f["pcs"].add(lg["pc"])
            if op in ("JUMP", "JUMPI") and i + 1 < len(logs) and logs[i + 1]["depth"] == d:
                f["jumps"].append((lg["pc"], logs[i + 1]["pc"]))
        if op in CALLS and i + 1 < len(logs) and logs[i + 1]["depth"] == d + 1:
            st = lg.get("stack") or []
            push(len(st) >= 2 and int(st[-2], 16) in (int(ACCOUNT, 16), int(DELEGATE, 16)))
        elif op in CREATES and i + 1 < len(logs) and logs[i + 1]["depth"] == d + 1:
            push(False)
    allf[0]["bad"] |= failed
    for f in allf:  # a reverted ancestor undoes the frame; parents come first in the list
        if f["parent"] is not None and allf[f["parent"]]["bad"]:
            f["bad"] = True
        if f["own"]:
            mine.append(f)
    return mine


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--graphs", type=Path, required=True, help="folder with <name>/out")
    ap.add_argument("--names", type=Path, required=True)
    ap.add_argument("--hex-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--rpc-cache", default=None)
    ap.add_argument("--calls", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    a = ap.parse_args()
    names = sorted(set(a.names.read_text().split()))[a.shard::a.shards]
    codes = {n: (a.hex_dir / f"{n}.hex").read_text().strip().removeprefix("0x") for n in names}
    consts = {n: constant_addresses(c) for n, c in codes.items()}
    from collect.rpc import RpcClient
    addrs = sorted({x for v in consts.values() for x in v})
    got = RpcClient.from_env(a.chain, cache_path=a.rpc_cache).call_many("eth_getCode", [[x, "latest"] for x in addrs])
    code_at = {x: c.removeprefix("0x") for x, c in zip(addrs, got) if c and c != "0x" and not c.startswith("0xef0100")}
    anvil = Anvil("anvil")
    try:
        with a.out.open("w") as fh:
            for n in names:
                code = bytes.fromhex(codes[n])
                st, out = basic_blocks(code), a.graphs / n / "out"
                if not (out / "TAC_Block.csv").exists():
                    fh.write(json.dumps({"name": n, "chain": a.chain, "error": "no graph files"}) + "\n")
                    continue
                g, real, rec = Graph(out, code, st), real_blocks(out, st, len(code)), projected_edges(out, st, len(code))
                snap, first, visited, ok = anvil.rpc("evm_snapshot"), {}, {}, 0
                try:
                    anvil.rpc("anvil_setCode", DELEGATE, "0x" + codes[n])
                    for x in consts[n]:
                        if x in code_at:
                            anvil.rpc("anvil_setCode", x, "0x" + code_at[x])
                    anvil.rpc("anvil_setCode", ACCOUNT, "0xef0100" + DELEGATE.removeprefix("0x"))
                    anvil.rpc("anvil_setBalance", ACCOUNT, hex(FUND))
                    anvil.rpc("anvil_setBalance", ATTACKER, hex(10**24))
                    rng = random.Random(f"{a.seed}:{n}")
                    sels = bytecode_selectors(codes[n]) or ["0x00000000"]
                    for k in range(a.calls):
                        data = calldata(rng, sels)
                        tx = anvil.rpc("eth_sendTransaction", {"from": ATTACKER, "to": ACCOUNT, "data": data, "gas": hex(8_000_000)})
                        rc = receipt(anvil, tx)
                        if rc is None:
                            continue
                        good = int(rc["status"], 16) == 1
                        ok += good
                        tr = anvil.rpc("debug_traceTransaction", tx, {"disableStorage": True, "disableMemory": True,
                                                                      "disableStack": False, "enableMemory": False})
                        for j, f in enumerate(frames_of(tr.get("structLogs") or [], not good)):
                            info = {"call": k, "selector": data[:10], "frame": "top" if j == 0 else "self-call"}
                            for e in contracted_edges([f["jumps"]], st, real):
                                r = first.setdefault(e, {**info, "times": 0, "kept_frames": 0})
                                r["times"] += 1
                                r["kept_frames"] += not f["bad"]
                            for b in {bb_of(st, p) for p in f["pcs"]} - real:
                                r = visited.setdefault(b, {**info, "kept_frames": 0})
                                r["kept_frames"] += not f["bad"]
                finally:
                    anvil.rpc("evm_revert", snap)
                old = [e for e in sorted(first) if e not in rec and not ends_in_revert(code, st, e[1])]
                edges = [{"src": hex(x), "dst": hex(y), "cause": g.has(x, y), "dst_in_graph": bool(g.src[y]), **first[(x, y)]} for x, y in old]
                lost = []
                for b in sorted(visited):
                    ops = set(block_ops(code, st, b))
                    if ops - STACK_ONLY and not ends_in_revert(code, st, b):
                        lost.append({"block": hex(b), "cloned": g.cloned(b), "effect_ops": sorted(hex(o) for o in ops & EFFECTS), **visited[b]})
                fh.write(json.dumps({"name": n, "chain": a.chain, "succeeded": ok, "executed_edges": len(first), "old_missing": len(old),
                                     "missing": sum(e["cause"] is None for e in edges), "edges": edges, "lost_blocks": lost,
                                     "dead_ends": g.dead_ends()}) + "\n")
                fh.flush()
    finally:
        anvil.close()


if __name__ == "__main__":
    main()
