"""Build the program IR from the output of the Gigahorse client ``datalog/delegavet.dl``.

The client writes tab-separated relations (``DV_*.csv``) into the contract's output directory. Each
recognized guard becomes the guard of an edge; when one edge carries several guards they are chained
through fresh intermediate nodes, so that the atoms of all of them hold on the target.
"""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

from .atoms import normalize_const
from .ir import COMPUTED, Effect, EffectKind, Edge, Guard, GuardKind, Node, Program

KIND = {
    "caller==address": GuardKind.CALLER_EQ_ADDRESS,
    "caller==sload": GuardKind.CALLER_EQ_SLOAD,
    "caller==const": GuardKind.CALLER_EQ_CONST,
    "ecrecover==address": GuardKind.REC_EQ_ADDRESS,
    "ecrecover==sload": GuardKind.REC_EQ_SLOAD,
    "ecrecover==const": GuardKind.REC_EQ_CONST,
    "origin": GuardKind.ORIGIN,
}


def _rows(out: Path, name: str) -> list[list[str]]:
    for candidate in (out / f"{name}.csv", out / name):
        if candidate.exists():
            with candidate.open(newline="") as fh:
                return [row for row in csv.reader(fh, delimiter="\t") if row]
    return []


def load_program(out: Path, code_hash: str | None = None) -> tuple[Program, dict[str, list[str]]]:
    """Return the program and, per constant delegate-call target, the blocks that call it.
    Resolution must add each target's code to P (merge_library) or mark the calls as effects."""
    out = Path(out)
    blocks = {r[0] for r in _rows(out, "DV_Block")}
    entries = [r[0] for r in _rows(out, "DV_Entry")]
    if not blocks or not entries:
        raise ValueError(f"no decompiled graph in {out}")
    p = Program(entry="__entry__", code_hash=code_hash)
    p.nodes["__entry__"] = Node("__entry__")
    for b in blocks:
        p.nodes[b] = Node(b)
    for e in entries:
        p.edges.append(Edge("__entry__", e))

    bound = {r[0] for r in _rows(out, "DV_Bound")}
    nonzero = {(r[0], r[1], r[2]) for r in _rows(out, "DV_Nonzero")}
    guards: dict[tuple[str, str], set[Guard]] = defaultdict(set)
    for frm, to, kind, loc, k, call in _rows(out, "DV_Guard"):
        g = Guard(
            KIND[kind],
            location=None if loc == "-" else loc,
            constant=None if k == "-" else k,
            bound=call in bound,
            nonzero=(frm, call, loc) in nonzero,
        )
        guards[(frm, to)].add(g)

    for a, b in {(r[0], r[1]) for r in _rows(out, "DV_Edge")}:
        gs = sorted(guards.get((a, b), ()), key=lambda g: (g.kind.value, g.location or "", g.constant or ""))
        if len(gs) <= 1:
            p.edges.append(Edge(a, b, gs[0] if gs else None))
            continue
        prev = a
        for i, g in enumerate(gs):
            nxt = b if i == len(gs) - 1 else f"{a}->{b}#{i}"
            if nxt not in p.nodes:
                p.nodes[nxt] = Node(nxt)
            p.edges.append(Edge(prev, nxt, g))
            prev = nxt

    for b, kind in _rows(out, "DV_Effect"):
        p.nodes[b].effects.append(Effect(EffectKind(kind)))
    for (b,) in _rows(out, "DV_SelfCall"):
        p.nodes[b].selfcall = True
    for (b,) in _rows(out, "DV_Top"):
        p.nodes[b].top = True
    for b, loc in _rows(out, "DV_Write"):
        p.nodes[b].writes.append(COMPUTED if loc == "*" else loc)
    p.validation_success = {r[0] for r in _rows(out, "DV_ValidationSuccess")}
    for b, sel in _rows(out, "DV_BlockSelector"):
        p.block_selectors.setdefault(b, set()).add(sel)
    for row in _rows(out, "DV_StorSel"):
        b, loc = row[0], (row[1] if len(row) > 1 else "?")
        p.proxy_slots.setdefault(loc, []).append(b)
    p.storage_selected = bool(p.proxy_slots)
    p.dynamic_selected = bool(_rows(out, "DV_DynSel"))
    dcall_targets: dict[str, list[str]] = defaultdict(list)
    for b, k in _rows(out, "DV_DelegateConst"):
        dcall_targets[normalize_const(k)].append(b)
    p.validate()
    return p, dict(dcall_targets)


def mark_unresolved(program: Program, call_blocks: list[str]) -> None:
    """A delegate call whose target code is unknown runs code outside P: an effect."""
    for b in call_blocks:
        program.nodes[b].effects.append(Effect(EffectKind.DELEGATECALL, "unresolved constant target"))


def merge_library(program: Program, library: Program, prefix: str, call_blocks: list[str]) -> None:
    """Add the code of a constant delegate-call target to P: each calling block gets an edge to the
    library entry, and the library's terminal blocks return to the caller's successors."""
    rename = {n: f"{prefix}:{n}" for n in library.nodes}
    for n, node in library.nodes.items():
        program.nodes[rename[n]] = Node(rename[n], list(node.effects), list(node.writes), node.selfcall, node.top)
    for e in library.edges:
        program.edges.append(Edge(rename[e.src], rename[e.dst], e.guard))
    succs = program.succs()
    lib_succs = library.succs()
    exits = [rename[n] for n in library.nodes if not lib_succs[n]]
    for b in call_blocks:
        for e in succs.get(b, []):
            for x in exits:
                program.edges.append(Edge(x, e.dst))
        program.edges.append(Edge(b, rename[library.entry]))
    program.validation_success |= {rename[v] for v in library.validation_success}
    program.storage_selected |= library.storage_selected
    program.dynamic_selected |= library.dynamic_selected
    for loc, blocks in library.proxy_slots.items():
        program.proxy_slots.setdefault(loc, []).extend(rename[b] for b in blocks)
