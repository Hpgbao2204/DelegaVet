"""Build the program IR from the output of the Gigahorse client ``datalog/delegavet.dl``.

The client writes tab-separated relations (``DV_*.csv``) into the contract's output directory. Each
recognized guard becomes the guard of an edge; when one edge carries several guards they are chained
through fresh intermediate nodes, so that the atoms of all of them hold on the target.
"""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

from .atoms import normalize_const
from .ir import COMPUTED, COMPUTED_T, Effect, EffectKind, Edge, Guard, GuardKind, Node, Program

KIND = {
    "caller==address": GuardKind.CALLER_EQ_ADDRESS,
    "caller==sload": GuardKind.CALLER_EQ_SLOAD,
    "caller-member": GuardKind.CALLER_MEMBER,
    "caller==const": GuardKind.CALLER_EQ_CONST,
    "ecrecover==address": GuardKind.REC_EQ_ADDRESS,
    "ecrecover==sload": GuardKind.REC_EQ_SLOAD,
    "ecrecover==const": GuardKind.REC_EQ_CONST,
    "origin": GuardKind.ORIGIN,
    "module-gate": GuardKind.MODULE_GATE,
    "nested1271==sload": GuardKind.NESTED1271_EQ_SLOAD,
    "ecrecover-member": GuardKind.REC_MEMBER,
}


def _rows(out: Path, name: str) -> list[list[str]]:
    for candidate in (out / f"{name}.csv", out / name):
        if candidate.exists():
            with candidate.open(newline="") as fh:
                return [row for row in csv.reader(fh, delimiter="\t") if row]
    return []


MAX_CALL_DEPTH = 8
MAX_NODES = 300_000


def load_program(out: Path, code_hash: str | None = None, call_strings: bool = True,
                 delegated: bool = True) -> tuple[Program, dict[str, list[str]]]:
    """Return the program and, per constant delegate-call target, the blocks that call it.
    Resolution must add each target's code to P (merge_library) or mark the calls as effects.

    With call strings (default, when the client exported the call structure), private functions are
    cloned per calling context so that a return goes back only to its own call site. Recursion, depth
    above MAX_CALL_DEPTH, or more than MAX_NODES clones fall back to the context-insensitive graph,
    which is sound but merges all callers of a shared function."""
    out = Path(out)
    calls_rows = _rows(out, "DV_Call") if call_strings else []
    reason = "disabled" if not call_strings else "no_private_calls"
    if calls_rows:
        try:
            return _load(out, code_hash, calls_rows, delegated)
        except _Fallback as exc:
            reason = exc.reason
    p, targets = _load(out, code_hash, [], delegated)
    p.cs_fallback = reason
    return p, targets


class _Fallback(Exception):
    """Why call strings were given up: "cap" (more than MAX_NODES clones) or "safety_net" (a block
    with an effect, write, self call or guard source was not reached by the expansion)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# Gigahorse writes the opcode INVALID (and a jump to a target that always fails) as THROW
HALTING = frozenset({"STOP", "RETURN", "REVERT", "INVALID", "THROW", "SELFDESTRUCT"})


def dead_ends(out: Path) -> set[str]:
    """Blocks that the recovered graph reaches, that have no successor, and that do not end the frame.

    DV_Top only covers blocks whose last statement is a jump. When Gigahorse cannot follow a public
    function, the dispatcher's branch enters a synthesized block with no jump and no way out, and the
    code behind it is absent from the graph. The code continues there, so the block is unresolved."""
    ops: dict[str, set[str]] = defaultdict(set)
    op_of = {r[0]: r[1] for r in _rows(out, "TAC_Op")}
    if not op_of:  # facts written without the TAC tables (unit tests)
        return set()
    for stmt, b in _rows(out, "TAC_Block"):
        ops[b].add(op_of.get(stmt, ""))
    succ: dict[str, set[str]] = defaultdict(set)
    for rel in ("DV_Edge", "DV_LocalEdge"):
        for a, b in _rows(out, rel):
            succ[a].add(b)
    exits: dict[str, set[str]] = defaultdict(set)
    for x, e in _rows(out, "DV_Exit"):
        exits[e].add(x)
    for c, e, r in _rows(out, "DV_Call"):
        succ[c].add(e)
        for x in exits[e]:
            succ[x].add(r)
    seen, todo = set(), [r[0] for r in _rows(out, "DV_Entry")]
    while todo:
        b = todo.pop()
        if b not in seen:
            seen.add(b)
            todo += succ[b]
    return {b for b in seen if not succ[b] and not ops[b] & HALTING}


def _load(out: Path, code_hash: str | None, calls_rows: list[list[str]],
          delegated: bool = True) -> tuple[Program, dict[str, list[str]]]:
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
    # ERC-1271: signature checks whose digest is computed from the queried hash, and nested queries to a
    # stored key that pass that hash on
    hashdep = {r[0] for r in _rows(out, "DV_HashBound")} | {r[0] for r in _rows(out, "DV_NestedHash")}
    nonzero = {(r[0], r[1], r[2]) for r in _rows(out, "DV_Nonzero")}
    guards: dict[tuple[str, str], set[Guard]] = defaultdict(set)
    for frm, to, kind, loc, k, call in _rows(out, "DV_Guard"):
        g = Guard(
            KIND[kind],
            location=None if loc == "-" else loc,
            constant=None if k == "-" else k,
            bound=call in bound,
            nonzero=(frm, call, loc) in nonzero,
            hashdep=call in hashdep,
        )
        guards[(frm, to)].add(g)

    calls: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for c, e, r in calls_rows:
        calls[c].append((e, r))
    exits: dict[str, set[str]] = defaultdict(set)
    for x, e in _rows(out, "DV_Exit") if calls_rows else []:
        exits[x].add(e)
    global_edges = {(r[0], r[1]) for r in _rows(out, "DV_Edge")}
    reentry = {r[0] for r in _rows(out, "DV_SelfDelegate")}
    if calls_rows:
        # Every supergraph edge except calls and the returns that match them is context-preserving:
        # local edges and the dispatcher's jumps into public functions alike. Calls and returns are
        # added per context below.
        call_edges = {(c, e) for c, pairs in calls.items() for e, _ in pairs}
        rets_of_entry: dict[str, set[str]] = defaultdict(set)
        for c, pairs in calls.items():
            for e, r in pairs:
                rets_of_entry[e].add(r)
        return_edges = {(x, r) for x, es in exits.items() for e in es for r in rets_of_entry.get(e, ())}
        local = {(r[0], r[1]) for r in _rows(out, "DV_LocalEdge")}
        raw = {(a, b) for (a, b) in (global_edges | local) if (a, b) not in call_edges
               and (a, b) not in return_edges and not (a in calls and (a, b) in local)}
    else:
        raw = set(global_edges)
        raw |= {(b, e) for b in reentry for e in entries}  # re-enter the dispatcher, same context
    # Branches that cannot be taken by a delegated account: P is analysed as the code a 7702 account runs,
    # and EXTCODE* of such an account return its 23-byte designator 0xef0100 || D. Analysed as an
    # ordinary contract (delegated=False), both edges stay.
    if delegated:
        raw -= {(r[0], r[1]) for r in _rows(out, "DV_Infeasible")}
    # Split each block that jumps on a phi of conditions into one copy per predecessor, so the operand
    # that holds on that path guards the copy's outgoing edge (guards combined with "or").
    phi: dict[str, dict[tuple[str, str], set[Guard]]] = defaultdict(lambda: defaultdict(set))
    for d, frm, to, kind, loc, k, call in _rows(out, "DV_PhiGuard"):
        phi[frm][(d, to)].add(Guard(KIND[kind], location=None if loc == "-" else loc,
                                    constant=None if k == "-" else k, bound=call in bound,
                                    nonzero=(frm, call, loc) in nonzero, hashdep=call in hashdep))
    # the 7702-prefix comparison as a phi operand: split the block per predecessor like a phi guard, then
    # drop the infeasible edge of the copy for that operand (delegated code only)
    phi_infeasible = {(r[0], r[1], r[2]) for r in _rows(out, "DV_PhiInfeasible")} if delegated else set()
    for d, b, o in phi_infeasible:
        phi[b].setdefault((d, o), set())
    clones: dict[str, list[str]] = {}
    for b, by_pred in phi.items():
        if b in calls or b in exits:
            continue
        preds = sorted(a for a, x in raw if x == b)
        succs = sorted(y for x, y in raw if x == b)
        if not preds:
            continue
        ds = {d for d, _ in by_pred}
        if not ds <= set(preds) and len(preds) == 1:
            # The phi sits in the single predecessor pb and the jump on it in b (pb -> b straight line):
            # split pb and b together, one copy of the pair per predecessor of pb.
            pb = preds[0]
            pb_preds = sorted(a for a, x in raw if x == pb)
            pb_succs = [y for x, y in raw if x == pb]
            if (ds <= set(pb_preds) and pb_succs == [b] and pb not in calls and pb not in exits
                    and pb not in clones and pb not in phi):
                clones[pb], clones[b] = [], []
                raw -= {(a, pb) for a in pb_preds} | {(pb, b)} | {(b, y) for y in succs}
                for a in pb_preds:
                    c1, c2 = f"{pb}@{a}", f"{b}@{a}"
                    clones[pb].append(c1)
                    clones[b].append(c2)
                    p.nodes[c1], p.nodes[c2] = Node(c1), Node(c2)
                    raw |= {(a, c1), (c1, c2)}
                    guards[(a, c1)] |= guards.get((a, pb), set())
                    guards[(c1, c2)] |= guards.get((pb, b), set())
                    for y in succs:
                        raw.add((c2, y))
                        guards[(c2, y)] |= guards.get((b, y), set()) | by_pred.get((a, y), set())
                continue
        clones[b] = []
        raw -= {(a, b) for a in preds} | {(b, y) for y in succs}
        for a in preds:
            c = f"{b}@{a}"
            clones[b].append(c)
            p.nodes[c] = Node(c)
            raw.add((a, c))
            guards[(a, c)] |= guards.get((a, b), set())
            for y in succs:
                raw.add((c, y))
                guards[(c, y)] |= guards.get((b, y), set()) | by_pred.get((a, y), set())

    for d, b, o in phi_infeasible:
        raw.discard((f"{b}@{d}", o))

    from .atoms import Atom

    tags: dict[tuple[str, str], set] = defaultdict(set)
    # a phi that selects the allocation a guard reads (e.g. root key vs registered key): tag the path
    for d, b, v in _rows(out, "DV_PhiTag"):
        tags[(d, b)].add(Atom("val", f"{v}=@{d}"))
        for cl in clones.get(b, []):
            if cl == f"{b}@{d}":
                tags[(d, cl)].add(Atom("val", f"{v}=@{d}"))
    cguards: dict[tuple[str, str], set] = defaultdict(set)
    for frm, to, kind, loc, pv, d, call in _rows(out, "DV_CondGuard"):
        cg = (pv, f"@{d}", Guard(KIND[kind], location=None if loc == "-" else loc, bound=call in bound,
                                 hashdep=call in hashdep))
        cguards[(frm, to)].add(cg)
        for cl in clones.get(frm, []):  # a split source block: each copy keeps the conditional guard
            cguards[(cl, to)].add(cg)
    for d, b, v, c in _rows(out, "DV_PhiConst"):
        tags[(d, b)].add(Atom("val", f"{v}={c}"))
        for cl in clones.get(b, []):  # a split phi block keeps the tag on its own incoming edge
            if cl == f"{b}@{d}":
                tags[(d, cl)].add(Atom("val", f"{v}={c}"))
    vreq: dict[tuple[str, str], tuple] = {}
    ambiguous: set[tuple[str, str]] = set()
    for frm, to, v, c, eq in _rows(out, "DV_ValGuard"):
        key, req = (frm, to), (v, c, eq == "1")
        if key in vreq and vreq[key] != req:
            ambiguous.add(key)  # several tested values on one edge: do not prune there
        vreq[key] = req
    # JUMPI(add(x, k)): the jump is taken iff x != -k mod 2^256 (bytes4 checks written as an addition)
    for b, t, f, v, k in _rows(out, "DV_AddTest"):
        y = hex((-int(k, 16)) % (1 << 256))
        for key, req in (((b, t), (v, y, False)), ((b, f), (v, y, True))):
            if key in vreq and vreq[key] != req:
                ambiguous.add(key)
            vreq[key] = req
    for key in ambiguous:
        vreq.pop(key, None)

    for a, b in raw:
        gs = sorted(guards.get((a, b), ()), key=lambda g: (g.kind.value, g.location or "", g.constant or ""))
        tg, vr = frozenset(tags.get((a, b), ())), vreq.get((a, b))
        cgs = tuple(sorted(cguards.get((a, b), ()), key=repr))
        if len(gs) <= 1:
            p.edges.append(Edge(a, b, gs[0] if gs else None, tg, vr, cgs))
            continue
        prev = a
        for i, g in enumerate(gs):
            last = i == len(gs) - 1
            nxt = b if last else f"{a}->{b}#{i}"
            if nxt not in p.nodes:
                p.nodes[nxt] = Node(nxt)
            p.edges.append(Edge(prev, nxt, g, tg if last else frozenset(), vr if last else None, cgs if last else ()))
            prev = nxt

    for b, kind in _rows(out, "DV_Effect"):
        p.nodes[b].effects.append(Effect(EffectKind(kind)))
    for (b,) in _rows(out, "DV_Deposit"):
        p.nodes[b].effects.append(Effect(EffectKind.DEPOSIT))
    for b, loc in _rows(out, "DV_ModuleCall"):  # the note names the location that selects the module
        p.nodes[b].effects.append(Effect(EffectKind.MODULE, loc))
        p.extra_locations.add(loc)
    for b, kind, loc in _rows(out, "DV_Answer"):  # ERC-1271 answers (see EffectKind.ANSWER)
        note = "" if kind == "const" else kind if kind in ("var", "cond") else f"{kind}:{loc}"
        if Effect(EffectKind.ANSWER, note) not in p.nodes[b].effects:
            p.nodes[b].effects.append(Effect(EffectKind.ANSWER, note))
    for b, kind, loc, k, call in _rows(out, "DV_AnswerGuard"):  # the answer is magic only if the test holds
        p.nodes[b].answer_guards.append(Guard(KIND[kind], location=None if loc == "-" else loc,
                                              constant=None if k == "-" else k, bound=call in bound,
                                              hashdep=call in hashdep))
    for (b,) in _rows(out, "DV_SelfCall"):
        p.nodes[b].selfcall = True
    for (b,) in _rows(out, "DV_Top"):
        p.nodes[b].top = True
    for b in dead_ends(out) - {r[0] for r in _rows(out, "DV_Top")}:
        p.nodes[b].top = p.nodes[b].dead_end = True
    for b, loc in _rows(out, "DV_Write"):
        p.nodes[b].writes.append(COMPUTED if loc == "*" else (COMPUTED_T if loc == "t*" else loc))
    p.validation_success = {r[0] for r in _rows(out, "DV_ValidationSuccess")}
    p.reverts = {r[0] for r in _rows(out, "DV_Revert")}
    p.var_effects = {r[0] for r in _rows(out, "DV_VarEffect")}
    for b, sel in _rows(out, "DV_BlockSelector"):
        p.block_selectors.setdefault(b, set()).add(sel)
    for row in _rows(out, "DV_StorSel"):
        b, loc = row[0], (row[1] if len(row) > 1 else "?")
        p.proxy_slots.setdefault(loc, []).append(b)
    p.storage_selected = bool(p.proxy_slots)
    p.dynamic_selected = bool(_rows(out, "DV_DynSel"))
    for b, cs in clones.items():  # the copies of a split block carry its attributes
        src = p.nodes[b]
        for c in cs:
            n = p.nodes[c]
            n.effects, n.writes, n.selfcall, n.top = list(src.effects), list(src.writes), src.selfcall, src.top
            n.dead_end = src.dead_end
            n.answer_guards = list(src.answer_guards)
            if b in p.block_selectors:
                p.block_selectors[c] = set(p.block_selectors[b])
            if b in p.validation_success:
                p.validation_success.add(c)
            if b in p.reverts:
                p.reverts.add(c)
            if b in p.var_effects:
                p.var_effects.add(c)
        src.effects, src.writes, src.selfcall = [], [], False  # the original is now unreachable
    dcall_targets: dict[str, list[str]] = defaultdict(list)
    for b, k in _rows(out, "DV_DelegateConst"):
        dcall_targets[normalize_const(k)].append(b)
    p.validate()
    if calls_rows:
        q, clone_of = _expand_call_strings(p, calls, exits, reentry, entries)
        if not _keeps_relevant_blocks(out, code_hash, q, delegated):
            raise _Fallback("safety_net")
        p = q
        dcall_targets = {k: [c for b in bs for c in clone_of.get(b, [])] for k, bs in dcall_targets.items()}
    return p, dict(dcall_targets)


def _keeps_relevant_blocks(out: Path, code_hash: str | None, q: Program, delegated: bool = True) -> bool:
    """Safety net: call strings may only remove infeasible paths. If any block with an effect, a write,
    a self-call, or a guard source that the context-insensitive graph reaches is unreachable in the
    cloned graph, the expansion lost an edge kind it does not model: use the context-insensitive graph."""
    from .facts import infer

    ci, _ = _load(out, code_hash, [], delegated)
    reach_ci = {n for (n, _) in infer(ci).reachable}
    reach_cs = {n.split("|")[0] for (n, _) in infer(q).reachable}
    relevant = {n for n, node in ci.nodes.items() if node.effects or node.writes or node.selfcall}
    relevant |= {e.src for e in ci.edges if e.guard is not None}
    return not ((relevant & reach_ci) - reach_cs)


def _recursive_entries(p: Program, calls: dict[str, list[tuple[str, str]]]) -> set[str]:
    """Entries of private functions that lie on a cycle of the call graph (recursive SCCs)."""
    succs = p.succs()
    body_calls: dict[str, set[str]] = {}
    callees = {e for pairs in calls.values() for e, _ in pairs}
    for e in callees:
        seen, stack, out = {e}, [e], set()
        while stack:
            n = stack.pop()
            for entry, _ in calls.get(n, []):
                out.add(entry)
            for ed in succs.get(n, []):
                if ed.dst not in seen:
                    seen.add(ed.dst)
                    stack.append(ed.dst)
        body_calls[e] = out
    # Tarjan's strongly connected components over the callee graph
    index, low, on, stack, rec, counter = {}, {}, set(), [], set(), [0]

    def strong(v: str) -> None:
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        on.add(v)
        for w in body_calls.get(v, ()):
            if w not in index:
                strong(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or v in body_calls.get(v, ()):
                rec.update(comp)

    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old_limit, 10 * len(body_calls) + 1000))
    try:
        for v in body_calls:
            if v not in index:
                strong(v)
    finally:
        sys.setrecursionlimit(old_limit)
    return rec


SHARED = "@shared"


def _expand_call_strings(p: Program, calls: dict[str, list[tuple[str, str]]],
                         exits: dict[str, set[str]], reentry: set[str] = frozenset(),
                         entries: list[str] = ()) -> tuple[Program, dict[str, list[str]]]:
    """Clone nodes per call string: a call site pushes itself, an exit of the callee pops and returns
    only to the return block of that site.

    Partial context sensitivity: a function in a recursive SCC of the call graph, or a call beyond
    MAX_CALL_DEPTH, goes to ONE shared, context-insensitive copy (context ("@shared",)). Its entry
    receives the classes of every call site that reaches it, from any clone, and its exits return to
    all of those sites. This over-approximates the paths, so it stays sound."""
    succs = p.succs()
    recursive = _recursive_entries(p, calls)
    q = Program(entry=p.entry, code_hash=p.code_hash, context_sensitive=True)
    q.storage_selected, q.dynamic_selected = p.storage_selected, p.dynamic_selected
    q.extra_locations = set(p.extra_locations)
    clone_of: dict[str, list[str]] = defaultdict(list)
    shared_callers: dict[str, set[tuple[str, tuple[str, ...]]]] = defaultdict(set)  # entry -> (site, ctx)
    shared_exits: dict[str, set[str]] = defaultdict(set)  # entry -> exit blocks visited in the shared copy

    def name(n: str, ctx: tuple[str, ...]) -> str:
        return n if not ctx else f"{n}|{'.'.join(ctx)}"

    def visit(n: str, ctx: tuple[str, ...]) -> str:
        nm = name(n, ctx)
        if nm not in q.nodes:
            src = p.nodes[n]
            q.nodes[nm] = Node(nm, list(src.effects), list(src.writes), src.selfcall, src.top, list(src.answer_guards),
                              src.dead_end)
            clone_of[n].append(nm)
            work.append((n, ctx))
            if len(q.nodes) > MAX_NODES:
                raise _Fallback("cap")
        return nm

    def ret_to(site: str, sctx: tuple[str, ...], entry: str, exit_name: str) -> None:
        for e2, ret in calls.get(site, []):
            if e2 == entry:
                q.edges.append(Edge(exit_name, visit(ret, sctx)))

    work: list[tuple[str, tuple[str, ...]]] = []
    visit(p.entry, ())
    while work:
        n, ctx = work.pop()
        src = name(n, ctx)
        for e in succs[n]:
            q.edges.append(Edge(src, visit(e.dst, ctx), e.guard, e.tags, e.vreq, e.cguards))
        for entry, ret in calls.get(n, []):
            if entry in recursive or len(ctx) >= MAX_CALL_DEPTH or n in ctx:
                q.edges.append(Edge(src, visit(entry, (SHARED,))))
                if (n, ctx) not in shared_callers[entry]:
                    shared_callers[entry].add((n, ctx))
                    for x in shared_exits[entry]:  # exits already seen return to this caller too
                        ret_to(n, ctx, entry, name(x, (SHARED,)))
            else:
                q.edges.append(Edge(src, visit(entry, ctx + (n,))))
        if n in reentry:  # self delegate call: the dispatcher again, at top level, same frame context
            for e in entries:
                q.edges.append(Edge(src, visit(e, ())))
        if n in exits and ctx:
            if ctx == (SHARED,):
                for entry in exits[n]:
                    shared_exits[entry].add(n)
                    for site, sctx in list(shared_callers[entry]):
                        ret_to(site, sctx, entry, src)
            else:
                site = ctx[-1]
                for entry, ret in calls.get(site, []):
                    if entry in exits[n]:
                        q.edges.append(Edge(src, visit(ret, ctx[:-1])))
    for b, nms in clone_of.items():
        if b in p.block_selectors:
            for nm in nms:
                q.block_selectors[nm] = set(p.block_selectors[b])
        if b in p.validation_success:
            q.validation_success.update(nms)
        if b in p.reverts:
            q.reverts.update(nms)
        if b in p.var_effects:
            q.var_effects.update(nms)
    for loc, bs in p.proxy_slots.items():
        q.proxy_slots[loc] = [nm for b in bs for nm in clone_of.get(b, [])]
    q.cs_shared = len(shared_callers)
    q.validate()
    return q, clone_of


def mark_unresolved(program: Program, call_blocks: list[str]) -> None:
    """A delegate call whose target code is unknown runs code outside P: an effect."""
    for b in call_blocks:
        program.nodes[b].effects.append(Effect(EffectKind.DELEGATECALL, "unresolved constant target"))


def merge_library(program: Program, library: Program, prefix: str, call_blocks: list[str]) -> None:
    """Add the code of a constant delegate-call target to P: each calling block gets an edge to the
    library entry, and the library's terminal blocks return to the caller's successors."""
    rename = {n: f"{prefix}:{n}" for n in library.nodes}
    for n, node in library.nodes.items():
        program.nodes[rename[n]] = Node(rename[n], list(node.effects), list(node.writes), node.selfcall, node.top,
                                         list(node.answer_guards), node.dead_end)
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
    # a revert in the library ends only the delegate-call frame (the caller continues): not a frame end
    # here; its effects keep their kind
    program.var_effects |= {rename[v] for v in library.var_effects}
    program.storage_selected |= library.storage_selected
    program.dynamic_selected |= library.dynamic_selected
    for loc, blocks in library.proxy_slots.items():
        program.proxy_slots.setdefault(loc, []).extend(rename[b] for b in blocks)
