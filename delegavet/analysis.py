"""Validation composition, writer closure, and the code-level verdict (equations compose, closure, auth, vcode)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from .atoms import ENTRY_POINTS, SIG, SIGW, Atom, authority_atoms, cst
from .facts import EXT, Facts, infer
from .ir import Program, write_targets
from .options import FULL, Options


class Verdict(IntEnum):
    """Ordered so that max() combines verdicts (equation final)."""

    ALLOW = 0
    UNDECIDED = 1
    BLOCK = 2

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.name.lower()


@dataclass
class CodeResult:
    verdict: Verdict
    facts: Facts
    composed: dict[tuple[str, str], frozenset[Atom]]
    owner_locations: frozenset[str]  # O
    key_locations: frozenset[str]  # S_key
    effects: list[tuple[str, str]]  # reachable (node, context) pairs with an effect
    unauthorized: list[tuple[str, str]]  # E^-
    reasons: list[str] = field(default_factory=list)
    disjuncts: dict[tuple[str, str], tuple[frozenset[Atom], ...]] | None = None  # composed path sets
    mem_locations: frozenset[str] = frozenset()  # S_mem: owner-installed mappings whose membership authorizes


def storage_locations(facts: Facts) -> frozenset[str]:
    """Sloc_P: locations that appear in guards, plus resolved proxy slots."""
    return frozenset(a.arg for a in facts.universe if a.kind in ("key", "mem")) | frozenset(facts.program.extra_locations)


def compose(
    facts: Facts, entry_points: frozenset[str] = ENTRY_POINTS, opts: Options = FULL
) -> dict[tuple[str, str], frozenset[Atom]]:
    """Fc(n, k): add the facts common to all validation success nodes to effects guarded only by cst(E).

    With composition disabled (ablation), the entry-point guard is trusted outright, as an exemption.
    """
    program = facts.program
    all_auth = authority_atoms(storage_locations(facts))
    eps = {cst(e) for e in entry_points}
    if not opts.composition:
        return {nk: (facts[nk] | {SIG}) if facts[nk] & eps else facts[nk] for nk in facts.reachable}
    success = [v for v in program.validation_success if facts.is_reachable(v, EXT)]
    if success:
        validated = facts.universe
        for v in success:
            validated = validated & facts[(v, EXT)]
    else:
        validated = frozenset()  # no successful validation path: composition contributes nothing
    out: dict[tuple[str, str], frozenset[Atom]] = {}
    for nk in facts.reachable:
        f = facts[nk]
        if (f & eps) and not (f & all_auth):
            f = f | validated
        out[nk] = f
    return out


def writer_closure(
    facts: Facts, composed: dict[tuple[str, str], frozenset[Atom]], opts: Options = FULL
) -> frozenset[str]:
    """O = gfp(Psi): keep a location only if every reachable writer holds an authority atom relative to O."""
    program = facts.program
    locations = storage_locations(facts)
    if not opts.writer_closure:
        return locations
    writers: dict[str, list[tuple[str, str]]] = {s: [] for s in locations}
    for (n, ctx) in facts.reachable:
        for loc in program.nodes[n].writes:
            for s in write_targets(loc, writers):
                writers[s].append((n, ctx))
    O = set(locations)
    changed = True
    while changed:
        changed = False
        auth = authority_atoms(O)
        for s in sorted(O):
            if any(not (composed[w] & auth) for w in writers[s]):
                O.discard(s)
                changed = True
                break
    return frozenset(O)


def _compose_paths(facts: Facts, paths, entry_points, opts):
    """Composition per path fact set; validated facts are those common to every path of every success node."""
    eps = {cst(e) for e in entry_points}
    all_auth = authority_atoms(storage_locations(facts))
    if not opts.composition:
        return {nk: tuple((d | {SIG}) if d & eps else d for d in ps) for nk, ps in paths.items()}
    success = [v for v in facts.program.validation_success if facts.is_reachable(v, EXT)]
    validated = facts.universe
    for v in success:
        for d in paths[(v, EXT)]:
            validated = validated & d
    if not success:
        validated = frozenset()
    return {nk: tuple((d | validated) if (d & eps) and not (d & all_auth) else d for d in ps) for nk, ps in paths.items()}


def _closure_paths(facts: Facts, disj, opts) -> frozenset[str]:
    program = facts.program
    locations = storage_locations(facts)
    if not opts.writer_closure:
        return locations
    writers: dict[str, list[tuple[str, str]]] = {s: [] for s in locations}
    for (n, ctx) in facts.reachable:
        for loc in program.nodes[n].writes:
            for s in write_targets(loc, writers):
                writers[s].append((n, ctx))
    O = set(locations)
    changed = True
    while changed:
        changed = False
        auth = authority_atoms(O)
        for s in sorted(O):
            if any(not (d & auth) for w in writers[s] for d in disj[w]):
                O.discard(s)
                changed = True
                break
    return frozenset(O)


def _has_effect(program: Program, node: str, ctx: str) -> bool:
    """A caller-funded deposit (EffectKind.DEPOSIT) is not an effect in the external context; in a self
    frame its value comes from the account's balance, so it is one there."""
    from .ir import EffectKind

    return any(not (e.kind is EffectKind.DEPOSIT and ctx == EXT) for e in program.nodes[node].effects)


def _only_module_calls(program: Program, node: str, owner_locations: frozenset[str] = frozenset()) -> bool:
    """Every effect at the node calls a module whose selecting location only the owner can write (in O):
    its behaviour depends on code the owner installed, so an unauthorized call is undecided. A module
    location writable without owner authority lets anyone install a module: the effect stays a block."""
    from .ir import EffectKind

    effs = program.nodes[node].effects
    return bool(effs) and all(e.kind is EffectKind.MODULE and e.note in owner_locations for e in effs)


def postdom_lifts(program: Program, nodes) -> tuple[dict[str, list], set[str]]:
    """Guards that post-dominate each node on the paths that end the frame without a revert.

    State changes of a frame (with its subcalls) persist only if the frame exits without reverting, so
    an effect at n matters only on paths n ->* successful exit; every guard edge on all such paths holds
    whenever the effect persists. Successful exits: nodes without successors that are not REVERT/INVALID
    (unresolved flow counts as success). Returns node -> guards on its post-dominator chain, and the set
    of nodes from which no successful exit is reachable (whose effects never persist)."""
    succs = program.succs()
    sinks = [n for n, es in succs.items() if (not es and n not in program.reverts) or program.nodes[n].top]
    preds: dict[str, list[tuple[str, object]]] = {n: [] for n in program.nodes}
    for e in program.edges:
        preds[e.dst].append((e.src, e))
    # co-reachability of a successful exit
    alive, stack = set(sinks), list(sinks)
    while stack:
        n = stack.pop()
        for m, _ in preds[n]:
            if m not in alive:
                alive.add(m)
                stack.append(m)
    # graph on alive nodes with every guarded edge subdivided by an edge node; dominators of the
    # reversed graph from a virtual exit X (Cooper, Harvey, Kennedy)
    X = ("X",)
    rsucc: dict = {X: list(sinks)}  # reversed edges: from v towards its predecessors
    guard_of: dict = {}
    for e in program.edges:
        if e.src in alive and e.dst in alive:
            if e.guard is not None:
                g = ("E", id(e))
                guard_of[g] = e.guard
                rsucc.setdefault(e.dst, []).append(g)
                rsucc.setdefault(g, []).append(e.src)
            else:
                rsucc.setdefault(e.dst, []).append(e.src)
    order, seen = [], {X}
    stack = [(X, iter(rsucc.get(X, ())))]
    while stack:
        v, it = stack[-1]
        nxt = next(it, None)
        if nxt is None:
            stack.pop()
            order.append(v)
        elif nxt not in seen:
            seen.add(nxt)
            stack.append((nxt, iter(rsucc.get(nxt, ()))))
    order.reverse()  # reverse postorder of the reversed graph
    index = {v: i for i, v in enumerate(order)}
    rpred: dict = {}
    for v, ws in rsucc.items():
        for w in ws:
            rpred.setdefault(w, []).append(v)
    idom = {X: X}
    changed = True
    while changed:
        changed = False
        for v in order[1:]:
            ps = [p for p in rpred.get(v, ()) if p in idom]
            if not ps:
                continue
            new = ps[0]
            for p in ps[1:]:
                a, b = new, p
                while a != b:
                    while index[a] > index[b]:
                        a = idom[a]
                    while index[b] > index[a]:
                        b = idom[b]
                new = a
            if idom.get(v) != new:
                idom[v] = new
                changed = True
    lifts: dict[str, list] = {}
    for n in nodes:
        if n not in idom:
            continue
        gs, v = [], idom[n]
        while v != X:
            if v in guard_of:
                gs.append(guard_of[v])
            v = idom[v]
        lifts[n] = gs
    dead = {n for n in nodes if n not in alive}
    return lifts, dead


def _lift(program: Program, disj, effects, auth, opts):
    """Add post-dominating guard atoms to the classes of unauthorized effects; drop effects that never
    persist. A signature lifted over an effect whose target, value or data is not constant becomes sigw
    (its digest need not cover those parameters)."""
    from .facts import guard_atoms

    todo = [nk for nk in effects if any(not (d & auth) for d in disj[nk])]
    if not todo or not opts.guard_lifting:
        return disj, effects
    lifts, dead = postdom_lifts(program, {n for n, _ in todo})
    out = dict(disj)
    for n, ctx in todo:
        if n in dead:
            continue
        lifted = frozenset().union(*(guard_atoms(g, ctx, opts) for g in lifts.get(n, ())))
        if SIG in lifted and n in program.var_effects:
            lifted = (lifted - {SIG}) | {SIGW}
        if lifted:
            out[(n, ctx)] = tuple(d | lifted for d in disj[(n, ctx)])
    return out, [nk for nk in effects if nk[0] not in dead]


_GATING = {"own", "sig", "sigw", "key", "cst", "mem", "modg"}


def _installable_modules(program: Program, facts, disj) -> set[str]:
    """Module locations that anyone can write: some external-context writer has a path class with no
    authority and no module gate. A validator there can be installed by a third party."""
    from .facts import EXT
    from .ir import write_targets

    gate_locs = {a.arg for ds in disj.values() for d in ds for a in d if a.kind == "modg"}
    out = set()
    for (n, ctx) in facts.reachable:
        if ctx != EXT:
            continue
        for loc in program.nodes[n].writes:
            hit = set(write_targets(loc, gate_locs))
            if hit - out and any(not any(a.kind in _GATING for a in d) for d in disj[(n, ctx)]):
                out |= hit
    return out


def constant_callers(program: Program, entry_points: frozenset[str] = ENTRY_POINTS) -> set[str]:
    """Constants other than entry points compared with the caller or a signer in guards (whose code
    the verdict needs, per chain, for the T_c rule)."""
    from .atoms import normalize_const

    eps = {normalize_const(e) for e in entry_points}
    return {normalize_const(e.guard.constant) for e in program.edges
            if e.guard is not None and e.guard.constant} - eps


def analyze_code(
    program: Program, entry_points: frozenset[str] = ENTRY_POINTS, opts: Options = FULL,
    contract_constants: frozenset[str] = frozenset(),
) -> CodeResult:
    """contract_constants: constants k with non-empty code on the chain (sigma_j.code(k)). An
    unauthorized path class that carries cst(k) for such a k (k not an entry point) is undecided, not a
    block: whether a third party can make k call the account depends on k's code (T_c)."""
    if opts.path_sets:
        from .paths import infer_paths

        facts, paths = infer_paths(program, opts)
        disj = _compose_paths(facts, paths, entry_points, opts)
        O = _closure_paths(facts, disj, opts)
        composed = {nk: (frozenset.intersection(*ds) if ds else facts.universe) for nk, ds in disj.items()}
    else:
        facts = infer(program, opts)
        composed = compose(facts, entry_points, opts)
        O = writer_closure(facts, composed, opts)
        disj = {nk: (f,) for nk, f in composed.items()}
    auth = authority_atoms(O)
    effects = sorted(nk for nk in facts.reachable if _has_effect(program, *nk))
    disj, effects = _lift(program, disj, effects, auth, opts)
    unauthorized = [nk for nk in effects if any(not (d & auth) for d in disj[nk])]
    s_key = frozenset(
        a.arg for nk in effects for d in disj[nk] for a in d if a.kind == "key" and a.arg in O
    )
    reasons: list[str] = []
    # block: some path to an effect has no authority and no (unbound) signature either
    from .atoms import normalize_const

    eps_n = {normalize_const(e) for e in entry_points}
    tc = frozenset(cst(k) for k in contract_constants if normalize_const(k) not in eps_n)         if opts.contract_callers else frozenset()
    installable = _installable_modules(program, facts, disj)

    def module_gated(d) -> bool:
        return any(a.kind == "modg" and a.arg not in installable for a in d)

    hard = [nk for nk in unauthorized
            if any(not (d & auth) and SIGW not in d and not (d & tc) and not module_gated(d) for d in disj[nk])
            and not _only_module_calls(program, nk[0], O)]
    tops = sorted(n for n, node in program.nodes.items() if node.top)
    if hard:
        verdict = Verdict.BLOCK
        reasons += [f"unauthorized effect at {n} ({ctx})" for n, ctx in hard]
    elif tops or unauthorized or program.storage_selected or program.dynamic_selected:
        verdict = Verdict.UNDECIDED
        reasons += [f"unresolved control flow at {n}" for n in tops]
        for n, ctx in unauthorized:
            ks = sorted({a.arg for d in disj[(n, ctx)] for a in d & tc})
            gates = sorted({a.arg for d in disj[(n, ctx)] if not (d & auth) for a in d
                            if a.kind == "modg" and a.arg not in installable})
            if _only_module_calls(program, n, O):
                why = "calls a module installed by the owner"
            elif gates and not ks:
                why = "module_validation " + ",".join(gates)
            elif ks:
                why = "cst_contract_caller " + ",".join(ks)
            else:
                why = "rests on an unbound signature"
            reasons.append(f"effect at {n} ({ctx}) {why}")
        if program.dynamic_selected:
            reasons.append("code selected by a beacon or a mapping element")
        if program.storage_selected:
            reasons.append("code selected by storage or beacon")
    else:
        verdict = Verdict.ALLOW
    s_mem = frozenset(a.arg for nk in effects for d in disj[nk] for a in d if a.kind == "mem" and a.arg in O)
    return CodeResult(verdict, facts, composed, O, s_key, effects, unauthorized, reasons,
                      disj if opts.path_sets else None, s_mem)
