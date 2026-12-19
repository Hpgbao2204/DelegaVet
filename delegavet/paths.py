"""Path-set facts: a disjunctive refinement of the fact equations.

The intersection in equation (flow) loses guards that are combined with "or", e.g.
``require(msg.sender == address(this) || msg.sender == entryPoint)``: one path holds own, the other
cst(E), and their intersection is empty although every path is guarded. Here each (node, context) keeps
the set of minimal fact sets of the paths that reach it (an antichain), so authorization can be decided
per path:

    F(entry, ext)  = { {} }
    F(entry, self) = union of F(q, k') over self-call sites
    F(n, k)        = min( union over m -> n of { D U g_k(m -> n) : D in F(m, k) } )

computed as a least fixpoint. A path that goes around a loop only adds atoms, so minimality removes it
and the result agrees with the intersection analysis wherever there is a single path class. If a node
collects more than ``cap`` minimal sets, it is collapsed to their intersection for good (sound: a
weaker fact for every path), which bounds the cost.
"""

from __future__ import annotations

from .atoms import Atom
from .facts import EXT, SELF, Facts, _reachability, atom_universe, guard_atoms
from .ir import Program
from .options import FULL, Options

Conj = frozenset[Atom]


def minimal(sets: set[Conj]) -> frozenset[Conj]:
    """Antichain of the minimal sets (a path with more facts is implied by one with fewer)."""
    ordered = sorted(sets, key=len)
    keep: list[Conj] = []
    for s in ordered:
        if not any(k <= s for k in keep):
            keep.append(s)
    return frozenset(keep)


def infer_paths(program: Program, opts: Options = FULL, cap: int | None = None) -> tuple[Facts, dict[tuple[str, str], frozenset[Conj]]]:
    cap = opts.path_cap if cap is None else cap
    program.validate()
    universe = atom_universe(program, opts)
    reachable, sites = _reachability(program)
    preds, succs = program.preds(), program.succs()
    P: dict[tuple[str, str], frozenset[Conj]] = {nk: frozenset() for nk in reachable}
    collapsed: set[tuple[str, str]] = set()

    def feasible(d: Conj, vreq) -> bool:
        """Infeasible-path pruning on phi constants: drop a class whose tag gives the tested value a
        constant that contradicts the branch. Classes without a tag for the value are kept."""
        if vreq is None or not opts.phi_pruning:
            return True
        var, const, equal = vreq
        for a in d:
            if a.kind == "val" and a.arg.startswith(var + "="):
                c = a.arg[len(var) + 1:]
                if equal and c != const:
                    return False
                if not equal and c == const:
                    return False
        return True

    def evaluate(n: str, ctx: str) -> frozenset[Conj]:
        acc: set[Conj] = set()
        if n == program.entry:
            if ctx == EXT or not opts.self_context:
                acc.add(frozenset())
            else:
                for site in sites:
                    acc |= P[site]
        for e in preds[n]:
            src = (e.src, ctx)
            if src not in reachable:
                continue
            g = guard_atoms(e.guard, ctx, opts) | e.tags
            if e.tags:  # a phi taking a new constant overwrites the earlier value of the same variable
                tvars = {t.arg.split("=", 1)[0] for t in e.tags}
                new = {frozenset(a for a in d if not (a.kind == "val" and a.arg.split("=", 1)[0] in tvars)) | g
                       for d in P[src] if feasible(d, e.vreq)}
            else:
                new = {d | g for d in P[src] if feasible(d, e.vreq)}
            if e.cguards:  # guards that hold only on paths through a given phi operand
                new = {d | frozenset().union(*(guard_atoms(cg, ctx, opts) for v, lab, cg in e.cguards
                                              if Atom("val", f"{v}={lab}") in d)) for d in new}
            acc |= new
        if not acc:
            return frozenset()
        if (n, ctx) in collapsed or len(acc) > cap * 4:
            collapsed.add((n, ctx))
            inter = frozenset.intersection(*acc)
            return frozenset({inter})
        m = minimal(acc)
        if len(m) > cap:
            collapsed.add((n, ctx))
            return frozenset({frozenset.intersection(*m)})
        return m

    # A node collapsed once stays collapsed, so the order of the worklist decides which nodes collapse
    # on the way: keep it fixed (sorted), not the iteration order of a set, so a verdict is reproducible.
    work = sorted(reachable, reverse=True)
    queued = set(work)
    iterations = 0
    while work:
        nk = work.pop()
        queued.discard(nk)
        iterations += 1
        new = evaluate(*nk)
        if new == P[nk]:
            continue
        P[nk] = new
        n, ctx = nk
        deps = [(e.dst, ctx) for e in succs[n]]
        if nk in sites:
            deps.append((program.entry, SELF))
        for d in sorted(deps, reverse=True):
            if d in reachable and d not in queued:
                queued.add(d)
                work.append(d)
    # The intersection view, for code that reads single fact sets (reasons, key locations).
    inter = {nk: (frozenset.intersection(*ps) if ps else universe) for nk, ps in P.items()}
    facts = Facts(program, universe, reachable, inter, sites, iterations)
    return facts, P
