"""Fact inference in two contexts (equations ext, self, flow, guard of the paper).

Facts are sets of atoms ordered by superset. The analysis computes the greatest solution by iterating
from the full atom set T, with

    F(entry, ext)  = {}
    F(entry, self) = intersection of F(q, k') over self-call sites q reachable in context k'
    F(n, k)        = intersection over edges m -> n of ( F(m, k) U g_k(m -> n) )

Only reachable (node, context) pairs take part. A self context exists only if some self-call site is
reachable; otherwise every node is unreachable in it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .atoms import OWN, SIG, SIGH, SIGW, Atom, ckey, cst, key, keyh, mem
from .ir import Edge, Guard, GuardKind, Program
from .options import FULL, Options

EXT = "ext"
SELF = "self"
CONTEXTS = (EXT, SELF)


def guard_atoms(guard: Guard | None, context: str, opts: Options = FULL) -> frozenset[Atom]:
    """g_k(m -> n): atoms established on the passing branch of a recognized guard."""
    if guard is None:
        return frozenset()
    if not opts.self_context:
        context = EXT  # frame-based ablation: a self frame is judged like an external one
    k = guard.kind
    if k is GuardKind.CALLER_EQ_ADDRESS:
        return frozenset({OWN}) if context == EXT else frozenset()
    if k is GuardKind.CALLER_MEMBER:  # in a self frame the caller is A: the test says nothing
        return frozenset({mem(guard.location)}) if context == EXT and opts.membership else frozenset()
    if k is GuardKind.CALLER_EQ_SLOAD:
        if context != EXT:
            return frozenset()
        return frozenset({key(guard.location), ckey(guard.location)}) if opts.erc1271 else frozenset({key(guard.location)})
    if k is GuardKind.REC_EQ_ADDRESS:
        out = {SIG if (guard.bound or not opts.digest_check) else SIGW}
        if opts.erc1271 and (guard.hashdep or not opts.digest_check):
            out.add(SIGH)
        return frozenset(out)
    # a signer equal to an installed key yields key(s) only over a bound digest (eq. guard, row r_d);
    # over the queried hash of an ERC-1271 call it yields keyh(s), which authorizes only the answer
    bound = guard.bound or not opts.digest_check
    if k is GuardKind.REC_EQ_SLOAD:
        ok = guard.nonzero or not opts.nonzero_check
        if not ok:
            return frozenset()
        out = {key(guard.location)} if bound else set()
        if opts.erc1271 and (guard.hashdep or not opts.digest_check):
            out.add(keyh(guard.location))
        return frozenset(out)
    if k is GuardKind.REC_MEMBER:  # a key from an installed set; an unset entry (signer 0) fails the test
        if not opts.membership:
            return frozenset()
        out = {key(guard.location)} if bound else set()
        if opts.erc1271 and (guard.hashdep or not opts.digest_check):
            out.add(keyh(guard.location))
        return frozenset(out)
    if k is GuardKind.NESTED1271_EQ_SLOAD:  # the owner-installed ERC-1271 key answered the same hash
        return frozenset({keyh(guard.location)}) if opts.erc1271 and guard.hashdep else frozenset()
    if k is GuardKind.CALLER_EQ_CONST:
        return frozenset({cst(guard.constant)}) if context == EXT else frozenset()
    if k is GuardKind.REC_EQ_CONST:
        return frozenset({cst(guard.constant)})
    if k is GuardKind.MODULE_GATE:  # not authority: marks a path decided by an installed module
        return frozenset({Atom("modg", guard.location)})
    return frozenset()  # ORIGIN and anything unrecognized


def atom_universe(program: Program, opts: Options = FULL) -> frozenset[Atom]:
    """T = {own, sig, sigw} U {key(s)} U {cst(k)} over locations and constants that appear in guards."""
    atoms: set[Atom] = {OWN, SIG, SIGW}
    for e in program.edges:
        for ctx in CONTEXTS:
            atoms |= guard_atoms(e.guard, ctx, opts)
    return frozenset(atoms)


@dataclass
class Facts:
    program: Program
    universe: frozenset[Atom]
    reachable: set[tuple[str, str]] = field(default_factory=set)
    facts: dict[tuple[str, str], frozenset[Atom]] = field(default_factory=dict)
    selfcall_sites: set[tuple[str, str]] = field(default_factory=set)
    iterations: int = 0

    def __getitem__(self, nk: tuple[str, str]) -> frozenset[Atom]:
        return self.facts.get(nk, self.universe)

    def is_reachable(self, node: str, context: str) -> bool:
        return (node, context) in self.reachable


def _reachability(program: Program) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    succs = program.succs()

    def forward(start: str) -> set[str]:
        seen, stack = {start}, [start]
        while stack:
            for e in succs[stack.pop()]:
                if e.dst not in seen:
                    seen.add(e.dst)
                    stack.append(e.dst)
        return seen

    reach_ext = forward(program.entry)
    sites = {(n, EXT) for n in reach_ext if program.nodes[n].selfcall}
    reachable = {(n, EXT) for n in reach_ext}
    if sites:
        reach_self = forward(program.entry)
        reachable |= {(n, SELF) for n in reach_self}
        sites |= {(n, SELF) for n in reach_self if program.nodes[n].selfcall}
    return reachable, sites


def infer(program: Program, opts: Options = FULL) -> Facts:
    """Greatest solution of the fact equations by chaotic iteration from F = T."""
    program.validate()
    universe = atom_universe(program, opts)
    reachable, sites = _reachability(program)
    preds = program.preds()
    succs = program.succs()
    F: dict[tuple[str, str], frozenset[Atom]] = {nk: universe for nk in reachable}
    result = Facts(program, universe, reachable, F, sites)

    def evaluate(n: str, ctx: str) -> frozenset[Atom]:
        if n == program.entry:
            if ctx == EXT or not opts.self_context:
                return frozenset()
            acc = universe
            for site in sites:
                acc = acc & F[site]
            return acc
        acc = universe
        for e in preds[n]:
            if (e.src, ctx) not in reachable:
                continue
            acc = acc & (F[(e.src, ctx)] | guard_atoms(e.guard, ctx, opts))
        return acc

    work = list(reachable)
    queued = set(work)
    while work:
        nk = work.pop()
        queued.discard(nk)
        result.iterations += 1
        new = evaluate(*nk)
        if new == F[nk]:
            continue
        F[nk] = new
        n, ctx = nk
        dependents = [(e.dst, ctx) for e in succs[n]]
        if nk in sites:  # the self entry depends on every self-call site
            dependents.append((program.entry, SELF))
        for d in dependents:
            if d in reachable and d not in queued:
                queued.add(d)
                work.append(d)
    return result


def edge_atoms(edge: Edge, context: str) -> frozenset[Atom]:  # pragma: no cover - convenience
    return guard_atoms(edge.guard, context)
