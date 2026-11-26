"""Validation composition, writer closure, and the code-level verdict (equations compose, closure, auth, vcode)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from .atoms import ENTRY_POINTS, SIG, SIGW, Atom, authority_atoms, cst
from .facts import EXT, Facts, infer
from .ir import COMPUTED, Program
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


def storage_locations(facts: Facts) -> frozenset[str]:
    """Sloc_P: locations that appear in guards, plus resolved proxy slots."""
    return frozenset(a.arg for a in facts.universe if a.kind == "key") | frozenset(facts.program.extra_locations)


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
            targets = locations if loc == COMPUTED else ([loc] if loc in writers else [])
            for s in targets:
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


def analyze_code(
    program: Program, entry_points: frozenset[str] = ENTRY_POINTS, opts: Options = FULL
) -> CodeResult:
    facts = infer(program, opts)
    composed = compose(facts, entry_points, opts)
    O = writer_closure(facts, composed, opts)
    auth = authority_atoms(O)
    effects = sorted(nk for nk in facts.reachable if program.nodes[nk[0]].effects)
    unauthorized = [nk for nk in effects if not (composed[nk] & auth)]
    s_key = frozenset(
        a.arg for nk in effects for a in composed[nk] if a.kind == "key" and a.arg in O
    )
    reasons: list[str] = []
    hard = [nk for nk in unauthorized if SIGW not in composed[nk]]
    tops = sorted(n for n, node in program.nodes.items() if node.top)
    if hard:
        verdict = Verdict.BLOCK
        reasons += [f"unauthorized effect at {n} ({ctx})" for n, ctx in hard]
    elif tops or unauthorized or program.storage_selected or program.dynamic_selected:
        verdict = Verdict.UNDECIDED
        reasons += [f"unresolved control flow at {n}" for n in tops]
        reasons += [f"effect at {n} ({ctx}) rests on an unbound signature" for n, ctx in unauthorized]
        if program.dynamic_selected:
            reasons.append("code selected by a beacon or a mapping element")
        if program.storage_selected:
            reasons.append("code selected by storage or beacon")
    else:
        verdict = Verdict.ALLOW
    return CodeResult(verdict, facts, composed, O, s_key, effects, unauthorized, reasons)
