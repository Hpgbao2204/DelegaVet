"""Triage of BLOCK verdicts that come from the writer closure (m not in O).

For one analysed contract (a Gigahorse work directory), replays the path-class analysis and prints:
  * the candidate locations Sloc and the final O;
  * for every location removed from O, in removal order (greatest fixpoint: start from all locations,
    drop s when some writer class has no atom of T_a(O)): the writer node, context, selectors, and the
    class without authority;
  * for every unauthorized effect: node, context, selectors, classes without authority;
  * self-call sites whose classes lack authority (they feed the self-context entry).

    python -m experiments.triage_closure --work runs/vendors/results.work --name Uniswap_Calibur
"""

from __future__ import annotations

import argparse
import json

from delegavet.analysis import _closure_paths, _compose_paths, _has_effect, storage_locations
from delegavet.atoms import ENTRY_POINTS, authority_atoms
from delegavet.ir import COMPUTED
from delegavet.options import FULL
from delegavet.paths import infer_paths


def fmt(d) -> str:
    return "[" + ", ".join(sorted(str(a) for a in d)) + "]"


def main(argv: list[str] | None = None) -> None:
    from pathlib import Path

    from pipeline.run_batch import resolve

    ap = argparse.ArgumentParser()
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--max-classes", type=int, default=3)
    args = ap.parse_args(argv)
    program = resolve(args.work, args.name, {})[0] if isinstance(resolve(args.work, args.name, {}), tuple) \
        else resolve(args.work, args.name, {})
    facts, paths = infer_paths(program, FULL)
    disj = _compose_paths(facts, paths, frozenset(), FULL) if False else None
    from delegavet.atoms import ENTRY_POINTS
    disj = _compose_paths(facts, paths, ENTRY_POINTS, FULL)
    locations = storage_locations(facts)
    sel = lambda n: sorted(program.block_selectors.get(n, ())) or ["?"]
    print(f"Sloc ({len(locations)}): {sorted(locations)}")
    writers = {s: [] for s in locations}
    for (n, ctx) in facts.reachable:
        for loc in program.nodes[n].writes:
            for s in (locations if loc == COMPUTED else ([loc] if loc in writers else [])):
                writers[s].append((n, ctx, loc))
    for s in sorted(locations):
        print(f"  writers of {s}: {len(writers[s])} " +
              ", ".join(sorted({f'{n}/{c}{" (computed *)" if l == COMPUTED else ""}' for n, c, l in writers[s]}))[:400])
    O = set(locations)
    print("\nclosure (greatest fixpoint):")
    changed = True
    while changed:
        changed = False
        auth = authority_atoms(O)
        for s in sorted(O):
            bad = [(n, c, l, d) for n, c, l in writers[s] for d in disj[(n, c)] if not (d & auth)]
            if bad:
                n, c, l, d = bad[0]
                print(f"  drop {s}: writer {n} ({c}) sel={sel(n)} write={'*' if l == COMPUTED else l} "
                      f"class without authority {fmt(d)}  [{len(bad)} such classes]")
                O.discard(s)
                changed = True
                break
    assert frozenset(O) == _closure_paths(facts, disj, FULL)
    print(f"O = {sorted(O)}")
    auth = authority_atoms(O)
    print("\nunauthorized effects:")
    for nk in sorted(nk for nk in facts.reachable if _has_effect(program, *nk)):
        bad = [d for d in disj[nk] if not (d & auth)]
        if bad:
            print(f"  {nk[0]} ({nk[1]}) sel={sel(nk[0])}: " + " | ".join(fmt(d) for d in bad[:args.max_classes]))
    print("\nself-call sites with classes lacking authority (feed the self-context entry):")
    for nk in sorted(facts.reachable):
        if program.nodes[nk[0]].selfcall:
            bad = [d for d in disj[nk] if not (d & auth)]
            if bad:
                print(f"  {nk[0]} ({nk[1]}) sel={sel(nk[0])}: " + " | ".join(fmt(d) for d in bad[:args.max_classes]))
    print("\nvalidation success nodes:", json.dumps({v: [fmt(d) for d in paths.get((v, 'ext'), ())][:3]
                                                    for v in sorted(program.validation_success)})[:1500])


if __name__ == "__main__":
    main()
