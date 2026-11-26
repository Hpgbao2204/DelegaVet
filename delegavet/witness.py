"""Witness plans for block verdicts (Sec. V-F: a block names an effect and the weakest facts under which
it is reachable). For each unauthorized effect: the selectors that reach it, and for every stored key it
relies on whose location is not owner-installed, the selectors of the writers of that location, which
the third party calls first to install itself."""

from __future__ import annotations

from .analysis import CodeResult
from .ir import COMPUTED


def plans(res: CodeResult) -> list[dict]:
    p = res.facts.program
    out = []
    for n, ctx in res.unauthorized:
        effect_sels = sorted(p.block_selectors.get(n, ()))
        missing = sorted(a.arg for a in res.composed[(n, ctx)] if a.kind == "key" and a.arg not in res.owner_locations)
        writer_sels: set[str] = set()
        computed = False
        for m, node in p.nodes.items():
            for loc in node.writes:
                if loc in missing or (loc == COMPUTED and missing):
                    writer_sels |= p.block_selectors.get(m, set())
                    computed |= loc == COMPUTED
        out.append({"effect": n, "context": ctx, "effect_selectors": effect_sels,
                    "keys": missing, "writer_selectors": sorted(writer_sels), "computed_write": computed})
    return out
