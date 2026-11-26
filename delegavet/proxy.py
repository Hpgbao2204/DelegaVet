"""Resolution of proxy delegates (code selected by a storage location, e.g. the ERC-1967 slot).

The code that runs after the authorization is the implementation stored in the account at decision time,
so P_j is the proxy plus that implementation. Two conditions keep this sound:

* the implementation slot is in the writer closure O: only owner authority can change it later, so the
  analysed implementation stays the one that runs (the slot joins Sloc_P and the closure decides);
* the account's storage cannot change before inclusion, which the context check already requires
  (a current delegate that is not allowed gives ``undecided``).

An unset slot makes the delegate call target address zero, which has no code: the call returns without
an effect, and the program is the proxy alone. Who set a nonzero slot does not matter, because the code
that is analysed is exactly the code that will run.
"""

from __future__ import annotations

import copy
from typing import Callable

from .analysis import CodeResult, analyze_code
from .gigahorse import merge_library
from .ir import Program
from .options import FULL, Options

LoadImpl = Callable[[int, str], Program]  # (chain, implementation address) -> decompiled program


def resolved_program(proxy: Program, impls: dict[str, Program | None]) -> Program:
    """P = proxy + implementation per proxy slot (None: slot unset, nothing runs there)."""
    p = copy.deepcopy(proxy)
    for loc, blocks in proxy.proxy_slots.items():
        impl = impls.get(loc)
        if impl is not None:
            merge_library(p, impl, f"impl[{loc}]", blocks)
        p.extra_locations.add(loc)
    p.proxy_slots = {}
    p.storage_selected = False
    return p


def make_resolver(load_impl: LoadImpl, opts: Options = FULL) -> Callable[[int, dict[str, str | None], CodeResult], CodeResult]:
    """Resolver for ``context.vet``: (chain, slot -> implementation address or None, proxy result)."""

    def resolve(chain: int, slots: dict[str, str | None], proxy_result: CodeResult) -> CodeResult:
        impls = {loc: (load_impl(chain, addr) if addr else None) for loc, addr in slots.items()}
        return analyze_code(resolved_program(proxy_result.facts.program, impls), opts=opts)

    return resolve
