"""Each element of the analysis is necessary for at least one flaw pattern (expected ablation of RQ3)."""

from __future__ import annotations

import pytest

from delegavet.analysis import Verdict, analyze_code
from delegavet.context import vet
from delegavet.options import ABLATIONS
from delegavet.patterns import suite

from .conftest import ACCOUNT, DELEGATE, FakeChain

EXPECTED_LEAKS = {
    "full": set(),
    "no self context": {"P1"},
    "trusted entry point, no composition": {"P2"},
    "no validation composition": set(),  # cst(E) alone authorizes nothing: only loses admission
    "no writer closure": {"P3", "P6"},
    "no nonzero check on signers": {"P4"},
    "no digest check": {"P5"},
    "no context check": {"P8"},
    "no proxy resolution": set(),  # resolution only changes how proxies are decided, never admits a flaw
    "no path classes": set(),  # intersection is coarser: it can only lose admission, never admit a flaw
    # precision elements: removing them can only turn allow/undecided into block, never admit a flaw
    "no guard lifting": set(),
    "no call strings": set(),
    "K=1": set(),
    "K=4": set(),
    "K=64": set(),
    "no T_c": set(),
    "no mem": set(),
    "no phi pruning": set(),
    "no ERC-1271 effect": {"P9"},
}


def allowed_flawed(opts) -> set[str]:
    leaks = set()
    for case in suite():
        if not case.flawed:
            continue
        res = analyze_code(case.program, opts=opts)
        st = FakeChain(codes={DELEGATE: "h"})
        for loc, word in case.storage.items():
            st.storage_of[(ACCOUNT, loc)] = word
        d = vet(ACCOUNT, DELEGATE, {1: st}, lambda j, h: res, opts=opts)
        if d.verdict is Verdict.ALLOW:
            leaks.add(case.name.split("-")[0])
    return leaks


@pytest.mark.parametrize("variant", list(ABLATIONS))
def test_ablation_leaks_exactly_its_patterns(variant):
    assert allowed_flawed(ABLATIONS[variant]) == EXPECTED_LEAKS[variant]
