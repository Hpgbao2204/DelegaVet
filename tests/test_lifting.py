"""Post-dominating guard lifting: an effect persists only if its frame exits without a revert."""

from __future__ import annotations

from dataclasses import replace

from delegavet.analysis import Verdict, analyze_code
from delegavet.ir import EffectKind, ProgramBuilder, signer_is_self
from delegavet.options import FULL

CALL = EffectKind.CALL


def _transfer_then_check(*, branch_returns=False, var_params=False):
    # entry -> pay (effect) -> check --sig--> ok (STOP)
    #                               \--> bad (REVERT)       [or: bad returns normally]
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay")
    b.edge("pay", "check")
    b.node("ok").edge("check", "ok", signer_is_self(bound=True))
    b.node("bad").edge("check", "bad")
    p = b.build()
    if not branch_returns:
        p.reverts.add("bad")
    if var_params:
        p.var_effects.add("pay")
    return p


def test_transfer_before_revert_on_bad_sig_is_authorized():
    assert analyze_code(_transfer_then_check()).verdict is Verdict.ALLOW
    # without lifting the effect is unguarded
    assert analyze_code(_transfer_then_check(), opts=replace(FULL, guard_lifting=False)).verdict is Verdict.BLOCK


def test_check_that_reverts_on_one_branch_only_returns_on_the_other():
    assert analyze_code(_transfer_then_check(branch_returns=True)).verdict is Verdict.BLOCK


def test_calldata_params_lifted_over_signature_stay_unbound():
    r = analyze_code(_transfer_then_check(var_params=True))
    assert r.verdict is Verdict.UNDECIDED and any("unbound signature" in x for x in r.reasons)


def test_effect_with_no_successful_exit_is_not_an_effect():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay")
    b.node("rv").edge("pay", "rv")
    p = b.build()
    p.reverts.add("rv")
    r = analyze_code(p)
    assert r.verdict is Verdict.ALLOW and not r.effects


def test_intersection_mode_lifts_too():
    assert analyze_code(_transfer_then_check(), opts=replace(FULL, path_sets=False)).verdict is Verdict.ALLOW
