"""module_validation: an effect on a path decided by an installed validator module."""

from __future__ import annotations

from delegavet.analysis import Verdict, analyze_code
from delegavet.ir import EffectKind, Guard, GuardKind, ProgramBuilder, caller_is_self

CALL = EffectKind.CALL


def gate(loc="m:validators"):
    return Guard(GuardKind.MODULE_GATE, location=loc)


def wallet(install_guard):
    b = ProgramBuilder()
    b.node("install", writes=["m:validators"]).edge("entry", "install", install_guard)
    b.node("check").edge("entry", "check")
    b.node("exec", effects=[CALL]).edge("check", "exec", gate())
    return b.build()


def test_owner_installed_validator_is_undecided():
    r = analyze_code(wallet(caller_is_self()))
    assert r.verdict is Verdict.UNDECIDED and any("module_validation" in x for x in r.reasons)


def test_anyone_can_install_validator_blocks():
    assert analyze_code(wallet(None)).verdict is Verdict.BLOCK


def test_install_gated_by_a_module_is_not_open():
    assert analyze_code(wallet(gate())).verdict is Verdict.UNDECIDED


def test_ungated_effect_still_blocks():
    b = ProgramBuilder()
    b.node("install", writes=["m:validators"]).edge("entry", "install", caller_is_self())
    b.node("exec", effects=[CALL]).edge("entry", "exec")
    b.node("exec2", effects=[CALL]).edge("entry", "exec2", gate())
    assert analyze_code(b.build()).verdict is Verdict.BLOCK
