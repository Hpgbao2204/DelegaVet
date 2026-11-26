"""mem(m): the caller is a member of a mapping (privileges[msg.sender] != 0)."""

from __future__ import annotations

from delegavet.analysis import Verdict, analyze_code
from delegavet.atoms import mem
from delegavet.context import vet
from delegavet.facts import SELF
from delegavet.ir import EffectKind, ProgramBuilder, caller_is_member, caller_is_self

from .conftest import ACCOUNT, DELEGATE, FakeChain

CALL = EffectKind.CALL


def member_wallet(add_owner_guard):
    b = ProgramBuilder()
    b.node("addOwner", writes=["m:owners"]).edge("entry", "addOwner", add_owner_guard)
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_member("m:owners"))
    return b.build()


def vet_with_history(program, history):
    res = analyze_code(program)
    st = FakeChain(codes={DELEGATE: "h"})
    st.history = history
    return vet(ACCOUNT, DELEGATE, {1: st}, lambda j, h: res)


def test_membership_with_unguarded_add_owner_blocks():
    assert analyze_code(member_wallet(None)).verdict is Verdict.BLOCK


def test_membership_owner_installed_fresh_account_allows():
    p = member_wallet(caller_is_self())
    r = analyze_code(p)
    assert r.verdict is Verdict.ALLOW and r.mem_locations == {"m:owners"}
    assert vet_with_history(p, []).verdict is Verdict.ALLOW
    assert vet_with_history(p, ["h"]).verdict is Verdict.ALLOW  # earlier delegation to the same code
    assert vet_with_history(p, [None]).verdict is Verdict.ALLOW  # earlier delegation to no code


def test_membership_after_a_different_delegate_is_undecided():
    p = member_wallet(caller_is_self())
    d = vet_with_history(p, ["other"])
    assert d.verdict is Verdict.UNDECIDED and any("mem_history" in r for r in d.reasons)
    assert vet_with_history(p, None).verdict is Verdict.UNDECIDED  # history unknown


def test_membership_test_in_self_frame_gives_no_atom():
    b = ProgramBuilder()
    b.node("relay", selfcall=True).edge("entry", "relay")  # unguarded relay into a self frame
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_member("m:owners"))
    r = analyze_code(b.build())
    assert all(mem("m:owners") not in d for d in r.disjuncts[("exec", SELF)])
    assert r.verdict is Verdict.BLOCK


def transient_wallet(add_guard, unresolved_tstore=False):
    b = ProgramBuilder()
    b.node("approve", writes=["t:k"]).edge("entry", "approve", add_guard)
    b.node("pull", effects=[CALL]).edge("entry", "pull", caller_is_member("t:k"))
    if unresolved_tstore:
        b.node("tw", writes=["t*"]).edge("entry", "tw")
    return b.build()


def test_transient_membership_needs_no_history():
    p = transient_wallet(caller_is_self())
    r = analyze_code(p)
    assert r.verdict is Verdict.ALLOW and r.mem_locations == {"t:k"}
    # an earlier delegation to other code cannot leave transient state behind
    assert vet_with_history(p, ["other"]).verdict is Verdict.ALLOW
    assert vet_with_history(p, None).verdict is Verdict.ALLOW


def test_transient_location_goes_through_the_closure():
    assert analyze_code(transient_wallet(None)).verdict is Verdict.BLOCK
    # an unresolved TSTORE reachable by anyone writes every transient location
    assert analyze_code(transient_wallet(caller_is_self(), unresolved_tstore=True)).verdict is Verdict.BLOCK


def test_unresolved_sstore_does_not_write_transient_locations():
    b = ProgramBuilder()
    b.node("approve", writes=["t:k"]).edge("entry", "approve", caller_is_self())
    b.node("pull", effects=[CALL]).edge("entry", "pull", caller_is_member("t:k"))
    b.node("sw", writes=["*"]).edge("entry", "sw")
    assert analyze_code(b.build()).verdict is Verdict.ALLOW
