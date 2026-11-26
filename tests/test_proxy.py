"""Proxy delegates: the implementation stored in the account is analysed with the proxy."""

from __future__ import annotations

from delegavet.analysis import Verdict, analyze_code
from delegavet.context import vet
from delegavet.ir import EffectKind, ProgramBuilder, caller_is_self, signer_is_self
from delegavet.proxy import make_resolver

from .conftest import ACCOUNT, DELEGATE, FakeChain

SLOT = "g:erc1967_impl"
IMPL = "0x" + "11" * 20
CALL = EffectKind.CALL


def proxy(owner_bound_upgrade: bool):
    """ERC-1967-style proxy: upgradeTo writes the slot; fallback delegatecalls to the stored address."""
    b = ProgramBuilder()
    b.node("upgrade", writes=[SLOT]).edge("entry", "upgrade", caller_is_self() if owner_bound_upgrade else None)
    b.node("fallback").edge("entry", "fallback")
    p = b.build()
    p.proxy_slots = {SLOT: ["fallback"]}
    p.storage_selected = True
    return p


def impl(owner_bound: bool):
    b = ProgramBuilder()
    b.node("exec", effects=[CALL]).edge("entry", "exec", signer_is_self(bound=True) if owner_bound else None)
    return b.build()


def run(proxy_prog, slot_word, impl_prog, resolve=True):
    res = analyze_code(proxy_prog)
    st = FakeChain(codes={DELEGATE: "h"})
    st.storage_of[(ACCOUNT, SLOT)] = slot_word
    resolver = make_resolver(lambda chain, addr: impl_prog) if resolve else None
    return vet(ACCOUNT, DELEGATE, {1: st}, lambda j, h: res, resolve_proxy=resolver)


def test_without_resolution_a_proxy_is_undecided():
    assert run(proxy(True), IMPL, impl(True), resolve=False).verdict is Verdict.UNDECIDED


def test_owner_bound_implementation_is_allowed():
    d = run(proxy(True), "0x" + "0" * 24 + "11" * 20, impl(True))
    assert d.verdict is Verdict.ALLOW, d.reasons


def test_sweeper_implementation_is_blocked():
    assert run(proxy(True), "0x" + "0" * 24 + "11" * 20, impl(False)).verdict is Verdict.BLOCK


def test_unset_slot_runs_no_code():
    d = run(proxy(True), "0x0", impl(False))
    assert d.verdict is Verdict.ALLOW, d.reasons
    assert any("unset" in r for r in d.reasons)


def test_upgrade_path_without_owner_authority_is_not_allowed():
    d = run(proxy(False), "0x" + "0" * 24 + "11" * 20, impl(True))
    assert d.verdict is not Verdict.ALLOW
    assert any("writable without owner authority" in r for r in d.reasons)


def test_implementations_may_differ_per_chain_and_verdicts_join_by_max():
    res = analyze_code(proxy(True))
    good = FakeChain(codes={DELEGATE: "h"})
    good.storage_of[(ACCOUNT, SLOT)] = "0x" + "0" * 24 + "11" * 20
    bad = FakeChain(codes={DELEGATE: "h"})
    bad.storage_of[(ACCOUNT, SLOT)] = "0x" + "0" * 24 + "22" * 20
    impls = {"0x" + "11" * 20: impl(True), "0x" + "22" * 20: impl(False)}
    resolver = make_resolver(lambda chain, addr: impls[addr])
    d = vet(ACCOUNT, DELEGATE, {1: good}, lambda j, h: res, resolve_proxy=resolver)
    assert d.verdict is Verdict.ALLOW
    d = vet(ACCOUNT, DELEGATE, {1: good, 8453: bad}, lambda j, h: res, resolve_proxy=resolver)
    assert d.verdict is Verdict.BLOCK  # no cross-chain mismatch block; the bad implementation decides
    assert not any("differs across chains" in r for r in d.reasons)


def test_resolution_switched_off_by_option():
    from delegavet.options import ABLATIONS

    res = analyze_code(proxy(True))
    st = FakeChain(codes={DELEGATE: "h"})
    st.storage_of[(ACCOUNT, SLOT)] = "0x" + "0" * 24 + "11" * 20
    d = vet(ACCOUNT, DELEGATE, {1: st}, lambda j, h: res, resolve_proxy=make_resolver(lambda c, a: impl(True)),
            opts=ABLATIONS["no proxy resolution"])
    assert d.verdict is Verdict.UNDECIDED


def test_beacon_selected_code_is_undecided():
    b = ProgramBuilder()
    b.node("fallback").edge("entry", "fallback")
    p = b.build()
    p.dynamic_selected = True
    assert analyze_code(p).verdict is Verdict.UNDECIDED


def test_witness_plan_names_writer_then_effect():
    from delegavet.patterns import p3_unbound_init
    from delegavet.witness import plans

    p = p3_unbound_init(flawed=True)
    p.block_selectors = {"init": {"0x19ab453c"}, "exec": {"0xb61d27f6"}}
    (w,) = plans(analyze_code(p))
    assert w["effect_selectors"] == ["0xb61d27f6"] and w["writer_selectors"] == ["0x19ab453c"]
    assert w["keys"] == ["s0"]
