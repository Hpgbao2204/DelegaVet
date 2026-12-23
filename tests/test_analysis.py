from __future__ import annotations

import pytest

from delegavet.analysis import Verdict, analyze_code
from delegavet.atoms import OWN, SIG, SIGW, cst, key
from delegavet.facts import EXT, SELF, infer
from delegavet.ir import (
    COMPUTED,
    EffectKind,
    ProgramBuilder,
    caller_is,
    caller_is_self,
    caller_is_stored,
    origin_check,
    signer_is_self,
)
from delegavet.patterns import EP, suite

from .conftest import ACCOUNT, DELEGATE, FakeChain

CALL = EffectKind.CALL


# ---------------------------------------------------------------- running examples of the paper


def example_a():
    b = ProgramBuilder()
    b.node("init", writes=["s0"]).edge("entry", "init")
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    b.node("sweep", effects=[CALL]).edge("entry", "sweep", caller_is_self())
    b.node("ping", selfcall=True).edge("entry", "ping")
    return b.build()


def example_b():
    b = ProgramBuilder()
    b.edge("entry", "validate", caller_is(EP))
    b.node("validate_ok").edge("validate", "validate_ok", signer_is_self(bound=True))
    b.node("execute", effects=[CALL]).edge("entry", "execute", caller_is(EP))
    b.node("set_key", writes=["s1"]).edge("entry", "set_key", caller_is_self())
    b.node("exec_key", effects=[CALL]).edge("entry", "exec_key", caller_is_stored("s1"))
    p = b.build()
    p.validation_success = {"validate_ok"}
    return p


def test_example_a_blocks_relay_and_unbound_init():
    r = analyze_code(example_a())
    f = r.facts
    assert f[("entry", SELF)] == frozenset()  # ping is reachable externally with no facts
    assert f[("sweep", EXT)] == {OWN}
    assert f[("sweep", SELF)] == frozenset()  # caller guard adds nothing in a self frame
    assert "s0" not in r.owner_locations
    assert r.verdict is Verdict.BLOCK
    assert ("sweep", SELF) in r.unauthorized and ("exec", EXT) in r.unauthorized


def test_example_b_allows_aa_wallet():
    r = analyze_code(example_b())
    assert r.facts[("validate_ok", EXT)] == {SIG, cst(EP)}
    assert SIG in r.composed[("execute", EXT)]  # refined by validation composition
    assert r.owner_locations == {"s1"}
    assert r.key_locations == {"s1"}
    assert r.verdict is Verdict.ALLOW


# ---------------------------------------------------------------- adversarial suite (IR models)


@pytest.mark.parametrize("case", suite(), ids=lambda c: c.name)
def test_suite_case(case, run_vet):
    decision = run_vet(case.program, storage=case.storage)
    assert decision.verdict is case.expected, decision.reasons


def test_no_flawed_case_is_allowed(run_vet):
    for case in suite():
        if case.flawed:
            assert run_vet(case.program, storage=case.storage).verdict is not Verdict.ALLOW, case.name


# ---------------------------------------------------------------- individual rules


def test_self_context_inherits_caller_facts():
    # Owner-only entry into a self-call keeps OWN in the self frame.
    b = ProgramBuilder()
    b.node("relay", selfcall=True).edge("entry", "relay", caller_is_self())
    b.node("pay", effects=[CALL]).edge("entry", "pay", caller_is_self())
    r = analyze_code(b.build())
    assert r.facts[("entry", SELF)] == {OWN}
    assert r.verdict is Verdict.ALLOW


def test_no_self_context_without_self_call_sites():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", caller_is_self())
    f = infer(b.build())
    assert not any(ctx == SELF for _, ctx in f.reachable)


def test_origin_guard_establishes_nothing():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", origin_check())
    assert analyze_code(b.build()).verdict is Verdict.BLOCK


def test_merge_takes_intersection():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL])
    b.edge("entry", "a", caller_is_self()).edge("a", "pay")
    b.edge("entry", "pay")  # second, unguarded path
    r = analyze_code(b.build())
    assert r.facts[("pay", EXT)] == frozenset()
    assert r.verdict is Verdict.BLOCK


def test_loop_reaches_greatest_fixpoint():
    b = ProgramBuilder()
    b.edge("entry", "head", caller_is_self())
    b.node("body", effects=[CALL])
    b.edge("head", "body").edge("body", "head")
    r = analyze_code(b.build())
    assert r.facts[("body", EXT)] == {OWN}
    assert r.verdict is Verdict.ALLOW


def test_unbound_signature_is_undecided_not_block():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", signer_is_self(bound=False))
    r = analyze_code(b.build())
    assert SIGW in r.composed[("pay", EXT)]
    assert r.verdict is Verdict.UNDECIDED


def test_top_node_is_undecided():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", caller_is_self())
    b.node("jump", top=True).edge("entry", "jump")
    assert analyze_code(b.build()).verdict is Verdict.UNDECIDED


def test_storage_selected_code_is_undecided():
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", caller_is_self())
    p = b.build()
    p.storage_selected = True
    assert analyze_code(p).verdict is Verdict.UNDECIDED


def test_guardian_owner_cycle_admitted_by_gfp():
    # Owner key s0 and guardian s1 can rotate each other; the cycle is entered only through OWN.
    b = ProgramBuilder()
    b.node("set_owner_by_guardian", writes=["s0"]).edge("entry", "set_owner_by_guardian", caller_is_stored("s1"))
    b.node("set_guardian_by_owner", writes=["s1"]).edge("entry", "set_guardian_by_owner", caller_is_stored("s0"))
    b.node("set_owner_by_self", writes=["s0"]).edge("entry", "set_owner_by_self", caller_is_self())
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    r = analyze_code(b.build())
    assert r.owner_locations == {"s0", "s1"}
    assert r.verdict is Verdict.ALLOW


def test_computed_write_removes_every_location():
    b = ProgramBuilder()
    b.node("set_owner", writes=["s0"]).edge("entry", "set_owner", caller_is_self())
    b.node("set_guardian", writes=["s1"]).edge("entry", "set_guardian", caller_is_self())
    b.node("poke", writes=[COMPUTED]).edge("entry", "poke")
    r = analyze_code(b.build())
    assert r.owner_locations == frozenset()


def test_validation_without_success_nodes_does_not_authorize():
    b = ProgramBuilder()
    b.node("execute", effects=[CALL]).edge("entry", "execute", caller_is(EP))
    assert analyze_code(b.build()).verdict is Verdict.BLOCK


def test_non_entry_point_constant_is_not_composed():
    other = "0x000000000000000000000000000000000000beef"
    b = ProgramBuilder()
    b.edge("entry", "validate", caller_is(other))
    b.node("validate_ok").edge("validate", "validate_ok", signer_is_self(bound=True))
    b.node("execute", effects=[CALL]).edge("entry", "execute", caller_is(other))
    p = b.build()
    p.validation_success = {"validate_ok"}
    assert analyze_code(p).verdict is Verdict.BLOCK


def test_key_atom_requires_owner_installed_location():
    b = ProgramBuilder()
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    r = analyze_code(b.build())
    assert key("s0") in r.composed[("exec", EXT)]
    # no writer at all: s0 is in O (it can only be unset or set before), and the context check decides
    assert r.owner_locations == {"s0"} and r.verdict is Verdict.ALLOW


# ---------------------------------------------------------------- context check


def owner_key_program():
    b = ProgramBuilder()
    b.node("set_key", writes=["s0"]).edge("entry", "set_key", caller_is_self())
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    return b.build()


def test_context_blocks_planted_key(run_vet):
    planted = "0x" + "0" * 24 + "11" * 20
    assert run_vet(owner_key_program(), storage={"s0": planted}).verdict is Verdict.BLOCK


def test_context_accepts_wallet_address(run_vet):
    w = "0x" + "22" * 20
    word = "0x" + "0" * 24 + "22" * 20
    assert run_vet(owner_key_program(), storage={"s0": word}, wallet=frozenset({w})).verdict is Verdict.ALLOW


def test_context_undecided_when_current_delegate_not_allowed(run_vet):
    other = "0x" + "33" * 20
    d = run_vet(owner_key_program(), current=other, current_verdict=Verdict.BLOCK)
    assert d.verdict is Verdict.UNDECIDED
    d = run_vet(owner_key_program(), current=other, current_verdict=Verdict.ALLOW)
    assert d.verdict is Verdict.ALLOW


def test_resolution_blocks_missing_or_different_code():
    from delegavet.context import vet

    r = analyze_code(owner_key_program())
    a = FakeChain(codes={DELEGATE: "h1"})
    missing = FakeChain()
    other = FakeChain(codes={DELEGATE: "h2"})
    assert vet(ACCOUNT, DELEGATE, {1: a, 10: missing}, lambda j, h: r).verdict is Verdict.BLOCK
    assert vet(ACCOUNT, DELEGATE, {1: a, 10: other}, lambda j, h: r).verdict is Verdict.BLOCK
    assert vet(ACCOUNT, DELEGATE, {1: a, 10: FakeChain(codes={DELEGATE: "h1"})}, lambda j, h: r).verdict is Verdict.ALLOW


# ---------------------------------------------------------------- path sets (guards combined with "or")


def or_guarded(second):
    b = ProgramBuilder()
    b.edge("entry", "j", caller_is_self())        # first disjunct passes
    b.edge("entry", "b1")
    b.edge("b1", "j", second)                     # second disjunct passes
    b.node("pay", effects=[CALL]).edge("j", "pay")
    b.edge("entry", "validate", caller_is(EP))
    b.node("validate_ok").edge("validate", "validate_ok", signer_is_self(bound=True))
    p = b.build()
    p.validation_success = {"validate_ok"}
    return p


def test_or_guard_with_entry_point_is_allowed_only_with_path_sets():
    from dataclasses import replace

    from delegavet.options import FULL

    p = or_guarded(caller_is(EP))
    assert analyze_code(p, opts=replace(FULL, path_sets=False)).verdict is Verdict.BLOCK  # intersection is empty
    assert analyze_code(p).verdict is Verdict.ALLOW  # path classes are the default


def test_or_guard_with_operator_constant_stays_blocked():
    from dataclasses import replace

    from delegavet.options import FULL

    p = or_guarded(caller_is("0x" + "77" * 20))
    assert analyze_code(p, opts=replace(FULL, path_sets=True)).verdict is Verdict.BLOCK


@pytest.mark.parametrize("case", suite(), ids=lambda c: c.name)
def test_path_sets_agree_on_suite(case, run_vet):
    from dataclasses import replace

    from delegavet.options import FULL

    assert analyze_code(case.program, opts=replace(FULL, path_sets=False)).verdict is analyze_code(case.program).verdict


def module_account(install_guard):
    from delegavet.ir import Effect

    b = ProgramBuilder()
    b.node("install", writes=["m:modules"]).edge("entry", "install", install_guard)
    b.node("fallback", effects=[Effect(EffectKind.MODULE, "m:modules")]).edge("entry", "fallback")
    p = b.build()
    p.extra_locations.add("m:modules")
    return p


def test_owner_installed_module_call_is_undecided():
    assert analyze_code(module_account(caller_is_self())).verdict is Verdict.UNDECIDED


def test_module_installable_by_anyone_is_blocked():
    assert analyze_code(module_account(None)).verdict is Verdict.BLOCK


def test_plain_unguarded_call_still_blocks_next_to_module():
    p = module_account(caller_is_self())
    p.nodes["pay"] = type(p.nodes["install"])("pay", [__import__("delegavet.ir", fromlist=["Effect"]).Effect(EffectKind.CALL)])
    p.edges.append(type(p.edges[0])("entry", "pay"))
    assert analyze_code(p).verdict is Verdict.BLOCK


# ---------------------------------------------------------------- caller-funded deposit (Def. 1 exception)


def test_deposit_in_external_context_is_not_an_effect():
    from delegavet.ir import Effect

    b = ProgramBuilder()
    b.node("addDeposit", effects=[Effect(EffectKind.DEPOSIT)]).edge("entry", "addDeposit")
    assert analyze_code(b.build()).verdict is Verdict.ALLOW


def test_deposit_reached_through_a_self_call_is_an_effect():
    from delegavet.ir import Effect

    b = ProgramBuilder()
    b.node("addDeposit", effects=[Effect(EffectKind.DEPOSIT)]).edge("entry", "addDeposit")
    b.node("relay", selfcall=True).edge("entry", "relay")  # unguarded self-call relay
    r = analyze_code(b.build())
    assert r.verdict is Verdict.BLOCK and ("addDeposit", SELF) in r.unauthorized


def test_deposit_next_to_a_plain_call_keeps_the_call():
    from delegavet.ir import Effect

    b = ProgramBuilder()
    b.node("n", effects=[Effect(EffectKind.DEPOSIT), Effect(EffectKind.CALL)]).edge("entry", "n")
    assert analyze_code(b.build()).verdict is Verdict.BLOCK


# ---------------------------------------------------------------- T_c: constant callers that are contracts

K = "0x" + "c0" * 20


def guarded_by_constant(extra_unguarded=False):
    b = ProgramBuilder()
    b.node("pay", effects=[CALL]).edge("entry", "pay", caller_is(K))
    if extra_unguarded:
        b.edge("entry", "pay")
    return b.build()


def test_constant_contract_caller_is_undecided():
    r = analyze_code(guarded_by_constant(), contract_constants=frozenset({K}))
    assert r.verdict is Verdict.UNDECIDED
    assert any("cst_contract_caller" in x for x in r.reasons)


def test_constant_eoa_caller_is_blocked():
    assert analyze_code(guarded_by_constant(), contract_constants=frozenset()).verdict is Verdict.BLOCK


def test_unguarded_class_next_to_contract_caller_class_still_blocks():
    r = analyze_code(guarded_by_constant(extra_unguarded=True), contract_constants=frozenset({K}))
    assert r.verdict is Verdict.BLOCK


def test_constant_callers_lists_guard_constants_without_entry_points():
    from delegavet.analysis import constant_callers

    assert constant_callers(guarded_by_constant()) == {K}


# ---------------------------------------------------------------- phi constants (MAGIC-returning checks)


def magic_program(second_path_checks_signature):
    """isValidSignature inlined: path A verifies the signature and selects MAGIC; path B selects
    MAGIC (if second_path_checks_signature is False: without any check) or FAIL; the caller requires
    the selected value == MAGIC before the effect."""
    from delegavet.atoms import Atom
    from delegavet.ir import Edge

    b = ProgramBuilder()
    b.edge("entry", "a", signer_is_self(bound=True))
    b.edge("entry", "b")
    b.node("pay", effects=[CALL])
    p = b.build()
    p.nodes["m"] = type(p.nodes["a"])("m")
    p.edges.append(Edge("a", "m", None, frozenset({Atom("val", "v=MAGIC")})))
    p.edges.append(Edge("b", "m", None, frozenset({Atom("val", f"v={'MAGIC' if not second_path_checks_signature else 'FAIL'}")})))
    p.edges.append(Edge("m", "pay", None, frozenset(), ("v", "MAGIC", True)))
    return p


def test_failure_constant_path_is_pruned():
    assert analyze_code(magic_program(second_path_checks_signature=True)).verdict is Verdict.ALLOW


def test_magic_without_signature_check_stays_unauthorized():
    assert analyze_code(magic_program(second_path_checks_signature=False)).verdict is Verdict.BLOCK


def test_value_tags_are_overwritten_by_a_later_phi():
    from delegavet.atoms import Atom
    from delegavet.ir import Edge

    p = magic_program(second_path_checks_signature=True)
    # path b gets FAIL, then a later phi resets v to MAGIC without a check: must not be pruned
    p.nodes["r"] = type(p.nodes["a"])("r")
    p.edges = [e for e in p.edges if not (e.src == "b" and e.dst == "m")]
    p.edges.append(Edge("b", "r", None, frozenset({Atom("val", "v=FAIL")})))
    p.edges.append(Edge("r", "m", None, frozenset({Atom("val", "v=MAGIC")})))
    assert analyze_code(p).verdict is Verdict.BLOCK


def test_key_guarding_a_writer_of_o_is_read_by_the_context_check(run_vet):
    """A guardian slot g guards the only writer of the owner slot o. A guardian planted in g before the
    delegation could rewrite o after the check, so S_key holds g as well as o."""
    b = ProgramBuilder()
    b.node("set_guardian", writes=["g"]).edge("entry", "set_guardian", caller_is_self())
    b.node("rotate", writes=["o"]).edge("entry", "rotate", caller_is_stored("g"))
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("o"))
    p = b.build()
    r = analyze_code(p)
    assert r.owner_locations == {"g", "o"}
    assert r.key_locations == {"g", "o"}
    assert r.verdict is Verdict.ALLOW
    planted = run_vet(p, storage={"g": "0x" + "ab" * 20})
    assert planted.verdict is Verdict.BLOCK, planted.reasons


def _aa_wallet(extra_guard: bool):
    """Example B; with extra_guard the execute path also compares the caller with s9, which anyone sets."""
    b = ProgramBuilder()
    b.edge("entry", "validate", caller_is(EP))
    b.node("validate_ok").edge("validate", "validate_ok", signer_is_self(bound=True))
    if extra_guard:
        b.node("open_init", writes=["s9"]).edge("entry", "open_init")
        b.edge("entry", "ep_ok", caller_is(EP))
        b.node("execute", effects=[CALL]).edge("ep_ok", "execute", caller_is_stored("s9"))
    else:
        b.node("execute", effects=[CALL]).edge("entry", "execute", caller_is(EP))
    p = b.build()
    p.validation_success = {"validate_ok"}
    return p


def test_composition_is_monotone_in_the_path_class():
    """A stronger guard never loses admission: {cst(E), key(s9)} composes like {cst(E)} (review counterexample)."""
    weak, strong = analyze_code(_aa_wallet(False)), analyze_code(_aa_wallet(True))
    assert weak.verdict is Verdict.ALLOW
    assert SIG in strong.composed[("execute", EXT)]
    assert strong.verdict is Verdict.ALLOW


def test_installed_key_needs_a_bound_digest():
    """A signature of an installed key over an unbound digest (replayable) does not authorize an effect."""
    from delegavet.ir import signer_is_stored

    def prog(bound: bool):
        b = ProgramBuilder()
        b.node("set_key", writes=["s1"]).edge("entry", "set_key", caller_is_self())
        b.node("exec", effects=[CALL]).edge("entry", "exec", signer_is_stored("s1", nonzero=True, bound=bound))
        return b.build()

    assert analyze_code(prog(True)).verdict is Verdict.ALLOW
    assert analyze_code(prog(False)).verdict is not Verdict.ALLOW
