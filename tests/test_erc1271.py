"""ERC-1271 answers as effects: isValidSignature returning the magic value must rest on A's signature,
or an owner-installed key's, over the queried hash (IR level; the corpus checks the decompiled form)."""

from __future__ import annotations

from dataclasses import replace

from delegavet.analysis import Verdict, analyze_code
from delegavet.ir import (
    Effect,
    EffectKind,
    ProgramBuilder,
    caller_is,
    caller_is_self,
    caller_is_stored,
    nested_1271,
    signer_is_member,
    signer_is_self,
    signer_is_stored,
)
from delegavet.options import FULL

ANSWER = Effect(EffectKind.ANSWER)


def account(answer_guard=None, *, answer=ANSWER, extra=None):
    b = ProgramBuilder()
    b.node("exec", effects=[EffectKind.CALL]).edge("entry", "exec", caller_is_self())
    b.node("set_key", writes=["s0"]).edge("entry", "set_key", caller_is_self())
    b.node("ans", effects=[answer]).edge("entry", "ans", answer_guard)
    if extra:
        extra(b)
    return b.build()


def verdict(p, **kw):
    return analyze_code(p, opts=replace(FULL, **kw)).verdict


def test_always_magic_blocks():
    assert verdict(account()) is Verdict.BLOCK
    assert verdict(account(), erc1271=False) is Verdict.ALLOW  # client-v3.2 allowed it


def test_signature_of_a_over_the_hash_allows():
    assert verdict(account(signer_is_self(bound=False, hashdep=True))) is Verdict.ALLOW


def test_signature_that_ignores_the_hash_blocks():
    # bound or not, a signature over another digest says nothing about the queried hash
    assert verdict(account(signer_is_self(bound=False, hashdep=False))) is Verdict.BLOCK
    assert verdict(account(signer_is_self(bound=True, hashdep=False))) is Verdict.BLOCK


def test_stored_owner_key_allows_only_when_owner_installed():
    assert verdict(account(signer_is_stored("s0", nonzero=True, hashdep=True))) is Verdict.ALLOW
    assert verdict(account(signer_is_stored("s0", nonzero=False, hashdep=True))) is Verdict.BLOCK

    def open_init(b):
        b.node("init", writes=["s0"]).edge("entry", "init")

    assert verdict(account(signer_is_stored("s0", nonzero=True, hashdep=True), extra=open_init)) is Verdict.BLOCK


def test_nested_answer_of_owner_key():
    assert verdict(account(nested_1271("s0"))) is Verdict.ALLOW
    assert verdict(account(answer=Effect(EffectKind.ANSWER, "nested:s0"))) is Verdict.ALLOW

    def open_init(b):
        b.node("init", writes=["s9"]).edge("entry", "init")

    # anyone can install the key at s9: s9 is not in O
    assert verdict(account(answer=Effect(EffectKind.ANSWER, "nested:s9"), extra=open_init)) is Verdict.BLOCK


def test_module_answer_is_undecided():
    def module_slot(b):
        b.node("install", writes=["m:v"]).edge("entry", "install", caller_is_self())

    p = account(answer=Effect(EffectKind.ANSWER, "module:m:v"), extra=module_slot)
    p.extra_locations.add("m:v")
    assert verdict(p) is Verdict.UNDECIDED


def test_query_from_owner_or_owner_key_is_not_a_leak():
    assert verdict(account(caller_is_self())) is Verdict.ALLOW
    assert verdict(account(caller_is_stored("s0"))) is Verdict.ALLOW


def test_answer_counts_only_in_external_frames():
    b = ProgramBuilder()
    b.node("ping", selfcall=True).edge("entry", "ping", caller_is_self())
    b.node("ans", effects=[ANSWER]).edge("entry", "ans", caller_is_self())
    assert verdict(b.build()) is Verdict.ALLOW


def test_constant_contract_caller_is_undecided():
    k = "0x000000000022d473030f116ddee9f6b43ac78ba3"
    p = account(caller_is(k))
    assert analyze_code(p, contract_constants=frozenset({k})).verdict is Verdict.UNDECIDED


def test_signer_in_owner_installed_key_set_allows():
    assert verdict(account(signer_is_member("s0", hashdep=True))) is Verdict.ALLOW
    assert verdict(account(signer_is_member("s0", hashdep=False))) is Verdict.BLOCK

    def open_add(b):
        b.node("add", writes=["s0"]).edge("entry", "add")

    assert verdict(account(signer_is_member("s0", hashdep=True), extra=open_add)) is Verdict.BLOCK


def test_branchless_answer_carries_its_test():
    cond = Effect(EffectKind.ANSWER, "cond")
    p = account(answer=cond)
    p.nodes["ans"].answer_guards = [signer_is_self(bound=False, hashdep=True)]
    assert verdict(p) is Verdict.ALLOW
    p = account(answer=cond)  # no recognized test: magic for anyone
    assert verdict(p) is Verdict.BLOCK
