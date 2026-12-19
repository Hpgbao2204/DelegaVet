"""IR models of the eight flaw patterns of the adversarial suite, each with a repaired twin.

These are hand-written programs at the level of the analysis IR. They drive the unit tests and the
ablation of RQ3 before the Solidity suite and the decompiler adapter exist. Pattern P8 (storage residue)
is a context flaw: its code is the repaired form of P3 and the flaw lies in the account storage, so the
model carries the storage that the context check reads.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .analysis import Verdict
from .atoms import ENTRY_POINTS
from .ir import (
    COMPUTED,
    Effect,
    EffectKind,
    Program,
    ProgramBuilder,
    caller_is,
    caller_is_self,
    caller_is_stored,
    signer_is_self,
    signer_is_stored,
)

EP = sorted(ENTRY_POINTS)[0]
ATTACKER = "0x00000000000000000000000000000000000a77ac"
CALL = EffectKind.CALL


@dataclass
class Case:
    name: str
    pattern: str
    flawed: bool
    program: Program
    expected: Verdict
    storage: dict[str, str] = field(default_factory=dict)  # account storage for the context check


def p1_self_call_relay(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.node("ping", selfcall=True)
    if flawed:
        b.edge("entry", "ping")
    else:
        b.edge("entry", "ping", caller_is_self())
    b.node("sweep", effects=[CALL]).edge("entry", "sweep", caller_is_self())
    return b.build()


def p2_permissive_validation(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.edge("entry", "validate", caller_is(EP))
    b.node("validate_ok")
    if flawed:
        b.edge("validate", "validate_ok")
    else:
        b.edge("validate", "validate_ok", signer_is_self(bound=True))
    b.node("execute", effects=[CALL]).edge("entry", "execute", caller_is(EP))
    p = b.build()
    p.validation_success = {"validate_ok"}
    return p


def p3_unbound_init(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.node("init", writes=["s0"])
    b.edge("entry", "init", None if flawed else caller_is_self())
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    return b.build()


def p4_failed_recovery(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.node("set_signer", writes=["s1"]).edge("entry", "set_signer", caller_is_self())
    b.node("exec", effects=[CALL]).edge("entry", "exec", signer_is_stored("s1", nonzero=not flawed))
    return b.build()


def p5_unbound_signature(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.node("exec", effects=[CALL]).edge("entry", "exec", signer_is_self(bound=not flawed))
    return b.build()


def p6_computed_write(flawed: bool) -> Program:
    b = ProgramBuilder()
    b.node("set_owner", writes=["s0"]).edge("entry", "set_owner", caller_is_self())
    b.node("deposit", writes=[COMPUTED if flawed else "balances"]).edge("entry", "deposit")
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_stored("s0"))
    return b.build()


def p7_library_path(flawed: bool) -> Program:
    # The library reached by a delegate call to a constant is part of P; its function body is inlined here.
    b = ProgramBuilder()
    b.node("lib_entry")
    b.edge("entry", "lib_entry", None if flawed else caller_is_self())
    b.node("lib_transfer", effects=[CALL]).edge("lib_entry", "lib_transfer")
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_self())
    return b.build()


def p9_unauthorized_answer(flawed: bool) -> Program:
    """ERC-1271: isValidSignature returns the magic value. Flawed: unconditionally, so a protocol that
    asks A (Permit2, order books) accepts any signature. Repaired: only when A signed the queried hash.
    The account's own execution function is owner-only in both."""
    b = ProgramBuilder()
    b.node("exec", effects=[CALL]).edge("entry", "exec", caller_is_self())
    b.node("magic", effects=[Effect(EffectKind.ANSWER)])
    b.edge("entry", "magic", None if flawed else signer_is_self(bound=False, hashdep=True))
    return b.build()


def p8_storage_residue() -> Program:
    return p3_unbound_init(flawed=False)


def suite() -> list[Case]:
    cases: list[Case] = []
    makers = [
        ("P1", "self-call relay", p1_self_call_relay, Verdict.BLOCK),
        ("P2", "permissive validation", p2_permissive_validation, Verdict.BLOCK),
        ("P3", "unbound initialization", p3_unbound_init, Verdict.BLOCK),
        ("P4", "failed recovery vs unset slot", p4_failed_recovery, Verdict.BLOCK),
        ("P5", "signature without account binding", p5_unbound_signature, Verdict.UNDECIDED),
        ("P6", "write to computed slot", p6_computed_write, Verdict.BLOCK),
        ("P7", "library with third-party path", p7_library_path, Verdict.BLOCK),
        ("P9", "unauthorized ERC-1271 answer", p9_unauthorized_answer, Verdict.BLOCK),
    ]
    for pid, name, make, flawed_verdict in makers:
        cases.append(Case(f"{pid}-flawed", name, True, make(True), flawed_verdict))
        cases.append(Case(f"{pid}-repaired", name, False, make(False), Verdict.ALLOW))
    cases.append(
        Case("P8-flawed", "storage residue", True, p8_storage_residue(), Verdict.BLOCK, {"s0": ATTACKER})
    )
    cases.append(Case("P8-repaired", "storage residue", False, p8_storage_residue(), Verdict.ALLOW, {}))
    return cases
