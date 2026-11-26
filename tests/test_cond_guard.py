"""Guards that hold only on paths through one phi operand (root key vs registered key)."""

from __future__ import annotations

from dataclasses import replace

from delegavet.analysis import Verdict, analyze_code
from delegavet.atoms import Atom
from delegavet.ir import Edge, ProgramBuilder, signer_is_self


def _program(tag_on_root: bool):
    # entry -> root (phi operand from 'root') or reg (operand from 'reg') -> join -> check -> act(effect)
    b = ProgramBuilder()
    b.node("act", effects=["call"])
    for e in (("entry", "root"), ("entry", "reg"), ("root", "join"), ("reg", "join"), ("join", "check")):
        b.edge(*e)
    p = b.p
    tag = Atom("val", "pk=@root")
    p.edges = [replace(e, tags=frozenset({tag})) if (e.src, e.dst) == ("root", "join") and tag_on_root else e
               for e in p.edges]
    p.edges.append(Edge("check", "act", None, frozenset(), None, (("pk", "@root", signer_is_self(bound=True)),)))
    p.validate()
    return p


def test_conditional_guard_only_on_its_phi_path():
    r = analyze_code(_program(tag_on_root=True))
    # the 'reg' path reaches the effect without the root-key signature: still unauthorized
    assert r.verdict is Verdict.BLOCK


def test_conditional_guard_authorizes_when_every_path_carries_it():
    p = _program(tag_on_root=True)
    p.edges = [e for e in p.edges if (e.src, e.dst) not in {("entry", "reg"), ("reg", "join")}]
    del p.nodes["reg"]
    p.validate()
    assert analyze_code(p).verdict is Verdict.ALLOW


def test_conditional_guard_without_tag_gives_nothing():
    p = _program(tag_on_root=False)
    p.edges = [e for e in p.edges if (e.src, e.dst) not in {("entry", "reg"), ("reg", "join")}]
    del p.nodes["reg"]
    p.validate()
    assert analyze_code(p).verdict is Verdict.BLOCK
