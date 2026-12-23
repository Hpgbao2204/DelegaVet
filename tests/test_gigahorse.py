"""The adapter turns DV_* relations into the IR (fixtures mimic the client output for example A and B)."""

from __future__ import annotations

from pathlib import Path

from delegavet.analysis import Verdict, analyze_code
from delegavet.gigahorse import load_program
from delegavet.patterns import EP


def write(out: Path, rel: str, rows: list[tuple[str, ...]]) -> None:
    (out / f"{rel}.csv").write_text("".join("\t".join(r) + "\n" for r in rows))


def base(out: Path, blocks: list[str], edges: list[tuple[str, str]]) -> None:
    write(out, "DV_Block", [(b,) for b in blocks])
    write(out, "DV_Entry", [("0x0",)])
    write(out, "DV_Edge", edges)


def test_example_a_from_relations(tmp_path):
    blocks = ["0x0", "init", "exec_chk", "exec", "sweep_chk", "sweep", "ping"]
    base(tmp_path, blocks, [("0x0", "init"), ("0x0", "exec_chk"), ("exec_chk", "exec"),
                            ("0x0", "sweep_chk"), ("sweep_chk", "sweep"), ("0x0", "ping")])
    write(tmp_path, "DV_Guard", [("exec_chk", "exec", "caller==sload", "g:0x0", "-", "-"),
                                 ("sweep_chk", "sweep", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("exec", "call"), ("sweep", "call")])
    write(tmp_path, "DV_SelfCall", [("ping",)])
    write(tmp_path, "DV_Write", [("init", "g:0x0")])
    p, dcalls = load_program(tmp_path)
    assert dcalls == {}
    assert analyze_code(p).verdict is Verdict.BLOCK


def test_example_b_from_relations_with_chained_guards(tmp_path):
    blocks = ["0x0", "v", "v_ok", "x", "x_go", "k", "k_set", "e", "e_go"]
    base(tmp_path, blocks, [("0x0", "v"), ("v", "v_ok"), ("0x0", "x"), ("x", "x_go"),
                            ("0x0", "k"), ("k", "k_set"), ("0x0", "e"), ("e", "e_go")])
    write(tmp_path, "DV_Guard", [
        ("0x0", "v", "caller==const", "-", EP, "-"),
        ("v", "v_ok", "ecrecover==address", "-", "-", "c1"),
        ("v", "v_ok", "caller==const", "-", EP, "-"),  # two guards on one edge: chained
        ("x", "x_go", "caller==const", "-", EP, "-"),
        ("k", "k_set", "caller==address", "-", "-", "-"),
        ("e", "e_go", "caller==sload", "g:0x1", "-", "-"),
    ])
    write(tmp_path, "DV_Bound", [("c1",)])
    write(tmp_path, "DV_Effect", [("x_go", "call"), ("e_go", "call")])
    write(tmp_path, "DV_Write", [("k_set", "g:0x1")])
    write(tmp_path, "DV_ValidationSuccess", [("v_ok",)])
    p, _ = load_program(tmp_path)
    assert any("#" in n for n in p.nodes)  # intermediate node of the guard chain
    r = analyze_code(p)
    assert r.verdict is Verdict.ALLOW, r.reasons
    assert r.key_locations == {"g:0x1"}


def test_unbound_signature_without_bound_relation(tmp_path):
    base(tmp_path, ["0x0", "a", "b"], [("0x0", "a"), ("a", "b")])
    write(tmp_path, "DV_Guard", [("a", "b", "ecrecover==address", "-", "-", "c9")])
    write(tmp_path, "DV_Effect", [("b", "call")])
    p, _ = load_program(tmp_path)
    assert analyze_code(p).verdict is Verdict.UNDECIDED


def test_library_merge_brings_third_party_path_into_p(tmp_path):
    from delegavet.gigahorse import mark_unresolved, merge_library

    lib_out = tmp_path / "lib"
    lib_out.mkdir()
    base(lib_out, ["0x0", "send"], [("0x0", "send")])
    write(lib_out, "DV_Effect", [("send", "call")])
    main_out = tmp_path / "main"
    main_out.mkdir()
    base(main_out, ["0x0", "f", "g"], [("0x0", "f"), ("f", "g")])
    write(main_out, "DV_DelegateConst", [("f", "0x77a7")])
    p, dcalls = load_program(main_out)
    assert list(dcalls) == ["0x" + "0" * 36 + "77a7"]
    lib, _ = load_program(lib_out)
    merge_library(p, lib, "Lib", dcalls["0x" + "0" * 36 + "77a7"])
    assert analyze_code(p).verdict is Verdict.BLOCK  # unguarded path reaches the library's call

    q, dq = load_program(main_out)
    mark_unresolved(q, next(iter(dq.values())))
    assert analyze_code(q).verdict is Verdict.BLOCK


def test_phi_guard_splits_block_per_predecessor(tmp_path):
    # require(msg.sender == address(this) || msg.sender == E): b0 jumps to j on caller==self;
    # b1 computes caller==E; j jumps on phi(c0, c1) to the effect.
    base(tmp_path, ["0x0", "b0", "b1", "j", "go"], [("0x0", "b0"), ("b0", "j"), ("b0", "b1"), ("b1", "j"), ("j", "go")])
    write(tmp_path, "DV_Guard", [("b0", "j", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_PhiGuard", [("b1", "j", "go", "caller==const", "-", EP, "-"),
                                    ("b0", "j", "go", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("go", "call")])
    p, _ = load_program(tmp_path)
    assert {"j@b0", "j@b1"} <= set(p.nodes)
    from delegavet.facts import EXT, infer
    from delegavet.atoms import OWN, cst

    f = infer(p)
    assert f[("j@b0", EXT)] == {OWN}
    assert cst(EP) in f[("go", EXT)] or f[("go", EXT)] == frozenset()  # intersection loses the "or"


def test_call_strings_return_to_the_right_call_site(tmp_path):
    # Two public functions share a private helper h. pub_a guards with caller==self before calling h and
    # then pays; pub_b calls h without a guard and does nothing after. Context-insensitively, h's exit
    # returns into pub_a's continuation from pub_b too, so the payment looks unguarded.
    blocks = ["0x0", "a", "a_ok", "a_ret", "b", "b_ret", "h", "h_exit"]
    base(tmp_path, blocks, [("0x0", "a"), ("a", "a_ok"), ("a_ok", "h"), ("h_exit", "a_ret"), ("0x0", "b"),
                            ("b", "h"), ("h_exit", "b_ret"), ("h", "h_exit")])
    write(tmp_path, "DV_LocalEdge", [("0x0", "a"), ("a", "a_ok"), ("a_ok", "a_ret"), ("0x0", "b"), ("b", "b_ret"),
                                     ("h", "h_exit")])
    write(tmp_path, "DV_Call", [("a_ok", "h", "a_ret"), ("b", "h", "b_ret")])
    write(tmp_path, "DV_Exit", [("h_exit", "h")])
    write(tmp_path, "DV_Guard", [("a", "a_ok", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("a_ret", "call")])
    p, _ = load_program(tmp_path)
    assert analyze_code(p).verdict is Verdict.ALLOW
    q, _ = load_program(tmp_path, call_strings=False)
    assert analyze_code(q).verdict is Verdict.BLOCK


def test_self_delegatecall_reenters_dispatcher_in_same_context(tmp_path):
    # multicall: an unguarded function delegatecalls address(this); the effect is guarded by caller==self.
    base(tmp_path, ["0x0", "mc", "chk", "pay"], [("0x0", "mc"), ("0x0", "chk"), ("chk", "pay")])
    write(tmp_path, "DV_Guard", [("chk", "pay", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("pay", "call")])
    write(tmp_path, "DV_SelfDelegate", [("mc",)])
    p, _ = load_program(tmp_path)
    assert ("mc", "0x0") in {(e.src, e.dst) for e in p.edges}
    assert analyze_code(p).verdict is Verdict.ALLOW  # the guard still applies inside the re-entry


def test_recursive_helper_shared_by_guarded_and_unguarded_paths(tmp_path):
    # h is recursive (calls itself); pub_a calls h after caller==self, pub_b calls h without a guard.
    # The effect after h returns in pub_a's continuation is guarded; the effect inside h is reached from
    # both, so it must stay unauthorized.
    blocks = ["0x0", "a", "a_ok", "a_ret", "b", "b_ret", "h", "h_rec", "h_rret", "h_exit", "pay"]
    base(tmp_path, blocks, [("0x0", "a"), ("a", "a_ok"), ("0x0", "b")])
    write(tmp_path, "DV_LocalEdge", [("0x0", "a"), ("a", "a_ok"), ("0x0", "b"), ("h", "h_rec"), ("h", "pay"),
                                     ("pay", "h_exit"), ("h_rret", "h_exit")])
    write(tmp_path, "DV_Call", [("a_ok", "h", "a_ret"), ("b", "h", "b_ret"), ("h_rec", "h", "h_rret")])
    write(tmp_path, "DV_Exit", [("h_exit", "h")])
    write(tmp_path, "DV_Guard", [("a", "a_ok", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("pay", "call")])
    p, _ = load_program(tmp_path)
    assert p.context_sensitive
    r = analyze_code(p)
    assert r.verdict is Verdict.BLOCK
    assert any(n.startswith("pay") for n, _ in r.unauthorized)


def test_fallback_reason_recorded_without_calls(tmp_path):
    from delegavet.gigahorse import _Fallback

    e = _Fallback("cap")
    assert e.reason == "cap"


def test_phi_in_predecessor_block_splits_the_pair(tmp_path):
    # Same guard, but the phi sits in m (the merge) and the jump on it in j, m's only successor.
    base(tmp_path, ["0x0", "b0", "b1", "m", "j", "go"],
         [("0x0", "b0"), ("b0", "m"), ("b0", "b1"), ("b1", "m"), ("m", "j"), ("j", "go")])
    write(tmp_path, "DV_Guard", [("b0", "m", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_PhiGuard", [("b1", "j", "go", "caller==const", "-", EP, "-"),
                                    ("b0", "j", "go", "caller==address", "-", "-", "-")])
    write(tmp_path, "DV_Effect", [("go", "call")])
    p, _ = load_program(tmp_path)
    assert {"m@b0", "m@b1", "j@b0", "j@b1"} <= set(p.nodes)
    from delegavet.atoms import OWN, cst
    from delegavet.facts import EXT
    from delegavet.paths import infer_paths

    _, paths = infer_paths(p)
    classes = paths[("go", EXT)]
    assert classes and all(d & {OWN, cst(EP)} for d in classes)


def _dispatcher_with_a_lost_function(out: Path, last_op: str) -> None:
    """0x0 dispatches to a guarded transfer and to a synthesized block 0xea170 without successor."""
    base(out, ["0x0", "0x36", "x", "0xea170"], [("0x0", "0x36"), ("0x0", "0xea170"), ("0x36", "x")])
    write(out, "DV_Guard", [("0x36", "x", "caller==address", "-", "-", "-")])
    write(out, "DV_Effect", [("x", "call")])
    write(out, "TAC_Block", [("0x5", "0x0"), ("0x3f", "0x36"), ("0x50", "x"), ("0xea190", "0xea170")])
    write(out, "TAC_Op", [("0x5", "JUMPI"), ("0x3f", "JUMPI"), ("0x50", "STOP"), ("0xea190", last_op)])


def test_block_without_successor_that_does_not_halt_is_unresolved(tmp_path):
    _dispatcher_with_a_lost_function(tmp_path, "CONST")
    p, _ = load_program(tmp_path)
    r = analyze_code(p)
    assert r.verdict is Verdict.UNDECIDED
    assert r.reasons == ["unresolved jump at 0xea170"]


def test_halting_block_without_successor_is_resolved(tmp_path):
    for op in ("STOP", "RETURN", "REVERT", "INVALID", "THROW", "SELFDESTRUCT"):
        _dispatcher_with_a_lost_function(tmp_path, op)
        assert not any(n.top for n in load_program(tmp_path)[0].nodes.values()), op


def test_dead_end_keeps_a_block_verdict_and_counts_only_when_reached(tmp_path):
    _dispatcher_with_a_lost_function(tmp_path, "CONST")
    write(tmp_path, "DV_Guard", [])  # the transfer has no guard: still BLOCK
    assert analyze_code(load_program(tmp_path)[0]).verdict is Verdict.BLOCK
    _dispatcher_with_a_lost_function(tmp_path, "CONST")
    write(tmp_path, "DV_Edge", [("0x0", "0x36"), ("0x36", "x")])  # nothing leads to the block
    assert analyze_code(load_program(tmp_path)[0]).verdict is Verdict.ALLOW


def test_dead_end_inside_a_private_function_survives_call_strings(tmp_path):
    base(tmp_path, ["0x0", "f", "r"], [("0x0", "f")])
    write(tmp_path, "DV_Call", [("0x0", "f", "r")])
    write(tmp_path, "DV_LocalEdge", [("0x0", "r")])
    write(tmp_path, "TAC_Block", [("0x1", "0x0"), ("0x2", "f"), ("0x3", "r")])
    write(tmp_path, "TAC_Op", [("0x1", "CALLPRIVATE"), ("0x2", "CONST"), ("0x3", "STOP")])
    r = analyze_code(load_program(tmp_path)[0])
    assert r.verdict is Verdict.UNDECIDED
    assert r.reasons[0].startswith("unresolved jump at f")
