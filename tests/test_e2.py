from __future__ import annotations

import random

from experiments.e2_confirm import ACCOUNT, calldata, effects_of


def test_effects_counts_only_account_frames():
    trace = {"type": "CALL", "from": "0xatt", "to": ACCOUNT, "calls": [
        {"type": "STATICCALL", "from": ACCOUNT, "to": "0x0000000000000000000000000000000000000001"},
        {"type": "CALL", "from": ACCOUNT, "to": ACCOUNT, "calls": [  # self-call relay
            {"type": "CALL", "from": ACCOUNT, "to": "0xbeef", "value": "0x1"}]},
        {"type": "DELEGATECALL", "from": ACCOUNT, "to": "0xlib", "calls": [
            {"type": "CALL", "from": ACCOUNT, "to": "0xcafe"}]},
        {"type": "CALL", "from": ACCOUNT, "to": "0xtoken", "calls": [
            {"type": "CALL", "from": "0xtoken", "to": "0xother"}]},  # the token's own call: not ours
    ]}
    eff = effects_of(trace, ACCOUNT)
    assert [e.split()[1] for e in eff] == ["0xbeef", "0xcafe", "0xtoken"]


def test_calldata_starts_with_a_selector():
    rng = random.Random(0)
    for _ in range(50):
        d = calldata(rng, ["0x12345678", "0xabcdef01"])
        assert d[2:10] in ("12345678", "abcdef01") and (len(d) - 10) % 64 == 0


def test_handle_ops_encoding_layout():
    from experiments.e2_confirm import ACCOUNT, handle_ops_calldata

    data = bytes.fromhex(handle_ops_calldata(ACCOUNT, b"\x12\x34\x56\x78", b"\x01" * 65, "0x" + "ab" * 20)[2:])
    assert data[:4].hex() == "765e827f"  # handleOps selector of EntryPoint v0.7/v0.8
    w = lambda i: int.from_bytes(data[4 + 32 * i: 4 + 32 * (i + 1)], "big")
    assert w(0) == 64 and w(2) == 1 and w(3) == 32  # ops offset, array length, tuple offset
    assert w(4) == int(ACCOUNT, 16)  # sender


def test_rq1_rates_and_ci(tmp_path):
    import json

    from experiments.rq1 import main

    (tmp_path / "labels.csv").write_text("code_hash,label,sources,addresses,conflict\n"
                                         "sha3:a,malicious,huang2026,1:0x1,0\nsha3:b,benign,vendor:X,1:0x2,0\n"
                                         "sha3:c,benign,manual,1:0x3,0\n")
    (tmp_path / "r.jsonl").write_text("\n".join(json.dumps({"name": n, "verdict": v}) for n, v in
                                                [("sha3_a", "block"), ("sha3_b", "allow"), ("sha3_c", "undecided")]))
    main(["--labels", str(tmp_path / "labels.csv"), "--results", str(tmp_path / "r.jsonl"), "--out", str(tmp_path / "o.json")])
    o = json.loads((tmp_path / "o.json").read_text())
    assert o["DelegaVet"]["mal_allowed_pct"] == 0 and o["DelegaVet"]["ben_allowed_code_pct"] == 50
    assert o["DelegaVet"]["ben_undecided_pct"] == 50
    assert o["B0 allow-list"]["ben_allowed_code_pct"] == 50


def test_caller_funded_deposit_is_not_an_effect_only_in_the_external_frame():
    ep = "0x0000000071727de22e5e9d8baf0edac6f37da032"
    dep = "0xb760faf9" + ACCOUNT[2:].rjust(64, "0")
    ok = {"type": "CALL", "from": "0xatt", "to": ACCOUNT, "value": "0x5",
          "calls": [{"type": "CALL", "from": ACCOUNT, "to": ep, "input": dep, "value": "0x5"}]}
    assert effects_of(ok, ACCOUNT) == []
    other_value = {**ok, "calls": [{**ok["calls"][0], "value": "0x6"}]}
    assert effects_of(other_value, ACCOUNT)
    via_self = {"type": "CALL", "from": "0xatt", "to": ACCOUNT, "value": "0x5",
                "calls": [{"type": "CALL", "from": ACCOUNT, "to": ACCOUNT, "value": "0x5", "calls": ok["calls"]}]}
    assert effects_of(via_self, ACCOUNT)


def test_dispatcher_selectors_from_push4_eq():
    from experiments.e2_operator import dispatcher_selectors

    # PUSH4 0xa9059cbb EQ PUSH2 0x0010 JUMPI ; PUSH4 0x095ea7b3 EQ
    code = "63a9059cbb14610010576309" + "5ea7b314"
    assert dispatcher_selectors(code) == ["0x095ea7b3", "0xa9059cbb"]


def test_block_pcs_and_value_moved():
    from experiments.e2_confirm import block_pcs, moves_value

    # 0: PUSH1 1, 2: PUSH1 0, 4: CALL(f1), 5: JUMPDEST, 6: STOP
    code = "6001" + "6000" + "f1" + "5b" + "00"
    assert block_pcs(code, 0) == {0, 2, 4}
    assert block_pcs(code, 5) == {5, 6}
    assert moves_value(["CALL 0xabc value=0x1 sel=0x"])
    assert moves_value(["CALL 0xabc value=0x0 sel=0xa9059cbb"])
    assert not moves_value(["CALL 0xabc value=0x0 sel=0x12345678"])


def test_empty_calldata_deposit_variant():
    from experiments.e2_confirm import ACCOUNT, effects_of

    ep = "0x0000000071727de22e5e9d8baf0edac6f37da032"
    dep = {"type": "CALL", "from": ACCOUNT, "to": ep, "value": "0x5", "input": "0x"}
    # ext frame, value == msg.value: the entry point's receive() deposits for A -- not an effect
    assert effects_of({"type": "CALL", "from": "0xatt", "to": ACCOUNT, "value": "0x5", "calls": [dep]}, ACCOUNT) == []
    # same call in a self frame: paid from A's balance -- an effect
    selfcall = {"type": "CALL", "from": ACCOUNT, "to": ACCOUNT, "value": "0x0", "calls": [dep]}
    assert effects_of({"type": "CALL", "from": "0xatt", "to": ACCOUNT, "value": "0x5", "calls": [selfcall]}, ACCOUNT)
    # value not equal to msg.value (from A's balance): an effect
    assert effects_of({"type": "CALL", "from": "0xatt", "to": ACCOUNT, "value": "0x0", "calls": [dep]}, ACCOUNT)
