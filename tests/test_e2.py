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
