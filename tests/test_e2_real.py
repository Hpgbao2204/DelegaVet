import random

from experiments.e2_real import bytecode_selectors, constant_addresses, sample_blocks


def test_selectors_from_dispatcher():
    # PUSH4 0xa9059cbb DUP2 EQ PUSH1 .. JUMPI ; PUSH4 0x12345678 (no EQ) STOP
    code = "63a9059cbb811460105763123456780000"
    assert bytecode_selectors(code) == ["0xa9059cbb"]


def test_constant_addresses_skip_masks_and_small_numbers():
    addr = "4337084d9e255ff0702461cf8895ce9e3b5ff108"
    code = "73" + addr + "60ff" + "6f" + "71727de22e5e9d8baf0edac6f37da032" + "7f" + "ff" * 32
    out = constant_addresses(code)
    assert out[0] == "0x" + addr
    assert "0x0000000071727de22e5e9d8baf0edac6f37da032" in out
    assert len(out) == 2


def test_stratified_sample_has_every_bucket(tmp_path):
    p = tmp_path / "audit.csv"
    rows = ["code,class"] + [f"a{i},drainer" for i in range(90)] + [f"b{i},origin_guarded" for i in range(3)]
    p.write_text("\n".join(rows) + "\n")
    names = {r.split(",")[0] for r in rows[1:]}
    s = sample_blocks(p, names, 20, 5, random.Random(1))
    assert sum(1 for b in s.values() if b == "origin_guarded") == 3
    assert sum(1 for b in s.values() if b == "drainer") == 19


def test_propagate_fetches_code_of_undelegated_vendor(tmp_path):
    from collect.fetch_code import code_id
    from collect.labels import propagate

    (tmp_path / "labels.csv").write_text("chain,address,label,source,evidence,url,retrieved\n"
                                         "10,0xaa,benign,vendor:X,x,u,d\n")
    h = code_id("6001")
    (tmp_path / "delegates.csv").write_text(f"chain_id,delegate,code_hash,code_size\n10,0xbb,{h},2\n")

    class Rpc:
        def call_many(self, method, params):
            assert method == "eth_getCode" and params == [["0xaa", "latest"]]
            return ["0x6001"]

    out = tmp_path / "out.csv"
    propagate(tmp_path / "labels.csv", tmp_path / "delegates.csv", out, Rpc())
    assert h in out.read_text() and "vendor:X" in out.read_text()
