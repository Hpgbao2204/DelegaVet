from collect.repair_segment import main

HDR = "chain,block,tx_hash,tx_index,sender,auth_index,auth_chain_id,account,delegate,auth_nonce,status\n"


def row(b, i):
    return f"1,{b},0x{i:064x},{i},0xs,0,1,0xa,0xd,0,1\n"


def test_cut_before_zeros_and_last_block(tmp_path):
    p = tmp_path / "auths_1_4.csv"
    body = HDR + "".join(row(b, i) for i, b in enumerate([10, 10, 11, 12, 12, 12]))
    p.write_bytes(body.encode() + b"1,13,0xpart" + b"\0" * 5000)
    (tmp_path / "auths_1_4.csv.ckpt").write_text("")
    main([str(p)])
    kept = p.read_text()
    assert kept == HDR + "".join(row(b, i) for i, b in enumerate([10, 10, 11]))
    assert (tmp_path / "auths_1_4.csv.ckpt").read_text() == f"12 {len(kept.encode())}"
