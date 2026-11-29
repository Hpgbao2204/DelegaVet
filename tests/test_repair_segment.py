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


def test_excise_hole_in_the_middle(tmp_path):
    from collect.excise_holes import main as excise

    p = tmp_path / "auths_1_5.csv"
    rows = [row(b, i) for i, b in enumerate([10, 11, 11])]
    after = [row(b, i) for i, b in enumerate([14, 15, 16], start=10)]
    p.write_bytes((HDR + "".join(rows)).encode() + b"1,12,0xpar" + b"\0" * 3000 + b"tial,x\n" + "".join(after).encode())
    excise([str(p)])
    assert p.read_text() == HDR + rows[0] + after[1] + after[2]
    assert (tmp_path / "auths_1_5.csv.gaps").read_text() == "11 15\n"
