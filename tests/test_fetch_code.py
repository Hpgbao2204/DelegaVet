from __future__ import annotations

import csv

from collect import fetch_code
from collect.rpc import Endpoint, RpcClient, TokenBucket


def test_groups_by_code_and_skips_empty(tmp_path, monkeypatch):
    index = tmp_path / "auths.csv"
    index.write_text(
        "chain_id,account,delegate\n"
        "1,0xa1,0x00000000000000000000000000000000000000d1\n"
        "1,0xa2,0x00000000000000000000000000000000000000d2\n"
        "1,0xa3,0x00000000000000000000000000000000000000d1\n"
        "1,0xa4,0x0000000000000000000000000000000000000000\n"
        "1,0xa5,0x00000000000000000000000000000000000000d3\n"
    )
    codes = {
        "0x00000000000000000000000000000000000000d1": "0x6001600101",
        "0x00000000000000000000000000000000000000d2": "0x6001600101",
        "0x00000000000000000000000000000000000000d3": "0x",
    }

    def transport(url, payload):
        return [{"id": p["id"], "result": codes[p["params"][0]]} for p in payload]

    def fake_from_env(chain, cache_path=None, rate=10.0, **kw):
        return RpcClient(chain, [Endpoint("x", TokenBucket(1e6))], transport=transport)

    monkeypatch.setattr(RpcClient, "from_env", staticmethod(fake_from_env))
    out = tmp_path / "out"
    fetch_code.main(["--index", str(index), "--out", str(out)])
    rows = list(csv.DictReader((out / "delegates.csv").open()))
    assert len(rows) == 3  # zero-address delegation dropped, d1 counted once
    hashes = {r["delegate"][-2:]: r["code_hash"] for r in rows}
    assert hashes["d1"] == hashes["d2"] != "" and hashes["d3"] == ""
    assert len(list((out / "hex").iterdir())) == 1
