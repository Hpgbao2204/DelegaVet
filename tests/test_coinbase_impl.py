import json


def test_null_and_empty_authorities_are_skipped(tmp_path, monkeypatch):
    import duckdb

    from collect import rpc as rpcmod
    from experiments import coinbase_impl as ci

    pq = tmp_path / "auths.parquet"
    duckdb.connect().execute(
        f"COPY (SELECT * FROM (VALUES ('0xAA', '{ci.IMPL}'), (NULL, '{ci.IMPL}'), ('', '{ci.IMPL}'), ('0xbb', '0xother'))"
        f" AS t(account, delegate)) TO '{pq.as_posix()}' (FORMAT PARQUET)")

    class Rpc:
        def call_many(self, method, params):
            assert all(p[0] == "0xaa" for p in params)
            return ["0xef0100" + ci.IMPL[2:]] if method == "eth_getCode" else ["0x0"]

    monkeypatch.setattr(rpcmod.RpcClient, "from_env", classmethod(lambda cls, chain, cache_path=None: Rpc()))
    ci.main(["--chain", "10", "--auths", str(pq), "--out", str(tmp_path / "o.json")])
    out = json.loads((tmp_path / "o.json").read_text())
    assert out["authorizations_to_impl"] == 3 and out["accounts_ever_authorized_impl"] == 1
    assert out["accounts_currently_delegated_to_impl"] == 1 and out["of_which_uninitialized"] == 1
