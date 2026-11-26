"""Compress the authorization rows of one chain to Parquet (zstd) and aggregate them per delegate.

The analysis works on distinct delegates (and their code), not on the raw rows. Per delegate this writes
the number of authorizations, distinct accounts, and the first and last block in which it was named.

    python -m collect.aggregate --chain 10 --type4 data/type4 --out data/chains/10
"""

from __future__ import annotations

import argparse
from pathlib import Path


def main(argv: list[str] | None = None) -> None:
    import duckdb

    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--type4", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--threads", type=int, default=4)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    src = str(args.type4 / f"auths_{args.chain}_*.csv")
    con = duckdb.connect()
    con.execute(f"SET threads={args.threads}")
    con.execute(f"""CREATE VIEW a AS SELECT * FROM read_csv('{src}', header=true, union_by_name=true,
        columns={{'chain':'INTEGER','block':'BIGINT','tx_hash':'VARCHAR','tx_index':'INTEGER','sender':'VARCHAR',
                  'auth_index':'INTEGER','auth_chain_id':'BIGINT','account':'VARCHAR','delegate':'VARCHAR',
                  'auth_nonce':'BIGINT','status':'INTEGER'}})""")
    con.execute(f"COPY a TO '{args.out / 'auths.parquet'}' (FORMAT parquet, COMPRESSION zstd)")
    con.execute(f"""COPY (
        SELECT {args.chain} AS chain, lower(delegate) AS delegate, count(*) AS n_auth,
               count(DISTINCT account) AS n_accounts, min(block) AS first_block, max(block) AS last_block,
               sum(CASE WHEN auth_chain_id = 0 THEN 1 ELSE 0 END) AS n_any_chain
        FROM a WHERE delegate IS NOT NULL GROUP BY 2 ORDER BY n_auth DESC
    ) TO '{args.out / 'delegates.csv'}' (HEADER, DELIMITER ',')""")
    n_rows, n_del, n_acc = con.execute(
        "SELECT count(*), count(DISTINCT delegate), count(DISTINCT account) FROM a").fetchone()
    print(f"chain {args.chain}: {n_rows} authorizations, {n_del} distinct delegates, {n_acc} distinct accounts")


if __name__ == "__main__":
    main()
