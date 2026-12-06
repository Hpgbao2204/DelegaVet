"""Accounts delegated directly to the CoinbaseSmartWallet implementation (not through EIP7702Proxy).

Delegating to the implementation leaves ``initialize`` open while ``nextOwnerIndex == 0``: anyone can
install themselves as owner and then execute from the account (E2 confirms this on the impl). Read-only
check at the latest block: ``eth_getCode`` of every account that ever authorized the implementation, and
for those still delegated to it, ``eth_getStorageAt`` of ``nextOwnerIndex`` (the first word of the
ERC-7201 ``coinbase.storage.MultiOwnable`` struct).

Only aggregate counts are written; no account address leaves this script.

    python -m experiments.coinbase_impl --chain 10 --auths data/chains/10/auths.parquet --out runs/chain_10/coinbase_impl.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

IMPL = "0x000100abaad02f1cfc8bbe32bd5a564817339e72"
PROXY = "0x7702cb554e6bfb442cb743a7df23154544a7176c"
MULTI_OWNABLE_SLOT = "0x97e2c6aad4ce5d562ebfaa00db6b9e0fb66ea5d8162ed5b243f51a2e03086f00"  # nextOwnerIndex


def main(argv: list[str] | None = None) -> None:
    import duckdb

    from collect.rpc import RpcClient

    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--auths", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    con = duckdb.connect()
    n_auth, = con.execute(f"SELECT count(*) FROM '{args.auths}' WHERE lower(delegate) = ?", [IMPL]).fetchone()
    accounts = [r[0].lower() for r in con.execute(
        f"SELECT DISTINCT account FROM '{args.auths}' WHERE lower(delegate) = ? AND account IS NOT NULL AND account <> ''",
        [IMPL]).fetchall()]
    rpc = RpcClient.from_env(args.chain, cache_path=None)  # current state: never cached
    codes = rpc.call_many("eth_getCode", [[a, "latest"] for a in accounts]) if accounts else []
    designator = "0xef0100" + IMPL[2:]
    current = [a for a, c in zip(accounts, codes) if (c or "").lower() == designator]
    via_proxy = sum(1 for c in codes if (c or "").lower() == "0xef0100" + PROXY[2:])
    idx = rpc.call_many("eth_getStorageAt", [[a, MULTI_OWNABLE_SLOT, "latest"] for a in current]) if current else []
    uninit = sum(1 for v in idx if int(v or "0x0", 16) == 0)
    out = {
        "chain": args.chain,
        "authorizations_to_impl": n_auth,
        "accounts_ever_authorized_impl": len(accounts),
        "accounts_currently_delegated_to_impl": len(current),
        "of_which_uninitialized": uninit,
        "accounts_now_on_proxy": via_proxy,
        "accounts_now_elsewhere_or_revoked": len(accounts) - len(current) - via_proxy,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out))


if __name__ == "__main__":
    main()
