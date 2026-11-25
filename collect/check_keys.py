"""Check the data-access keys in the environment without printing them.

For each DV_RPC_<chain> endpoint: eth_chainId and eth_blockNumber (host shown, path and key hidden).
For HyperSync: one small type-4 query near the chain head.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

from .hypersync_type4 import URLS, query_pages, transactions
from .rpc import http_transport


def host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or "?"


def main() -> None:
    for name, value in sorted(os.environ.items()):
        if not name.startswith("DV_RPC_"):
            continue
        chain = int(name.removeprefix("DV_RPC_"))
        for url in [u.strip() for u in value.split(",") if u.strip()]:
            try:
                out = http_transport(url, [{"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
                                           {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []}])
                by_id = {r["id"]: r.get("result") for r in out}
                cid = int(by_id[1], 16)
                ok = "ok" if cid == chain else f"WRONG CHAIN (got {cid})"
                print(f"{name} {host(url)}: {ok}, head block {int(by_id[2], 16)}")
            except Exception as exc:
                print(f"{name} {host(url)}: FAILED {type(exc).__name__}: {str(exc)[:120]}")
    token = os.environ.get("ENVIO_API_TOKEN") or os.environ.get("HYPERSYNC_TOKEN")
    if not token:
        print("HyperSync: no token")
        return
    for chain, url in sorted(URLS.items()):
        rpc = os.environ.get(f"DV_RPC_{chain}", "").split(",")[0].strip()
        try:
            head = int(http_transport(rpc, [{"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}])[0]["result"], 16)
            page = next(query_pages(url, token, head - 2000, head))
            n = sum(len(tx.get("authorization_list") or []) for tx in transactions(page))
            print(f"HyperSync {host(url)}: ok, {n} authorizations in the last 2000 blocks, next_block={page.get('next_block')}")
        except Exception as exc:
            print(f"HyperSync {host(url)}: FAILED {type(exc).__name__}: {str(exc)[:160]}")


if __name__ == "__main__":
    main()
