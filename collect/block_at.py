"""Find the last block at or before a timestamp by binary search over eth_getBlockByNumber."""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from .rpc import RpcClient


def block_at(rpc: RpcClient, ts: int) -> int:
    def stamp(n: int) -> int:
        (b,) = rpc.call_many("eth_getBlockByNumber", [[hex(n), False]])
        return int(b["timestamp"], 16)

    lo, hi = 0, int(rpc.transport(rpc.endpoints[0].url, [{"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}])[0]["result"], 16)
    if stamp(hi) <= ts:
        return hi
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if stamp(mid) <= ts:
            lo = mid
        else:
            hi = mid - 1
    return lo


def main() -> None:
    chain, date = int(sys.argv[1]), sys.argv[2]  # e.g. 1 2026-09-30T23:59:59
    ts = int(datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp())
    print(block_at(RpcClient.from_env(chain, cache_path=None), ts))


if __name__ == "__main__":
    main()
