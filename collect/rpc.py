"""Rate-limited, cached, batched JSON-RPC client.

Only cheap per-address calls go over RPC (``eth_getCode``, ``eth_getStorageAt``); the type-4
transaction index comes from a bulk export. Every response is cached in SQLite under
(chain, method, params), so a rerun after a failure or a code change costs nothing.

Endpoints come from the environment, one comma-separated list per chain:

    DV_RPC_1="https://eth-mainnet.example/v2/KEY,https://ethereum-rpc.publicnode.com"
    DV_RPC_8453="..."

Requests are spread over the endpoints of a chain round-robin, each with its own token bucket.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

Transport = Callable[[str, list[dict]], list[dict]]


class TokenBucket:
    def __init__(self, rate: float, burst: float | None = None, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.rate = rate
        self.capacity = burst if burst is not None else max(1.0, rate)
        self.tokens = self.capacity
        self.clock, self.sleep = clock, sleep
        self.last = clock()
        self.lock = threading.Lock()

    def take(self, n: float = 1.0) -> None:
        with self.lock:
            while True:
                now = self.clock()
                self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
                self.last = now
                if self.tokens >= n - 1e-9:  # tolerance: float error must not stall the loop
                    self.tokens -= n
                    return
                self.sleep((n - self.tokens) / self.rate)


def http_transport(url: str, payload: list[dict], timeout: float = 30.0) -> list[dict]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "delegavet/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        out = json.loads(resp.read())
    return out if isinstance(out, list) else [out]


@dataclass
class Endpoint:
    url: str
    bucket: TokenBucket
    failures: int = 0


class Cache:
    def __init__(self, path: str) -> None:
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=120)
        self.db.execute("CREATE TABLE IF NOT EXISTS rpc (chain INTEGER, method TEXT, params TEXT, result TEXT,"
                        " PRIMARY KEY (chain, method, params))")
        self.lock = threading.Lock()

    def get(self, chain: int, method: str, params: str) -> Any | None:
        with self.lock:
            row = self.db.execute("SELECT result FROM rpc WHERE chain=? AND method=? AND params=?",
                                  (chain, method, params)).fetchone()
        return None if row is None else json.loads(row[0])

    def put(self, chain: int, method: str, params: str, result: Any) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO rpc VALUES (?,?,?,?)", (chain, method, params, json.dumps(result)))
            self.db.commit()


@dataclass
class RpcClient:
    chain: int
    endpoints: list[Endpoint]
    cache: Cache | None = None
    batch_size: int = 50
    max_retries: int = 6
    transport: Transport = http_transport
    sleep: Callable[[float], None] = time.sleep
    _next: int = field(default=0, repr=False)

    @classmethod
    def from_env(cls, chain: int, cache_path: str | None = None, rate: float = 10.0, **kw) -> "RpcClient":
        urls = [u.strip() for u in os.environ.get(f"DV_RPC_{chain}", "").split(",") if u.strip()]
        if not urls:
            raise RuntimeError(f"set DV_RPC_{chain} to one or more RPC URLs (comma-separated)")
        eps = [Endpoint(u, TokenBucket(rate)) for u in urls]
        return cls(chain, eps, Cache(cache_path) if cache_path else None, **kw)

    def _send(self, payload: list[dict]) -> list[dict]:
        delay = 1.0
        for attempt in range(self.max_retries):
            ep = self.endpoints[self._next % len(self.endpoints)]
            self._next += 1
            # a batch costs one token per call, capped at the bucket size so a large batch can still go
            ep.bucket.take(min(len(payload), ep.bucket.capacity))
            try:
                out = self.transport(ep.url, payload)
                if any("error" in r and r["error"].get("code") in (-32005, 429) for r in out):
                    raise urllib.error.HTTPError(ep.url, 429, "rate limited", None, None)
                ep.failures = 0
                return out
            except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as exc:
                ep.failures += 1
                if attempt == self.max_retries - 1:
                    raise RuntimeError(f"RPC failed after {self.max_retries} attempts: {exc}") from exc
                self.sleep(delay)
                delay = min(delay * 2, 60.0)
        raise AssertionError("unreachable")

    def call_many(self, method: str, params_list: Sequence[list]) -> list[Any]:
        """Results in the order of params_list; cached results are not requested again."""
        keys = [json.dumps(p, separators=(",", ":")) for p in params_list]
        results: list[Any] = [None] * len(keys)
        todo: list[int] = []
        for i, k in enumerate(keys):
            hit = self.cache.get(self.chain, method, k) if self.cache else None
            if hit is None:
                todo.append(i)
            else:
                results[i] = hit
        for start in range(0, len(todo), self.batch_size):
            chunk = todo[start:start + self.batch_size]
            payload = [{"jsonrpc": "2.0", "id": i, "method": method, "params": list(params_list[i])} for i in chunk]
            by_id = {r.get("id"): r for r in self._send(payload)}
            for i in chunk:
                r = by_id.get(i)
                if r is None or "error" in r:
                    raise RuntimeError(f"{method}{params_list[i]}: {r and r.get('error')}")
                results[i] = r["result"]
                if self.cache:
                    self.cache.put(self.chain, method, keys[i], r["result"])
        return results

    def get_code(self, addresses: Sequence[str], block: str = "latest") -> list[str]:
        return self.call_many("eth_getCode", [[a, block] for a in addresses])

    def get_storage(self, items: Sequence[tuple[str, str]], block: str = "latest") -> list[str]:
        return self.call_many("eth_getStorageAt", [[a, s, block] for a, s in items])
