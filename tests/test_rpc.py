from __future__ import annotations

import urllib.error

import pytest

from collect.rpc import Cache, Endpoint, RpcClient, TokenBucket


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.slept = 0.0

    def now(self):
        return self.t

    def sleep(self, dt):
        self.t += dt
        self.slept += dt


def test_token_bucket_paces_requests():
    c = FakeClock()
    b = TokenBucket(rate=10, burst=10, clock=c.now, sleep=c.sleep)
    for _ in range(30):
        b.take()
    assert c.slept == pytest.approx(2.0, abs=1e-6)  # 10 free, 20 more at 10/s


def make_client(transport, tmp_path=None, n_endpoints=2):
    c = FakeClock()
    eps = [Endpoint(f"http://rpc{i}", TokenBucket(1000, clock=c.now, sleep=c.sleep)) for i in range(n_endpoints)]
    cache = Cache(str(tmp_path / "rpc.sqlite")) if tmp_path else None
    return RpcClient(1, eps, cache, batch_size=2, transport=transport, sleep=c.sleep)


def test_batches_orders_and_caches(tmp_path):
    calls = []

    def transport(url, payload):
        calls.append((url, [p["params"][0] for p in payload]))
        return [{"jsonrpc": "2.0", "id": p["id"], "result": "0xcode" + p["params"][0][-2:]} for p in reversed(payload)]

    rpc = make_client(transport, tmp_path)
    addrs = ["0x01", "0x02", "0x03"]
    assert rpc.get_code(addrs) == ["0xcode01", "0xcode02", "0xcode03"]
    assert [len(a) for _, a in calls] == [2, 1]  # batch size 2
    assert {u for u, _ in calls} == {"http://rpc0", "http://rpc1"}  # round-robin
    calls.clear()
    assert rpc.get_code(addrs) == ["0xcode01", "0xcode02", "0xcode03"]
    assert calls == []  # served from cache


def test_retries_with_backoff_on_rate_limit():
    state = {"n": 0}

    def transport(url, payload):
        state["n"] += 1
        if state["n"] < 3:
            raise urllib.error.HTTPError(url, 429, "too many", None, None)
        return [{"id": p["id"], "result": "0x"} for p in payload]

    rpc = make_client(transport)
    assert rpc.get_code(["0xaa"]) == ["0x"]
    assert state["n"] == 3


def test_batch_larger_than_bucket_does_not_stall():
    def transport(url, payload):
        return [{"id": p["id"], "result": "0x"} for p in payload]

    c = FakeClock()
    rpc = RpcClient(1, [Endpoint("x", TokenBucket(10, clock=c.now, sleep=c.sleep))], batch_size=50,
                    transport=transport, sleep=c.sleep)
    assert rpc.get_code([f"0x{i:02x}" for i in range(120)]) == ["0x"] * 120
