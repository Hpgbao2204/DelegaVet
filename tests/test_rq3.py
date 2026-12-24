"""The ablation gives the same table whether the variants of a code run together or as separate tasks."""
import csv
import json
import signal
import time

import pytest

from delegavet.options import ABLATIONS
from experiments import rq3
from tests.test_gigahorse import base, write


def test_heavy_codes_are_split_by_variant_without_changing_the_table(tmp_path, monkeypatch):
    shard = tmp_path / "run" / "shard_0"
    rows = []
    for name, guarded in (("sha3_a", True), ("sha3_b", False)):
        out = shard / "work" / name / "out"
        out.mkdir(parents=True)
        base(out, ["0x0", "x"], [("0x0", "x")])
        write(out, "DV_Guard", [("0x0", "x", "caller==address", "-", "-", "-")] if guarded else [])
        write(out, "DV_Effect", [("x", "call")])
        rows.append({"name": name, "verdict": "allow" if guarded else "block", "analysis_ms": 5.0})
    rows.append({"name": "sha3_c", "verdict": "undecided", "top": True, "reasons": ["client error: CLIENT TIMEOUT"]})
    (shard / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))

    def table(limit: float) -> dict:
        monkeypatch.setattr(rq3, "HEAVY_MS", limit)
        rq3.main(["--run", str(tmp_path / "run"), "--out", str(tmp_path / str(limit)), "--jobs", "2"])
        got = list(csv.DictReader((tmp_path / str(limit) / "verdicts.csv").open()))
        assert len(got) == 3 * len(ABLATIONS)
        return {(r["code"], r["variant"]): r["verdict"] for r in got}

    together, split = table(1e9), table(1)
    assert together == split
    assert (together["sha3_a", "full"], together["sha3_b", "full"], together["sha3_c", "full"]) == ("allow", "block", "undecided")

    # a run that stopped halfway continues from its checkpoint and gives the same table
    ck = tmp_path / "ck.jsonl"
    argv = ["--run", str(tmp_path / "run"), "--jobs", "2", "--checkpoint", str(ck)]
    rq3.main([*argv, "--out", str(tmp_path / "ck1")])
    rows = [x for x in ck.read_text().splitlines() if x]
    ck.write_text("\n".join(rows[:5]) + "\n" + rows[5][:20])
    rq3.main([*argv, "--out", str(tmp_path / "ck2")])
    got = {(r["code"], r["variant"]): r["verdict"] for r in csv.DictReader((tmp_path / "ck2" / "verdicts.csv").open())}
    assert got == together
    assert len({(n, v) for x in ck.read_text().splitlines() if x and x != rows[5][:20]
                for n, o in [json.loads(x)] for v in o}) == 2 * len(ABLATIONS)


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs SIGALRM")
def test_a_variant_over_its_limit_is_reported_as_a_timeout(tmp_path, monkeypatch):
    def slow(*_, **__):
        try:
            time.sleep(30)
        except Exception:  # the limit must get through handlers like this one
            pass

    monkeypatch.setattr("pipeline.run_batch.resolve", slow)
    t0 = time.monotonic()
    assert rq3._one((str(tmp_path), "sha3_a", frozenset(), ["full", "K=64"], 0.2)) == (
        "sha3_a", {"full": "timeout", "K=64": "timeout"})
    assert time.monotonic() - t0 < 5
