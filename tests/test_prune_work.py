from pipeline.prune_work import prune


def test_prune_keeps_analysis_inputs(tmp_path):
    out = tmp_path / "c1" / "out"
    out.mkdir(parents=True)
    for n in ("DV_Edge.csv", "PublicFunction.csv", "TAC_Op.csv", "Analytics_Jumps.csv", "Foo.facts"):
        (out / n).write_text("x")
    cache = tmp_path / "ghcache" / "out"
    cache.mkdir(parents=True)
    (cache / "Analytics_Keep.csv").write_text("x")
    n, _ = prune(tmp_path)
    assert n == 2
    assert sorted(p.name for p in out.iterdir()) == ["DV_Edge.csv", "PublicFunction.csv", "TAC_Op.csv"]
    assert (cache / "Analytics_Keep.csv").exists()
