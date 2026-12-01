import json
import random


def test_grouped_cv_and_tables(tmp_path):
    from baselines.learned_cv import main as cv_main, skeleton
    from experiments.rq1_cv import main as rq1_main

    rng = random.Random(1)
    hexd = tmp_path / "hex"
    hexd.mkdir()
    rows = ["name,label,first_seen,chains"]
    dv = []
    for i in range(30):
        mal = i % 3 != 0
        body = ("6000" * (5 + i % 4)) + ("f1" if mal else "00") + "".join(rng.choice(["01", "02", "03"]) for _ in range(40))
        name = f"sha3_{i:064x}"
        (hexd / f"{name}.hex").write_text(body)
        rows.append(f"{name},{'malicious' if mal else 'benign'},2026-0{1 + i % 9}-01,10")
        dv.append(json.dumps({"name": name, "verdict": "block" if mal else ("allow" if i % 2 else "undecided")}))
    (tmp_path / "labels.csv").write_text("\n".join(rows) + "\n")
    (tmp_path / "dv.jsonl").write_text("\n".join(dv) + "\n")
    cv_main(["--labels", str(tmp_path / "labels.csv"), "--hex-dir", str(hexd), "--out", str(tmp_path / "cv.jsonl"),
             "--seeds", "1", "2"])
    lines = [json.loads(l) for l in (tmp_path / "cv.jsonl").read_text().splitlines()]
    # every code is tested exactly once per seed, and a family never spans train and test of a fold
    for seed in (1, 2):
        assert sorted(l["name"] for l in lines if l["seed"] == seed) == sorted(r.split(",")[0] for r in rows[1:])
        fam_folds = {}
        for l in lines:
            if l["seed"] == seed:
                fam_folds.setdefault(l["family"], set()).add(l["fold"])
        assert all(len(f) == 1 for f in fam_folds.values())
    rq1_main(["--labels", str(tmp_path / "labels.csv"), "--delegavet", str(tmp_path / "dv.jsonl"),
              "--b123", str(tmp_path / "cv.jsonl"), "--out", str(tmp_path / "out.json")])
    out = json.loads((tmp_path / "out.json").read_text())
    assert out["all"]["DelegaVet (BLOCK only)"]["malicious"]["recall"] == 1.0
    assert out["all"]["DelegaVet (BLOCK only)"]["false_block_rate_benign"] == 0.0
    assert "B3" in out["folds"]
    assert skeleton("60aa" + "73" + "11" * 20) == skeleton("60aa" + "73" + "22" * 20)
