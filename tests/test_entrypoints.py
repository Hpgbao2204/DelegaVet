import re
from pathlib import Path

from delegavet.atoms import ENTRY_POINTS, normalize_const


def test_datalog_entry_points_match_the_canonical_list():
    dl = (Path(__file__).parent.parent / "datalog" / "delegavet.dl").read_text()
    facts = {normalize_const(c) for c in re.findall(r'EntryPointConst\("(0x[0-9a-f]+)"\)\.', dl)}
    assert facts == set(ENTRY_POINTS) and len(ENTRY_POINTS) == 4


def test_infeasible_branch_only_for_delegated_code(tmp_path):
    from delegavet.gigahorse import load_program

    from .test_gigahorse import base, write

    base(tmp_path, ["0x0", "chk", "eq", "init"], [("0x0", "chk"), ("chk", "eq"), ("chk", "init")])
    write(tmp_path, "DV_Infeasible", [("chk", "init")])
    edges = lambda p: {(e.src, e.dst) for e in p.edges}
    assert ("chk", "init") not in edges(load_program(tmp_path)[0])
    assert ("chk", "init") in edges(load_program(tmp_path, delegated=False)[0])
