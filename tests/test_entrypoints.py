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


def test_phi_infeasible_drops_only_that_operands_edge(tmp_path):
    from delegavet.gigahorse import load_program

    from .test_gigahorse import base, write

    # if (root != 0 || code == prefix) revert; else init.  b0 decides root != 0, b1 compares the code.
    base(tmp_path, ["0x0", "b0", "b1", "j", "rv", "init"],
         [("0x0", "b0"), ("b0", "j"), ("b0", "b1"), ("b1", "j"), ("j", "rv"), ("j", "init")])
    write(tmp_path, "DV_PhiInfeasible", [("b1", "j", "init")])
    edges = {(e.src, e.dst) for e in load_program(tmp_path)[0].edges}
    assert ("j@b1", "init") not in edges and ("j@b0", "init") in edges
    edges = {(e.src, e.dst) for e in load_program(tmp_path, delegated=False)[0].edges}
    assert ("j", "init") in edges
