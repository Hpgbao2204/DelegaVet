"""Regression set: wallet-vendor delegates must stay allowed (or a justified undecided).

The fixture holds the DelegaVet client output (DV_*.csv) for each vendor delegate, produced on the
cluster by experiments/vendor_check.py. Regenerate it after any change to datalog/delegavet.dl, and
rerun this test before any large rerun.
"""

from __future__ import annotations

import tarfile
from dataclasses import replace
from pathlib import Path

import pytest

from delegavet.analysis import Verdict, analyze_code
from delegavet.gigahorse import load_program
from delegavet.options import FULL
from delegavet.proxy import resolved_program

FIXTURE = Path(__file__).parent / "fixtures" / "vendors_dv.tgz"

# Verdicts with the sound call-string expansion. Every vendor is currently blocked; each case is an
# open precision item (see docs). The test is strict both ways: a change of verdict must be reviewed.
EXPECTED = {
    "MetaMask_EIP7702StatelessDeleGator": Verdict.BLOCK,  # addDeposit forwards msg.value to the entry point
    "Ambire_AmbireAccount7702": Verdict.UNDECIDED,  # authorized via mem(privileges); unresolved jumps (top) remain
    "Uniswap_Calibur": Verdict.BLOCK,
    "Simple7702Account_v08": Verdict.ALLOW,  # self || entryPoint(): allowed with path classes
    "Coinbase_impl": Verdict.BLOCK,
    "Coinbase_EIP7702Proxy": Verdict.BLOCK,
    "Alchemy_MAv2_v1_1_0": Verdict.BLOCK,
    "Alchemy_SMA7702_v1_0_0": Verdict.BLOCK,
}


def test_call_strings_never_lose_relevant_blocks(vendors):
    """Call strings only remove infeasible paths: every block with an effect, a storage write, a
    self-call, or a guard that the context-insensitive graph reaches stays reachable."""
    from delegavet.facts import infer

    for name in EXPECTED:
        out = vendors / name / "out"
        cs, _ = load_program(out)
        ci, _ = load_program(out, call_strings=False)
        reach_cs = {n.split("|")[0] for (n, _) in infer(cs).reachable}
        reach_ci = {n for (n, _) in infer(ci).reachable}
        relevant = {n for n, node in ci.nodes.items() if node.effects or node.writes or node.selfcall}
        relevant |= {e.src for e in ci.edges if e.guard is not None}
        assert not ((relevant & reach_ci) - reach_cs), name


@pytest.fixture(scope="module")
def vendors(tmp_path_factory):
    d = tmp_path_factory.mktemp("vendors")
    with tarfile.open(FIXTURE) as t:
        t.extractall(d, filter="data")
    return d


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_vendor_verdict(vendors, name):
    p, _ = load_program(vendors / name / "out")
    assert analyze_code(p).verdict is EXPECTED[name], name  # the method (path classes)


