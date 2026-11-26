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

EXPECTED = {
    "MetaMask_EIP7702StatelessDeleGator": Verdict.ALLOW,
    "Ambire_AmbireAccount7702": Verdict.ALLOW,
    "Uniswap_Calibur": Verdict.ALLOW,
    "Simple7702Account_v08": Verdict.ALLOW,
    "Coinbase_impl": Verdict.ALLOW,
    # proxy: undecided by itself, allowed once resolved with the implementation stored in the account
    "Coinbase_EIP7702Proxy": Verdict.UNDECIDED,
}
# Known false block, kept visible: the ERC-6900 runtime-validation path calls a module chosen in
# calldata after checking that it is installed (a mapping-membership guard the analysis does not
# recognize yet). Marked xfail until that guard form exists.
KNOWN_FALSE_BLOCK = ["Alchemy_MAv2_v1_1_0", "Alchemy_SMA7702_v1_0_0"]


@pytest.fixture(scope="module")
def vendors(tmp_path_factory):
    d = tmp_path_factory.mktemp("vendors")
    with tarfile.open(FIXTURE) as t:
        t.extractall(d, filter="data")
    return d


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_vendor_verdict(vendors, name):
    p, _ = load_program(vendors / name / "out")
    for opts in (FULL, replace(FULL, path_sets=False)):
        assert analyze_code(p, opts=opts).verdict is EXPECTED[name], name


def test_coinbase_proxy_resolves_to_allow(vendors):
    proxy, _ = load_program(vendors / "Coinbase_EIP7702Proxy" / "out")
    impl, _ = load_program(vendors / "Coinbase_impl" / "out")
    for im in (None, impl):
        r = analyze_code(resolved_program(proxy, {loc: im for loc in proxy.proxy_slots}))
        assert r.verdict is Verdict.ALLOW
        assert all(loc in r.owner_locations for loc in proxy.proxy_slots)


@pytest.mark.xfail(reason="mapping-membership guard on a calldata-chosen module is not recognized", strict=True)
@pytest.mark.parametrize("name", KNOWN_FALSE_BLOCK)
def test_alchemy_modular_account(vendors, name):
    p, _ = load_program(vendors / name / "out")
    assert analyze_code(p).verdict is not Verdict.BLOCK
