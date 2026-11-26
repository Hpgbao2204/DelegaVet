from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from delegavet.analysis import analyze_code


@dataclass
class FakeChain:
    """In-memory chain state for the context check."""

    codes: dict[str, str] = field(default_factory=dict)  # address -> code hash
    storage_of: dict[tuple[str, str], str] = field(default_factory=dict)
    delegates: dict[str, str] = field(default_factory=dict)

    def code_hash(self, address):
        return self.codes.get(address)

    def storage(self, account, location):
        return self.storage_of.get((account, location), "0x0")

    def current_delegate(self, account):
        return self.delegates.get(account)


ACCOUNT = "0x00000000000000000000000000000000000000aa"
DELEGATE = "0x00000000000000000000000000000000000000dd"


@pytest.fixture
def run_vet():
    """vet() over one or more chains for a single program."""
    from delegavet.context import vet

    def _run(program, storage=None, chains=(1,), wallet=frozenset(), current=None, current_verdict=None):
        res = analyze_code(program)
        states = {}
        for j in chains:
            st = FakeChain(codes={DELEGATE: "h"})
            for loc, word in (storage or {}).items():
                st.storage_of[(ACCOUNT, loc)] = word
            if current:
                st.delegates[ACCOUNT] = current
            states[j] = st
        return vet(
            ACCOUNT,
            DELEGATE,
            states,
            lambda j, h: res,
            wallet_addresses=wallet,
            delegate_verdict=(lambda j, a: current_verdict) if current_verdict is not None else None,
        )

    return _run


FakeChain.history = None  # type: ignore[attr-defined]


def _delegation_history(self, account):
    return getattr(self, "history", None)


FakeChain.delegation_history = _delegation_history  # type: ignore[attr-defined]
