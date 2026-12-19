"""Authority atoms (Definition 2 of the paper) and the atom sets used by the analysis."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, order=True)
class Atom:
    """An authority atom.

    kind is one of ``own``, ``sig``, ``sigw``, ``key``, ``cst``. ``arg`` is the storage location for
    ``key`` and the constant for ``cst``; it is ``None`` otherwise.
    """

    kind: str
    arg: str | None = None

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.kind if self.arg is None else f"{self.kind}({self.arg})"


OWN = Atom("own")
SIG = Atom("sig")
SIGW = Atom("sigw")


def key(location: str) -> Atom:
    return Atom("key", location)


def cst(constant: str) -> Atom:
    return Atom("cst", normalize_const(constant))


def normalize_const(constant: str) -> str:
    """Lower-case hex constants and left-pad them to 20 bytes so that addresses compare equal."""
    c = constant.strip().lower()
    if not c.startswith("0x"):
        return c
    digits = c[2:].lstrip("0") or "0"
    return "0x" + (digits.rjust(40, "0") if len(digits) <= 40 else digits)


def mem(mapping: str) -> Atom:
    return Atom("mem", mapping)


SIGH = Atom("sigh")  # a signature of A over a digest computed from the queried hash (ERC-1271)


def keyh(location: str) -> Atom:
    """The signer is the key stored at location, over a digest computed from the queried hash, or the
    ERC-1271 key stored there answered the same query (nested)."""
    return Atom("keyh", location)


def ckey(location: str) -> Atom:
    """The caller is the key stored at location (key(s) established by a caller guard only)."""
    return Atom("ckey", location)


def answer_atoms(locations: Iterable[str]) -> frozenset[Atom]:
    """Atoms that authorize an ERC-1271 answer: the query comes from A itself (own) or from an
    owner-installed caller (ckey, mem), or the answer rests on a signature of A or of an owner-installed
    key over the queried hash (sigh, keyh). A signature that is bound to a nonce or calldata but not to
    the queried hash says nothing about that hash."""
    locs = list(locations)
    return frozenset({OWN, SIGH, *(keyh(s) for s in locs), *(ckey(s) for s in locs), *(mem(s) for s in locs)})


def authority_atoms(locations: Iterable[str]) -> frozenset[Atom]:
    """T_a(X) = {own, sig} U {key(s), mem(s) : s in X}  (equation authatoms, with membership)."""
    locs = list(locations)
    return frozenset({OWN, SIG, *(key(s) for s in locs), *(mem(s) for s in locs)})


# Canonical ERC-4337 entry points v0.6-v0.9. Source: viem, src/account-abstraction/constants/address.ts
# (entryPoint06Address .. entryPoint09Address), matching the eth-infinitism/account-abstraction releases.
# This is the one list: E2 imports it, and tests/test_entrypoints.py checks that the Datalog client's
# EntryPointConst facts are the same set.
ENTRY_POINTS: frozenset[str] = frozenset(
    normalize_const(a)
    for a in (
        "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789",
        "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
        "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108",
        "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
    )
)
