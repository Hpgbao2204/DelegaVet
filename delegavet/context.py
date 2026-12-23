"""Context check and the combined verdict over the chains in scope (equations vctx, final; Algorithm 1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping, Protocol

from .analysis import CodeResult, Verdict
from .atoms import normalize_const
from .options import FULL, Options


class ChainState(Protocol):
    """Read access to one chain at decision time."""

    def code_hash(self, address: str) -> str | None:
        """Hash of the program P resolved at address (None if the address has no code)."""

    def storage(self, account: str, location: str) -> str:
        """Content of a location of the account as a hex word (mappings: the element for the account's key)."""

    def current_delegate(self, account: str) -> str | None:
        """Delegate address that the account currently points to, or None."""

    def delegation_history(self, account: str) -> list[str | None] | None:
        """Resolved code hashes of every earlier delegate of the account on this chain (None for a
        delegation to no code), or None if the history is unknown."""


@dataclass
class Decision:
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)


ZERO = {"0x0", "0x" + "0" * 40, "0x" + "0" * 64, "0", ""}


def _is_zero(word: str) -> bool:
    w = word.strip().lower()
    return w in ZERO or (w.startswith("0x") and int(w, 16) == 0)


def _as_address(word: str) -> str:
    return normalize_const("0x" + word.lower().removeprefix("0x")[-40:])


def vet(
    account: str,
    delegate: str,
    chains: Mapping[int, ChainState],
    analyze: Callable[[int, str], CodeResult],
    wallet_addresses: frozenset[str] = frozenset(),
    delegate_verdict: Callable[[int, str], Verdict] | None = None,
    opts: Options = FULL,
    resolve_proxy: Callable[[int, dict[str, str | None], CodeResult], CodeResult] | None = None,
) -> Decision:
    """Vet the authorization (chain scope, delegate) for account.

    analyze(chain_id, code_hash) returns the (cached) code-level result for the resolved program.
    delegate_verdict(chain_id, address) returns the cached verdict of the account's current delegate.
    resolve_proxy(chain_id, slot -> implementation or None, proxy result) analyses the proxy together
    with the implementation stored in the account (delegavet.proxy.make_resolver); without it, code
    selected by storage stays undecided.
    """
    wallet = {normalize_const(w) for w in wallet_addresses}
    reasons: list[str] = []
    verdict = Verdict.ALLOW
    hashes = {j: s.code_hash(delegate) for j, s in chains.items()}
    if not chains:
        return Decision(Verdict.BLOCK, ["empty chain scope"])
    if any(h is None for h in hashes.values()):
        return Decision(Verdict.BLOCK, [f"delegate has no code on chain {j}" for j, h in hashes.items() if h is None])
    # code_hash covers the code of D and of its constant delegate-call targets. Implementations selected
    # by a proxy slot may differ per chain: each P_j is resolved and analysed on its own chain below.
    if len(set(hashes.values())) > 1:
        return Decision(Verdict.BLOCK, ["delegate code differs across chains in scope"])
    for j, state in chains.items():
        res = analyze(j, hashes[j])
        slots = res.facts.program.proxy_slots
        if slots and resolve_proxy is not None and opts.proxy_resolution and opts.context_check:
            impls = {}
            for loc in sorted(slots):
                word = state.storage(account, loc)
                impls[loc] = None if _is_zero(word) else _as_address(word)
            res = resolve_proxy(j, impls, res)
            reasons += [f"chain {j}: proxy slot {loc} -> {a or 'unset (no code runs)'}" for loc, a in impls.items()]
            not_owner = [loc for loc in impls if loc not in res.owner_locations]
            if not_owner:
                verdict = max(verdict, Verdict.UNDECIDED)
                reasons += [f"chain {j}: proxy slot {loc} is writable without owner authority" for loc in not_owner]
        verdict = max(verdict, res.verdict)
        reasons += [f"chain {j}: {r}" for r in res.reasons]
        if not opts.context_check:
            continue
        # transient locations ("t:...") are zero at the start of every transaction and the account's
        # code cannot change within one: no state or history condition applies to them
        for s in sorted(k for k in res.key_locations if not k.startswith("t:")):
            word = state.storage(account, s)
            if not _is_zero(word) and _as_address(word) not in wallet:
                verdict = Verdict.BLOCK
                reasons.append(f"chain {j}: key location {s} already holds {word}")
        persistent_mem = sorted(m for m in res.mem_locations if not m.startswith("t:"))
        if persistent_mem:
            # Elements of an owner-installed mapping cannot be enumerated from storage. They were all
            # written by D's own code under owner authority only if every earlier delegation of A on this
            # chain was to the same code (or to none).
            hist = getattr(state, "delegation_history", lambda a: None)(account)
            if hist is None or any(h is not None and h != hashes[j] for h in hist):
                verdict = max(verdict, Verdict.UNDECIDED)
                known = "unknown" if hist is None else sorted({h for h in hist if h})
                reasons.append(f"chain {j}: mem_history (membership in {persistent_mem}; earlier {known})")
        current = state.current_delegate(account)
        if current is not None and normalize_const(current) != normalize_const(delegate):
            v_cur = delegate_verdict(j, current) if delegate_verdict else Verdict.UNDECIDED
            if v_cur != Verdict.ALLOW:
                verdict = max(verdict, Verdict.UNDECIDED)
                reasons.append(f"chain {j}: current delegate {current} is not allowed; storage may change")
            else:
                # an allowed current delegate may still write the locations that D relies on, without
                # owner authority under D's reading of them: they must be owner-installed under D' too
                h_cur = state.code_hash(current)
                needed = {k for k in res.key_locations if not k.startswith("t:")} | set(slots or ())
                if h_cur is not None and needed:
                    o_cur = analyze(j, h_cur).owner_locations
                    loose = sorted(needed - set(o_cur))
                    if loose:
                        verdict = max(verdict, Verdict.UNDECIDED)
                        reasons.append(f"chain {j}: current delegate {current} writes {loose} outside its owner closure")
    return Decision(verdict, reasons)
