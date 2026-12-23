"""Switches for the ablation of RQ3. FULL is the analysis of the paper; each variant removes one element."""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Options:
    self_context: bool = True  # two contexts; off = frame-based analysis
    entry_point: str = "compose"  # compose: cst(E) gains Val; trust: cst(E) counts as a signature; none: cst(E) gains nothing
    writer_closure: bool = True  # off = every guarded location counts as owner-installed
    nonzero_check: bool = True  # off = signer-vs-slot comparison yields key(s) without a nonzero check
    digest_check: bool = True  # off = any signature of A yields sig
    context_check: bool = True  # off = skip the storage check of the account
    proxy_resolution: bool = True  # off = code selected by a fixed slot stays undecided (no resolution)
    path_sets: bool = True  # decide authorization per path class (guards combined with "or"); off = intersection
    guard_lifting: bool = True  # lift guards that post-dominate an effect on the paths to a successful exit
    call_strings: bool = True  # clone private functions per call string (applied when loading the program)
    path_cap: int = 16  # K: path classes kept per node before collapsing to their intersection
    contract_callers: bool = True  # T_c: an unauthorized class with cst(k), k with code, is undecided
    membership: bool = True  # mem(m) atoms from m[CALLER] != 0 tests
    phi_pruning: bool = True  # drop path classes whose phi constant contradicts a branch
    erc1271: bool = True  # ERC-1271 answers are effects (off = the effect definition of client-v3.2)


FULL = Options()

ABLATIONS: dict[str, Options] = {
    "full": FULL,
    "no self context": replace(FULL, self_context=False),
    "trusted entry point, no composition": replace(FULL, entry_point="trust"),
    "no validation composition": replace(FULL, entry_point="none"),
    "no writer closure": replace(FULL, writer_closure=False),
    "no nonzero check on signers": replace(FULL, nonzero_check=False),
    "no digest check": replace(FULL, digest_check=False),
    "no context check": replace(FULL, context_check=False),
    "no proxy resolution": replace(FULL, proxy_resolution=False),
    "no path classes": replace(FULL, path_sets=False),
    "no guard lifting": replace(FULL, guard_lifting=False),
    "no call strings": replace(FULL, call_strings=False),
    "K=1": replace(FULL, path_cap=1),
    "K=4": replace(FULL, path_cap=4),
    "K=64": replace(FULL, path_cap=64),
    "no T_c": replace(FULL, contract_callers=False),
    "no mem": replace(FULL, membership=False),
    "no phi pruning": replace(FULL, phi_pruning=False),
    "no ERC-1271 effect": replace(FULL, erc1271=False),
}
