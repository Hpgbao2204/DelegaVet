"""Program representation consumed by the analysis.

The IR is a control-flow graph over the closure P (delegate code plus code reached by delegate calls to
constants). It is produced from decompiler output (Gigahorse TAC) by an adapter, or written by hand in
tests. Facts that need data-flow slices of the decompiled code (digest binding, nonzero dominance,
mapping recognition) are computed by the adapter and recorded here as booleans or location names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

COMPUTED = "*"  # an SSTORE whose slot is not resolved: may write every persistent location
COMPUTED_T = "t*"  # a TSTORE whose slot is not resolved: may write every transient location ("t:...")


def write_targets(loc: str, locations) -> list:
    """Locations a write may change: transient and persistent storage never alias."""
    if loc == COMPUTED:
        return [s for s in locations if not s.startswith("t:")]
    if loc == COMPUTED_T:
        return [s for s in locations if s.startswith("t:")]
    return [loc] if loc in locations else []
"""Location of a write whose slot is computed from input and is not an element of a recognized mapping.
It counts as a write to every location."""


class EffectKind(str, Enum):
    CALL = "call"  # non-static call to an address other than A, with or without value
    DELEGATECALL = "delegatecall"  # delegate call to code outside P
    CREATE = "create"
    SELFDESTRUCT = "selfdestruct"
    DEPOSIT = "deposit"  # depositTo(ADDRESS) at a canonical entry point with value CALLVALUE: an effect only in a self frame
    MODULE = "module"  # call to an address read from storage (installed module): undecided when unauthorized
    ANSWER = "answer"  # ERC-1271 authorization answer: a successful RETURN of isValidSignature that can carry
    # the magic value, in an external frame (static calls included). note: "" (the answer is decided by
    # the delegate), "module:<loc>" (forwarded from a module at loc), "nested:<loc>" (the answer of the
    # ERC-1271 key stored at loc, asked about the queried hash)


@dataclass(frozen=True)
class Effect:
    kind: EffectKind
    note: str = ""


class GuardKind(str, Enum):
    CALLER_EQ_ADDRESS = "caller==address"
    CALLER_EQ_SLOAD = "caller==sload"
    CALLER_MEMBER = "caller-member"  # m[CALLER] != 0: atom mem(m)
    REC_EQ_ADDRESS = "ecrecover==address"
    REC_EQ_SLOAD = "ecrecover==sload"
    CALLER_EQ_CONST = "caller==const"
    REC_EQ_CONST = "ecrecover==const"
    ORIGIN = "origin"
    MODULE_GATE = "module-gate"  # branch on what a module (target loaded from a location) returned
    REC_MEMBER = "ecrecover-member"  # m[signer] != 0: the signer is a key installed in mapping m
    NESTED1271_EQ_SLOAD = "nested1271==sload"  # the ERC-1271 key stored at a location returned the magic value


@dataclass(frozen=True)
class Guard:
    """A recognized guard; the edge that carries it is the passing branch.

    location  -- storage location for *_EQ_SLOAD guards (a slot, or a mapping name standing for its elements)
    constant  -- constant for *_EQ_CONST guards
    bound     -- REC_EQ_ADDRESS: digest passes the static binding test (equation boundhat)
    nonzero   -- REC_EQ_SLOAD: the edge source is dominated by a nonzero check of the signer or the slot
    """

    kind: GuardKind
    location: str | None = None
    constant: str | None = None
    bound: bool = False
    nonzero: bool = False
    hashdep: bool = False
    """REC_EQ_*: the digest is computed from the hash argument of isValidSignature; NESTED1271: the
    nested query passes that hash on."""


@dataclass
class Node:
    id: str
    effects: list[Effect] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)  # storage locations written (COMPUTED for computed slots)
    selfcall: bool = False  # the node calls the address of A
    top: bool = False  # unresolved jump or incomplete graph
    answer_guards: list = field(default_factory=list)  # tests that a branchless ERC-1271 answer carries
    dead_end: bool = False  # top because the graph stops here although the code does not (see gigahorse.dead_ends)


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    guard: Guard | None = None
    tags: frozenset = frozenset()
    """Value tags added to every path class along the edge: Atom("val", "<var>=<const>") when a phi
    takes a constant from this predecessor (path classes only; not authority)."""
    vreq: tuple | None = None
    """(var, const, equal): the edge is taken only if the phi value var equals (or differs from) const;
    path classes tagged with a contradicting constant are infeasible here and are dropped."""
    cguards: tuple = ()
    """((var, label, Guard), ...): the guard holds on the edge only for path classes that carry the tag
    val(var=label), i.e. only on paths where the phi var took the operand from block label[1:]
    (path classes only; the intersection analysis ignores them, which is sound)."""


@dataclass
class Program:
    entry: str
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    validation_success: set[str] = field(default_factory=set)
    """Nodes at which validateUserOp returns success (the set V)."""
    storage_selected: bool = False
    """Code that runs is selected by a storage location or beacon (StorSel)."""
    dynamic_selected: bool = False
    """Code selected by a beacon or a mapping element: not resolvable at the signing state (undecided)."""
    proxy_slots: dict[str, list[str]] = field(default_factory=dict)
    """Storage location -> blocks whose delegate call targets the address stored there (proxies)."""
    block_selectors: dict[str, set[str]] = field(default_factory=dict)
    """Node -> public selectors through which it is reached (for witness construction in E2)."""
    extra_locations: set[str] = field(default_factory=set)
    """Locations added to Sloc_P besides guard locations (resolved proxy slots, for the writer closure)."""
    reverts: set[str] = field(default_factory=set)
    """Nodes that end the frame with REVERT/INVALID: nothing done on a path to them persists."""
    var_effects: set[str] = field(default_factory=set)
    """Effect nodes with an effect whose target, value or data is not constant (for guard lifting)."""
    code_hash: str | None = None
    context_sensitive: bool = False
    cs_shared: int = 0  # private functions analyzed in the one shared copy (recursion, depth)
    cs_fallback: str | None = None  # why the context-insensitive graph is used (see gigahorse.load_program)
    """Private functions were cloned per call string (False: context-insensitive supergraph)."""

    def preds(self) -> dict[str, list[Edge]]:
        out: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        for e in self.edges:
            out[e.dst].append(e)
        return out

    def succs(self) -> dict[str, list[Edge]]:
        out: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        for e in self.edges:
            out[e.src].append(e)
        return out

    def validate(self) -> None:
        if self.entry not in self.nodes:
            raise ValueError(f"entry {self.entry!r} is not a node")
        for e in self.edges:
            if e.src not in self.nodes or e.dst not in self.nodes:
                raise ValueError(f"edge {e.src}->{e.dst} references an unknown node")
        for v in self.validation_success:
            if v not in self.nodes:
                raise ValueError(f"validation success node {v!r} is not a node")


class ProgramBuilder:
    """Small helper for writing programs by hand (tests, adversarial suite models)."""

    def __init__(self, entry: str = "entry") -> None:
        self.p = Program(entry=entry)
        self.node(entry)

    def node(self, id: str, *, effects=(), writes=(), selfcall=False, top=False) -> "ProgramBuilder":
        effs = [e if isinstance(e, Effect) else Effect(EffectKind(e)) for e in effects]
        if id in self.p.nodes:
            n = self.p.nodes[id]
            n.effects += effs
            n.writes += list(writes)
            n.selfcall |= selfcall
            n.top |= top
        else:
            self.p.nodes[id] = Node(id, effs, list(writes), selfcall, top)
        return self

    def edge(self, src: str, dst: str, guard: Guard | None = None) -> "ProgramBuilder":
        for n in (src, dst):
            if n not in self.p.nodes:
                self.node(n)
        self.p.edges.append(Edge(src, dst, guard))
        return self

    def path(self, *ids: str) -> "ProgramBuilder":
        for a, b in zip(ids, ids[1:]):
            self.edge(a, b)
        return self

    def build(self) -> Program:
        self.p.validate()
        return self.p


# Guard shorthands
def caller_is_self() -> Guard:
    return Guard(GuardKind.CALLER_EQ_ADDRESS)


def caller_is_member(mapping: str) -> Guard:
    return Guard(GuardKind.CALLER_MEMBER, location=mapping)


def caller_is_stored(location: str) -> Guard:
    return Guard(GuardKind.CALLER_EQ_SLOAD, location=location)


def signer_is_self(bound: bool, hashdep: bool = False) -> Guard:
    return Guard(GuardKind.REC_EQ_ADDRESS, bound=bound, hashdep=hashdep)


def signer_is_stored(location: str, nonzero: bool, hashdep: bool = False, bound: bool = True) -> Guard:
    return Guard(GuardKind.REC_EQ_SLOAD, location=location, nonzero=nonzero, hashdep=hashdep, bound=bound)


def signer_is_member(mapping: str, hashdep: bool = False, bound: bool = True) -> Guard:
    return Guard(GuardKind.REC_MEMBER, location=mapping, hashdep=hashdep, bound=bound)


def nested_1271(location: str, hashdep: bool = True) -> Guard:
    return Guard(GuardKind.NESTED1271_EQ_SLOAD, location=location, hashdep=hashdep)


def caller_is(constant: str) -> Guard:
    return Guard(GuardKind.CALLER_EQ_CONST, constant=constant)


def signer_is(constant: str) -> Guard:
    return Guard(GuardKind.REC_EQ_CONST, constant=constant)


def origin_check() -> Guard:
    return Guard(GuardKind.ORIGIN)
