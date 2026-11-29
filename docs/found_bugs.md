# Analyzer bugs found during evaluation (for the threats-to-validity section)

Each entry: what was wrong, how it was found, its direction (unsound = could ALLOW a flawed delegate;
imprecise = false BLOCK/UNDECIDED), and the fix commit. Verdicts reported in the paper come from a
client at or after the last fix listed here (the `commit` field of every result record).

| # | Bug | Found by | Direction | Fix |
|---|---|---|---|---|
| 1 | Call-string expansion dropped dispatcher edges that were not call/return pairs, so some vendor delegates lost effect blocks and were ALLOWed. | E2 refuted an ALLOW on MetaMask | **unsound** | keep every non-call edge; safety net falls back to the context-insensitive graph if any block with an effect, write, self call or guard source is lost |
| 2 | Single-entry-point rule (an op digest need not sign E if only one entry point is accepted) counted only plain `caller == E` guards; `msg.sender == E1 \|\| msg.sender == E2` compiles to a phi guard, so two accepted entry points looked like one. OpDigestTwoEntryPoints was ALLOWed in 3 of 6 compiler profiles. | adversarial suite (OpDigest) | **unsound** | count every comparison of the caller with an entry-point constant (plain, phi and revert checks) |
| 3 | Mapping-element slots computed by hand used ABI length/offset constants as mapping bases. | vendor triage | imprecise | base must be a slot-sized constant (strlen > 18) |
| 4 | A uint8 return (`ok ? 0 : 1`) is masked with 0xff; the masked word counted as an unresolved return source, so the RETURN block (merge of success and failure paths) became a validation-success node. | adversarial suite (OpDigest) | imprecise (false BLOCK) | a full-width mask is value flow; a nonzero constant wider than the mask still counts as success (conservative) |
| 5 | Digest slice did not follow private-call returns and arguments (EIP-712 domain separator from `_domainSeparatorV4`, op struct hash in a helper), so ADDRESS/CHAINID/op fields were missed. | vendor triage (MetaMask) | imprecise (UNDECIDED) | slice through ActualReturnArgs/FormalReturnArgs and FormalArgs/ActualArgs |
| 6 | Op fields not recognized under the IR pipeline (`calldataload(4) + 4 + 32k` folded), without the optimizer (`base + 0 + 0`), or when an ABI decoding helper returns the op pointer. | adversarial suite, MetaMask | imprecise (UNDECIDED) | the three offset forms |
| 7 | Entry point not found in bytecode by E2 (solc pushes the v0.7 address as PUSH16), and handleOps nonces were consumed by earlier attempts. | E2 harness | harness (fewer confirmations) | match without leading zero bytes; read getNonce before every attempt |
| 8 | Guided E2 had no encoding for batch calls (`executeBatch(Call[])`), so the Coinbase implementation's initialize-then-execute witness was not exercised. | E2 on vendors | harness (fewer confirmations) | Call[] argument form |
| 9 | E2 read the receipt right after eth_sendTransaction; anvil mines asynchronously, so a receipt could still be missing and a successful call counted as failed. Confirmations were lost at random (DepositFromBalance in some profiles) and ALLOW refutation attempts were weaker than their budget. | E2 flakiness across compiler profiles | harness (fewer confirmations / weaker refutation) | poll for the receipt |
| 10 | EntryPoint v0.9 (0x4337090…D009) missing from the canonical entry points, so cst(E) of v0.9 accounts never composed with the validation signature. Simple7702Account v0.9 was BLOCKed. | vendor triage (benign BLOCK on Optimism) | imprecise (false BLOCK) | one canonical list v0.6-v0.9 (viem constants), checked against the Datalog facts by a test |
| 11 | A guard `a \|\| b` whose phi sits in a merge block and whose jump is in the merge block's only successor lost the per-operand guards (the split only handled phi and jump in one block). | vendor triage (Simple7702 v0.9) | imprecise (false BLOCK) | split the merge block and the jump block together |
| 12 | `bytes3(address(this).code) == 0xef0100` (Kernel v3.3: initialize reverts on a 7702 account) was not modelled, so initialize looked open to anyone and the root-validator slot installable. | vendor triage (ZeroDev Kernel) | imprecise (false BLOCK) | for delegated code, the branch where the account's code prefix differs from the designator is infeasible |

Data-pipeline issues (not analyzer soundness): the storage quota of the shared account filled twice (2026-11-27, 2026-11-28) and NFS writes came back zero-filled; damaged export segments were cut back to their last intact block (collect/repair_segment.py) or had their holes excised and the missing block ranges re-exported (collect/excise_holes.py); Optimism and Arbitrum were verified free of NUL bytes with CSV/Parquet row counts equal; HyperSync authorization lists arrive as a binary blob;
429/IncompleteRead during export (resumable checkpoints); D = 0x0 is a revocation, not a missing code.

## Known limitations (threats to validity)

* Value equality through memory (root-key recognition, e.g. Calibur's `abi.encode(address(this))` read back
  as the signer): a place counts as holding ADDRESS only if it is stored once through a pointer with a
  single known allocation. MSTOREs through pointers that the analysis cannot resolve are not counted as
  aliasing stores. solc's code generation does not write through such pointers, but hand-written
  assembly could; a store there could make a non-ADDRESS signer look like the root key.
* Guard lifting is per frame: a guard in a caller frame whose revert would also roll back the effect is
  not lifted (conservative). The Par condition for lifted signatures is approximated: a lifted sig counts
  only if every call at the effect has constant target, value and data; otherwise it is sigw.
* Unresolved control flow counts as a possible successful exit (lifting is weaker, never unsound).
