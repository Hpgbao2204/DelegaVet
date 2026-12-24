# DelegaVet data set: EIP-7702 delegate codes on five chains

Every distinct runtime code that an EIP-7702 authorization pointed to on OP Mainnet (`op`), Arbitrum One (`arb`),
Base (`base`), Ethereum (`eth`), and BNB Smart Chain (`bsc`), with its verdict and label.
No account addresses; authorizations not redistributed, re-extract with `collect/hypersync_type4.py`.

| Chain | Codes | BLOCK | UNDECIDED | ALLOW | Malicious | Benign | File |
|---|---|---|---|---|---|---|---|
| op | 1,298 | 1,109 | 139 | 50 | 103 | 9 | `op.jsonl.gz` |
| arb | 1,973 | 1,530 | 307 | 136 | 56 | 10 | `arb.jsonl.gz` |
| base | 3,868 | 2,807 | 754 | 307 | 135 | 9 | `base.jsonl.gz` |
| eth | 6,218 | 4,451 | 1,326 | 441 | 214 | 10 | `eth.jsonl.gz` |
| bsc | 7,437 | 5,554 | 1,210 | 673 | 158 | 10 | `bsc.jsonl.gz` |
| Total | 20,794 | 15,451 | 3,736 | 1,607 | 666 | 48 | |

Codes are counted per chain. Over the five chains there are 17,028 distinct codes, of which 548 are labelled
malicious and 22 benign.

## `<chain>.jsonl.gz`

One JSON object per line, sorted by `code_hash`.

| Field | Content |
|---|---|
| `code_hash` | `sha3:` + SHA3-256 (FIPS 202) of the code bytes; this is not the Keccak-256 code hash of the EVM |
| `bytecode` | runtime code, hex |
| `first_block` | block of the first authorization on this chain that names a delegate with this code |
| `verdict` | `block`, `undecided`, or `allow` |
| `reasons` | code-level reasons of the verdict: program point, context (`ext` or `self`), and cause; empty for `allow` |
| `label` | `malicious`, `benign`, `conflict` (the sources disagree; excluded from the evaluation), or `none` |
| `label_source` | ids of the label sources, see `docs/labels_SOURCES.md` |

Reasons that depend on the state of an account are not included. An address in a reason that signed an authorization
or sent a type-4 transaction in our data is replaced by `<account>`. The bytecode is verbatim chain data, so
it can contain addresses that its author hard-coded.

## `no_code_delegates.csv`

`chain, delegate, first_block` for delegate addresses without code on that chain, which DelegaVet blocks before the
analysis. Of the 1,364 such delegates, 456 also appear as an authority or a transaction sender and are left out;
`stats.json` gives the number per chain.

## `aggregates/`

| File | Content | Client |
|---|---|---|
| `chart_data.json` | per-chain counts behind the figures and the scan table | v3.3; see its `notes` |
| `vendors.json` | wallet vendor delegates | v3.3 |
| `rq1_cv_v33.json`, `rq1_cv_v33_b6.json` | RQ1, 5x5 grouped cross-validation, without and with the tuned LLM baseline | v3.3 |
| `rq3_ablation_v3.2.json` | ablation, per chain | v3.2 |
| `perf_v3.2.json` | analysis time, decompilation time, and code size | v3.2 |

`aggregates/client_v4/` holds the unified run of all 20,794 codes (`28043f1` plus the dead-end rule of
`c02b54e`): verdict counts (`rq4_summary.json`), delegation pairs and accounts (`fig7g_pairs.json`), tuple counts,
RQ1 cross-validation and family bootstrap, dynamic checks (`e2_real.json`), vendors, the effect of the dead-end
rule, and the shifts from v3.3. `chart_data.json`
has the schema of the v3.3 file without `triage`; `rq3_ablation.json` and `perf.json` hold the ablation and the times.

## Versions

Verdicts are those of client v3.3 (`e0dc7be`) for the codes that v3.2 allowed (1,768) and for the other codes
whose graph calls the `ecrecover` precompile (3,037), and those of client v3.2 (`15e16fd`) for the rest. The ablation,
the audit of blocked codes, and the cost are measured on v3.2. The `perf` blocks inside `chart_data.json` mix in the
partial v3.3 rerun; the paper uses `perf_v3.2.json`.

## Rebuilding

`tools/export_dataset.py` writes this folder from the results of the pipeline.

## Labels

Malicious labels come from Huang et al., "Revealing the Dark Side of Smart Accounts: An Empirical Study of
EIP-7702 Incurred Risks in Blockchain Ecosystem" (USENIX Security 2026), https://zenodo.org/records/17895541, CC-BY-4.0.
Benign labels are delegates published by wallet vendors.

## Figures

`plots/plot_eval.py` redraws Figures 6 and 7 of the paper (`fig_rq2.pdf`, `fig_rq4.pdf`) from
`plots/chart_data_norm.json`, which holds the same aggregates as `aggregates/chart_data.json` in the
schema the script reads, with the analysis-time panels from `aggregates/perf_v3.2.json`:

    pip install matplotlib numpy
    python plots/plot_eval.py plots/chart_data_norm.json out
