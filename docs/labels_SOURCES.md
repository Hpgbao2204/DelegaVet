# Label sources

Labels are built by `collect/labels.py` into `data/labels/labels.csv` (one row per chain and address,
with source, evidence, URL, and retrieval date), then extended to every delegate with identical runtime
code by `collect/labels.py --propagate`. Only public sources that need no login are used.

| Id | Label | Source | Version / file | License | Retrieved |
|---|---|---|---|---|---|
| huang2026 | malicious | Huang et al., "Revealing the Dark Side of Smart Accounts: An Empirical Study of EIP-7702 Incurred Risks in Blockchain Ecosystem", USENIX Security 2026. Artifact: https://zenodo.org/records/17895541 | `artifact.zip` (sha256 `892e631e20de066445ac49c1ada5a467e6a89d99f206f878f4391e00ceccb26a`), file `artifact/eoa_detect/detect_result.jsonl` (EOA-targeted malicious delegates, chain from the `path` field) | CC-BY-4.0 | 2026-11-25 |
| vendor:MetaMask | benign | ethereum.org Pectra EIP-7702 guidelines, https://ethereum.org/roadmap/pectra/7702/ | `EIP7702StatelessDeleGator` 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b | — | 2026-11-25 |
| vendor:Ambire | benign | same page | `AmbireAccount7702` 0x5A7FC11397E9a8AD41BF10bf13F22B0a63f96f6d | — | 2026-11-25 |
| vendor:Uniswap | benign | same page | Calibur 0x000000009B1D0aF20D8C6d0A44e162d11F9b8f00 | — | 2026-11-25 |
| vendor:Alchemy | benign | Alchemy docs, https://www.alchemy.com/docs/wallets/transactions/using-eip-7702 | Modular Account v2 v1.1.0 0x77021100bD87b7008E5E1989d0eB38555d0d0000; SemiModularAccount7702 v1.0.0 0x69007702764179f14F51cdce752f4f775d74E139 | — | 2026-11-25 |
| vendor:Coinbase | benign | base/eip-7702-proxy README, https://github.com/base/eip-7702-proxy (CREATE2, same address on every chain) | `EIP7702Proxy` 0x7702cb554e6bFb442cb743A7dF23154544a7176C, an ERC-1967 proxy: its implementation is selected by storage, so DelegaVet answers `undecided` by design | — | 2026-11-26 |
| vendor:EF-AA | benign | viem `toSimple7702SmartAccount` default implementation, https://github.com/wevm/viem/blob/main/src/account-abstraction/accounts/implementations/toSimple7702SmartAccount.ts | eth-infinitism `Simple7702Account` for EntryPoint v0.8 0xe6Cae83BdE06E4c305530e199D7217f42808555B and v0.9 0xa46cc63eBF4Bd77888AA327837d20b23A63a56B5 | — | 2026-11-26 |
| vendor:Pimlico | benign | permissionless.js `toSimpleSmartAccount` (eip7702 mode), https://github.com/pimlicolabs/permissionless.js/blob/main/packages/permissionless/accounts/simple/toSimpleSmartAccount.ts | `accountLogicAddress` 0xe6Cae83BdE06E4c305530e199D7217f42808555B (the same Simple7702Account) | — | 2026-11-26 |
| vendor:ZeroDev | benign | ZeroDev SDK constants, https://github.com/zerodevapp/sdk/blob/main/packages/core/constants.ts | Kernel v3.3 `accountImplementationAddress` 0xd6CEDDe84be40893d153Be9d467CD6aD37875b28 (the 7702 delegation target of `KERNEL_V3_3`) | — | 2026-11-26 |
| vendor:Biconomy | benign | Biconomy AbstractJS SDK constants, https://github.com/bcnmy/abstractjs/blob/main/src/sdk/constants/index.ts | `NEXUS_IMPLEMENTATION_ADDRESS` 0x000000004F43C49e93C970E84001853a70923B03 | — | 2026-11-26 |

Labels propagate by code hash: `--propagate --chain <id>` also fetches the current code of every labelled
address on that chain (cached `eth_getCode`), so a delegate with byte-identical code at another address
inherits the label.

Counts from huang2026 by chain (EOA-targeted delegates): Ethereum 240, BNB Chain 177, Base 159, Optimism 108,
Arbitrum 59, Polygon 36 (out of scope), Gnosis 14 (out of scope).

## Not yet included, and why

* OKX (WalletCore): the only address found is in a third-party write-up (DeFi Hack Labs), not an OKX
  page or the OKX SDK; explorer name tags alone are not used as ground truth.
* Safe: the 7702 proxy address depends on each account's setup-data hash (docs.safe.global, EIP-7702
  section), so there is no single delegate address to label.
* Thirdweb `MinimalAccount`: the SDK asks a thirdweb API for the delegation address at run time
  (`getDelegationContractAddress`), so it is not stated in the source.
* Coinbase `CoinbaseSmartWallet` implementation: not labelled benign. Delegating to it directly
  leaves `initialize` open to anyone (it is meant to sit behind `EIP7702Proxy`).
* Qi et al. delegator list and "Who Swept My ETH?" (arXiv 2610.41153, 508 sweeper contracts): no public
  address list located yet.
* Explorer phishing tags (Etherscan and others): scraping is excluded by their terms of service.

## Manual double annotation

`data/labels/annotation_sample.csv` holds 300 delegates sampled stratified by chain and verdict for two
independent annotators; agreement is reported as Cohen's kappa.
