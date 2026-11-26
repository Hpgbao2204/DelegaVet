"""Build delegate labels from public sources, with provenance on every row.

Sources (see data/labels/SOURCES.md for URLs, versions, and retrieval dates):

* malicious: EOA-targeted malicious delegates of Huang et al. (USENIX Security 2026), Zenodo record
  17895541 (CC-BY-4.0), file artifact/eoa_detect/detect_result.jsonl;
* benign: delegates of wallet vendors that the vendors or ethereum.org publish.

Labels are attached to addresses here; ``propagate`` extends them to every address on the same chain whose
runtime code is identical (same code id from collect.fetch_code), and reports conflicts.

    python -m collect.labels --huang <artifact dir> --out data/labels/labels.csv
    python -m collect.labels --propagate --labels labels.csv --delegates data/code/delegates.csv --out labels_by_code.csv
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

RETRIEVED = "2026-11-25"
HUANG_URL = "https://zenodo.org/records/17895541"
CHAIN_IDS = {"ethereum": 1, "eth": 1, "bnb": 56, "bsc": 56, "binance": 56, "base": 8453, "arbitrum": 42161,
             "optimism": 10, "op": 10, "polygon": 137}
IN_SCOPE = {1, 56, 8453, 42161, 10}

# Wallet-vendor delegates. Each entry: (vendor, contract, address, chains, source URL).
ALL = sorted(IN_SCOPE)
VENDORS = [
    ("MetaMask", "EIP7702StatelessDeleGator", "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", ALL,
     "https://ethereum.org/roadmap/pectra/7702/"),
    ("Ambire", "AmbireAccount7702", "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d", ALL,
     "https://ethereum.org/roadmap/pectra/7702/"),
    ("Uniswap", "Calibur", "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00", ALL,
     "https://ethereum.org/roadmap/pectra/7702/"),
    ("Alchemy", "ModularAccountV2 v1.1.0 (7702)", "0x77021100bd87b7008e5e1989d0eb38555d0d0000", ALL,
     "https://www.alchemy.com/docs/wallets/transactions/using-eip-7702"),
    ("Alchemy", "SemiModularAccount7702 v1.0.0", "0x69007702764179f14f51cdce752f4f775d74e139", ALL,
     "https://www.alchemy.com/docs/wallets/transactions/using-eip-7702"),
    ("Coinbase", "EIP7702Proxy (ERC-1967 proxy to CoinbaseSmartWallet)", "0x7702cb554e6bfb442cb743a7df23154544a7176c",
     ALL, "https://github.com/base/eip-7702-proxy"),
    # added 2026-11-26: addresses hard-coded in the vendor's own SDK source (the address the SDK signs
    # the 7702 authorization for), read from the default branch on the retrieval date
    ("EF-AA", "Simple7702Account (EntryPoint v0.8)", "0xe6cae83bde06e4c305530e199d7217f42808555b", ALL,
     "https://github.com/wevm/viem/blob/main/src/account-abstraction/accounts/implementations/toSimple7702SmartAccount.ts"),
    ("EF-AA", "Simple7702Account (EntryPoint v0.9)", "0xa46cc63ebf4bd77888aa327837d20b23a63a56b5", ALL,
     "https://github.com/wevm/viem/blob/main/src/account-abstraction/accounts/implementations/toSimple7702SmartAccount.ts"),
    ("Pimlico", "to7702SimpleSmartAccount -> Simple7702Account v0.8", "0xe6cae83bde06e4c305530e199d7217f42808555b", ALL,
     "https://github.com/pimlicolabs/permissionless.js/blob/main/packages/permissionless/accounts/simple/toSimpleSmartAccount.ts"),
    ("ZeroDev", "Kernel v3.3 implementation (7702 delegation target)", "0xd6cedde84be40893d153be9d467cd6ad37875b28", ALL,
     "https://github.com/zerodevapp/sdk/blob/main/packages/core/constants.ts"),
    ("Biconomy", "Nexus implementation (7702 delegation target)", "0x000000004f43c49e93c970e84001853a70923b03", ALL,
     "https://github.com/bcnmy/abstractjs/blob/main/src/sdk/constants/index.ts"),
]
VENDOR_RETRIEVED = {"EF-AA": "2026-11-26", "Pimlico": "2026-11-26", "ZeroDev": "2026-11-26", "Biconomy": "2026-11-26",
                    "Coinbase": "2026-11-26"}

FIELDS = ["chain", "address", "label", "source", "evidence", "url", "retrieved"]


def huang_rows(artifact: Path) -> list[dict]:
    rows = []
    for line in (artifact / "eoa_detect" / "detect_result.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line.strip().rstrip(","))  # the file has a trailing comma per line
        chain_name = Path(rec["path"]).parent.name.lower()
        chain = CHAIN_IDS.get(chain_name)
        if chain is None:
            continue
        rules = sorted({r[3] for r in rec.get("result", []) if len(r) > 3})
        rows.append({"chain": chain, "address": rec["address"].lower(), "label": "malicious",
                     "source": "huang2026", "evidence": "EOA-targeted detector: " + ",".join(rules),
                     "url": HUANG_URL, "retrieved": RETRIEVED})
    return rows


def vendor_rows() -> list[dict]:
    return [{"chain": c, "address": a, "label": "benign", "source": f"vendor:{v}",
             "evidence": f"{v} {name}", "url": url, "retrieved": VENDOR_RETRIEVED.get(v, RETRIEVED)}
            for v, name, a, chains, url in VENDORS for c in chains]


def propagate(labels: Path, delegates: Path, out: Path, rpc=None) -> None:
    """Extend labels to all delegates with the same code on the same chain; write one row per code id.

    With ``rpc`` (a client for the chain of ``delegates``), labelled addresses that no account delegates
    to on this chain get their code fetched, so delegates with identical code still inherit the label
    (vendor code deployed at another address, e.g. a fork or redeployment with the same bytecode)."""
    by_addr = defaultdict(list)
    for r in csv.DictReader(labels.open()):
        by_addr[(int(r["chain"]), r["address"].lower())].append(r)
    code_of = {}
    for r in csv.DictReader(delegates.open()):
        if r["code_hash"]:
            code_of[(int(r["chain_id"]), r["delegate"].lower())] = r["code_hash"]
    chains = {c for c, _ in code_of}
    if rpc is not None and chains:
        missing = sorted(k for k in by_addr if k[0] in chains and k not in code_of)
        if missing:
            from .fetch_code import code_id
            for k, code in zip(missing, rpc.call_many("eth_getCode", [[a, "latest"] for _, a in missing])):
                if code and code != "0x" and not code.startswith("0xef0100"):
                    code_of[k] = code_id(code)
    per_code: dict[str, list[dict]] = defaultdict(list)
    for key, rows in by_addr.items():
        h = code_of.get(key)
        if h:
            per_code[h] += rows
    n_conflict = 0
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["code_hash", "label", "sources", "addresses", "conflict"])
        for h, rows in sorted(per_code.items()):
            labs = {r["label"] for r in rows}
            conflict = len(labs) > 1
            n_conflict += conflict
            # conflicting sources (e.g. a detector flags an official vendor delegate): left out of both sets
            label = "conflict" if conflict else labs.pop()
            w.writerow([h, label, ";".join(sorted({r["source"] for r in rows})),
                        ";".join(sorted({f"{r['chain']}:{r['address']}" for r in rows})), int(conflict)])
    print(f"{len(per_code)} labelled codes, {n_conflict} with conflicting labels")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--huang", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--propagate", action="store_true")
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--delegates", type=Path)
    ap.add_argument("--chain", type=int, default=None, help="with --propagate: fetch code of labelled addresses")
    ap.add_argument("--rpc-cache", default=None)
    args = ap.parse_args(argv)
    if args.propagate:
        rpc = None
        if args.chain is not None:
            from .rpc import RpcClient
            rpc = RpcClient.from_env(args.chain, cache_path=args.rpc_cache)
        propagate(args.labels, args.delegates, args.out, rpc)
        return
    rows = (huang_rows(args.huang) if args.huang else []) + vendor_rows()
    with args.out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    counts = defaultdict(int)
    for r in rows:
        counts[(r["label"], r["source"].split(":")[0], r["chain"])] += 1
    for k in sorted(counts):
        print(*k, counts[k])


if __name__ == "__main__":
    main()
