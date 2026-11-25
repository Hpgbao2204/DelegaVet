"""Fetch the runtime code of every delegate address and group addresses by code hash.

Input: a CSV with at least the columns ``chain_id`` and ``delegate`` (the authorization index exported
from the indexer). Output, under --out:

    hex/<codehash>.hex         one file per distinct code (input of the batch pipeline)
    delegates.csv              chain_id, delegate, code_hash, code_size   (code_hash empty if no code)

    DV_RPC_1=... python -m collect.fetch_code --index auths.csv --out runs/code --cache cache/rpc.sqlite
"""

from __future__ import annotations

import argparse
import csv
import hashlib
from collections import defaultdict
from pathlib import Path

from .rpc import RpcClient

DELEGATION_PREFIX = "0xef0100"


def code_id(code_hex: str) -> str:
    """Content hash used as the program id. sha3_256 differs from keccak256, so the hash is named
    explicitly to avoid confusing it with the on-chain EXTCODEHASH."""
    return "sha3:" + hashlib.sha3_256(bytes.fromhex(code_hex.removeprefix("0x"))).hexdigest()


def read_delegates(index: Path) -> dict[int, set[str]]:
    by_chain: dict[int, set[str]] = defaultdict(set)
    with index.open(newline="") as fh:
        for row in csv.DictReader(fh):
            d = row["delegate"].strip().lower()
            if d and int(d, 16) != 0:  # delegation to the zero address clears the code
                by_chain[int(row.get("chain_id") or row["chain"])].add(d)
    return by_chain


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cache", default=None)
    ap.add_argument("--rate", type=float, default=10.0, help="requests per second per endpoint")
    args = ap.parse_args(argv)
    (args.out / "hex").mkdir(parents=True, exist_ok=True)
    rows = []
    for chain, delegates in sorted(read_delegates(args.index).items()):
        rpc = RpcClient.from_env(chain, cache_path=args.cache, rate=args.rate)
        addrs = sorted(delegates)
        for addr, code in zip(addrs, rpc.get_code(addrs)):
            code = (code or "0x").lower()
            if code in ("0x", "0x0") or code.startswith(DELEGATION_PREFIX):
                rows.append((chain, addr, "", 0))  # no code, or itself a delegated EOA
                continue
            h = code_id(code)
            hex_path = args.out / "hex" / f"{h.replace(':', '_')}.hex"
            if not hex_path.exists():
                hex_path.write_text(code.removeprefix("0x") + "\n")
            rows.append((chain, addr, h, (len(code) - 2) // 2))
        print(f"chain {chain}: {len(addrs)} delegates", flush=True)
    with (args.out / "delegates.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["chain_id", "delegate", "code_hash", "code_size"])
        w.writerows(rows)
    distinct = len({r[2] for r in rows if r[2]})
    print(f"{len(rows)} (chain, delegate) pairs, {distinct} distinct codes", flush=True)


if __name__ == "__main__":
    main()
