"""Verdicts of known wallet-vendor delegates under both analysis modes (intersection and path sets).

Fetches the code of each vendor delegate on a chain, decompiles it with the batch pipeline, and prints
the code-level verdict with and without path sets. For a proxy, the implementation is read from the
ERC-1967 slot of a real account that delegates to it (taken from the authorization data) and the
proxy is resolved with it.

    python -m experiments.vendor_check --chain 1 --out runs/vendors --auths data/chains/10/auths.parquet
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from collect.rpc import RpcClient
from delegavet.analysis import analyze_code
from delegavet.gigahorse import load_program
from delegavet.options import FULL
from delegavet.proxy import resolved_program

VENDORS = {
    "MetaMask_EIP7702StatelessDeleGator": "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b",
    "Ambire_AmbireAccount7702": "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d",
    "Uniswap_Calibur": "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00",
    "Alchemy_MAv2_v1_1_0": "0x77021100bd87b7008e5e1989d0eb38555d0d0000",
    "Alchemy_SMA7702_v1_0_0": "0x69007702764179f14f51cdce752f4f775d74e139",
    "Coinbase_EIP7702Proxy": "0x7702cb554e6bfb442cb743a7df23154544a7176c",
    # eth-infinitism Simple7702Account for EntryPoint v0.8, as listed by viem's account-abstraction docs
    "Simple7702Account_v08": "0xe6cae83bde06e4c305530e199d7217f42808555b",
    "Simple7702Account_v09": "0xa46cc63ebf4bd77888aa327837d20b23a63a56b5",
    "ZeroDev_Kernel_v3_3": "0xd6cedde84be40893d153be9d467cd6ad37875b28",
    "Biconomy_Nexus": "0x000000004f43c49e93c970e84001853a70923b03",
}
ERC1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def find_proxy_account(auths: Path, proxy: str) -> str | None:
    import duckdb

    row = duckdb.connect().execute(
        f"SELECT account FROM '{auths}' WHERE lower(delegate) = ? AND account <> '' ORDER BY block DESC LIMIT 1",
        [proxy]).fetchone()
    return row[0] if row else None


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, default=1)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--auths", type=Path, default=None, help="Parquet of authorizations (to find a proxy user)")
    ap.add_argument("--impl-chain", type=int, default=None, help="chain of the --auths data (default --chain)")
    args = ap.parse_args(argv)
    hexdir = args.out / "hex"
    hexdir.mkdir(parents=True, exist_ok=True)
    rpc = RpcClient.from_env(args.chain)
    names = list(VENDORS)
    for name, code in zip(names, rpc.get_code([VENDORS[n] for n in names])):
        if code and code != "0x":
            (hexdir / f"{name}.hex").write_text(code[2:] + "\n")
        else:
            print(f"{name}: no code on chain {args.chain}")
    impl_addr = None
    if args.auths:
        acct = find_proxy_account(args.auths, VENDORS["Coinbase_EIP7702Proxy"])
        ichain = args.impl_chain or args.chain
        if acct:
            irpc = RpcClient.from_env(ichain)
            (word,) = irpc.get_storage([(acct, ERC1967_IMPL)])
            impl_addr = "0x" + word[-40:] if int(word, 16) else None
            print(f"Coinbase proxy user {acct} on chain {ichain}: implementation {impl_addr}")
            if impl_addr:
                (code,) = irpc.get_code([impl_addr])
                (hexdir / "Coinbase_impl.hex").write_text(code[2:] + "\n")
    subprocess.run([sys.executable, "-m", "pipeline.run_batch", "--hex-dir", str(hexdir),
                    "--out", str(args.out / "results.jsonl"), "--jobs", "4", "--timeout", "600",
                    "--chain", str(args.chain), "--rerun_clients"], check=False)
    work = args.out / "results.work"
    table = {}
    for h in sorted(hexdir.glob("*.hex")):
        try:
            p, _ = load_program(work / h.stem / "out")
        except Exception as exc:
            table[h.stem] = {"error": str(exc)}
            continue
        from delegavet.analysis import constant_callers
        from pipeline.run_batch import contract_constants

        tc = contract_constants(args.chain, constant_callers(p))
        row = {"intersection": str(analyze_code(p, opts=replace(FULL, path_sets=False), contract_constants=tc).verdict),
               "path_sets": str(analyze_code(p, opts=replace(FULL, path_sets=True), contract_constants=tc).verdict)}
        r = analyze_code(p, opts=replace(FULL, path_sets=True), contract_constants=tc)
        row["reasons_path_sets"] = r.reasons[:3]
        if p.proxy_slots:
            impl = None
            if h.stem == "Coinbase_EIP7702Proxy" and (work / "Coinbase_impl" / "out").exists():
                impl, _ = load_program(work / "Coinbase_impl" / "out")
            for mode, opts in (("intersection", replace(FULL, path_sets=False)), ("path_sets", replace(FULL, path_sets=True))):
                for label, im in (("unset", None), ("impl", impl)):
                    if label == "impl" and im is None:
                        continue
                    rr = analyze_code(resolved_program(p, {loc: im for loc in p.proxy_slots}), opts=opts)
                    slot_ok = all(loc in rr.owner_locations for loc in p.proxy_slots)
                    row[f"resolved_{label}_{mode}"] = f"{rr.verdict}{'' if slot_ok else ' (slot not owner-bound -> undecided)'}"
        table[h.stem] = row
    (args.out / "vendors.json").write_text(json.dumps(table, indent=2) + "\n")
    print(json.dumps(table, indent=1))


if __name__ == "__main__":
    main()
