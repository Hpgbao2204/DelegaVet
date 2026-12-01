"""Assemble the dataset release from pulled artifacts (nothing is uploaded).

    python tools/build_release.py --artifacts ../artifacts --commit <client commit> --chains 10 8453 ...

Writes <artifacts>/release/:
  authorizations/<chain>.parquet   one row per authorization tuple (chain, block, tx_hash, tx_index, sender,
                                   auth_index, auth_chain_id, authority, delegate, auth_nonce, tx_status)
  bytecode/<code id>.hex           unique delegate runtime code, named by sha3-256 code id
  delegates/<chain>.csv            delegate address -> code id, code size (empty code: no id)
  verdicts/<chain>.csv             code id, verdict, main reason, all reasons, client commit
  labels.csv                       code id, label, sources, source URLs, licenses (conflicts kept as such)
  README.md, SHA256SUMS

The authorization tables are raw public chain data. No analysis note in the release names an account;
the Coinbase-implementation counts stay aggregate (in the paper only).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
from pathlib import Path

LICENSES = {"huang2026": "CC-BY-4.0 (Huang et al., USENIX Security 2026, https://zenodo.org/records/17895541)"}
CHAIN_NAMES = {1: "Ethereum", 10: "OP Mainnet", 56: "BNB Smart Chain", 8453: "Base", 42161: "Arbitrum One"}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> None:
    import duckdb

    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts", type=Path, required=True)
    ap.add_argument("--commit", required=True, help="client commit whose verdicts go into the release")
    ap.add_argument("--chains", type=int, nargs="+", required=True)
    ap.add_argument("--layout", choices=["artifacts", "cluster"], default="artifacts",
                    help="artifacts: pulled layout (data/<c>, results/<commit>/chain_<c>); "
                         "cluster: /datastore layout (data/chains/<c>, runs/chain_<c>)")
    args = ap.parse_args(argv)
    A, out = args.artifacts, args.artifacts / "release"
    for sub in ("authorizations", "bytecode", "delegates", "verdicts"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    stats = {}
    for c in args.chains:
        d = A / "data" / ("chains" if args.layout == "cluster" else "") / str(c)
        pq = d / "auths.parquet"
        con.execute(f"""COPY (SELECT chain, block, tx_hash, tx_index, sender, auth_index, auth_chain_id,
                              account AS authority, delegate, auth_nonce, status AS tx_status
                              FROM read_parquet('{pq.as_posix()}') ORDER BY block, tx_index, auth_index)
                        TO '{(out / 'authorizations' / f'{c}.parquet').as_posix()}' (FORMAT PARQUET, COMPRESSION ZSTD)""")
        n, b0, b1, na, nd = con.execute(f"""SELECT count(*), min(block), max(block), count(DISTINCT account),
                                            count(DISTINCT delegate) FROM read_parquet('{pq.as_posix()}')""").fetchone()
        shutil.copy(d / "code" / "delegates.csv", out / "delegates" / f"{c}.csv")
        for h in (d / "code" / "hex").glob("*.hex"):
            dst = out / "bytecode" / h.name
            if not dst.exists():
                shutil.copy(h, dst)
        res = (A / "runs" / f"chain_{c}" / "results.jsonl" if args.layout == "cluster"
               else A / "results" / args.commit / f"chain_{c}" / "results.jsonl")
        nv = 0
        if res.exists():
            with (out / "verdicts" / f"{c}.csv").open("w", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["code_id", "verdict", "main_reason", "reasons", "commit"])
                for line in res.read_text().splitlines():
                    if line.strip():
                        r = json.loads(line)
                        rs = r.get("reasons") or []
                        w.writerow([r["name"].replace("sha3_", "sha3:"), r["verdict"],
                                    rs[0].split(" at ")[0] if rs else "", " | ".join(rs), r.get("commit", "")])
                        nv += 1
        stats[c] = {"authorizations": n, "first_block": b0, "last_block": b1, "authorities": na, "delegates": nd,
                    "verdicts": nv}
    # labels: one row per code id with provenance
    lab = A / "data" / "labels" / "labels.csv"
    url_of, by_code = {}, {}
    if lab.exists():
        for r in csv.DictReader(lab.open()):
            url_of[r["source"]] = r["url"]
        for c in args.chains:
            f = A / "data" / "labels" / f"labels_by_code_{c}.csv"
            if f.exists():
                for r in csv.DictReader(f.open()):
                    by_code[r["code_hash"]] = r
        with (out / "labels.csv").open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["code_id", "label", "sources", "source_urls", "licenses"])
            for h, r in sorted(by_code.items()):
                srcs = r["sources"].split(";")
                w.writerow([h, r["label"], r["sources"], " ".join(sorted({url_of.get(s, "") for s in srcs})),
                            "; ".join(sorted({LICENSES.get(s, "public vendor documentation") for s in srcs}))])
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    rows = "\n".join(f"| {c} | {CHAIN_NAMES.get(c, c)} | {s['first_block']}-{s['last_block']} | {s['authorizations']:,} | "
                     f"{s['authorities']:,} | {s['delegates']:,} |" for c, s in stats.items())
    (out / "README.md").write_text(README.format(commit=args.commit, rows=rows), encoding="utf-8")
    files = sorted(p for p in out.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.relative_to(out).as_posix()}\n" for p in files))
    total = sum(p.stat().st_size for p in files)
    print(json.dumps({"files": len(files), "bytes": total, "chains": stats}))


README = """# DelegaVet EIP-7702 delegation dataset

EIP-7702 authorizations observed on five EVM chains, the runtime code of every delegate they point to,
DelegaVet verdicts per delegate code, and the ground-truth labels used in the evaluation.

## Contents

| Path | Content |
|---|---|
| `authorizations/<chain>.parquet` | one row per authorization tuple in a type-4 transaction |
| `bytecode/<code id>.hex` | unique delegate runtime code (hex); code id = `sha3:` + SHA3-256 of the bytes |
| `delegates/<chain>.csv` | `chain_id, delegate, code_hash, code_size` (empty `code_hash`: no code at the delegate) |
| `verdicts/<chain>.csv` | `code_id, verdict, main_reason, reasons, commit` (verdict: allow / undecided / block) |
| `labels.csv` | `code_id, label, sources, source_urls, licenses` (label: malicious / benign / conflict) |
| `stats.json`, `SHA256SUMS` | per-chain counts; checksums of every file |

### Authorization schema

`chain` (chain id), `block`, `tx_hash`, `tx_index`, `sender` (transaction sender), `auth_index` (position in
the authorization list), `auth_chain_id` (chain id inside the authorization; 0 = any chain), `authority`
(address recovered from the authorization signature), `delegate` (designated code address; 0x0 = revocation),
`auth_nonce`, `tx_status` (receipt status). Authorizations are listed as included in blocks; an
authorization can be invalid at execution (wrong nonce or chain id), which this table does not decide.

## Coverage

| Chain id | Chain | Blocks | Authorizations | Authorities | Delegates |
|---|---|---|---|---|---|
{rows}

## Collection

Type-4 transactions and their authorization lists were exported with Envio HyperSync; authorities were
recovered locally from the signatures (`ecrecover(keccak256(0x05 || rlp([chain_id, address, nonce])))`).
Delegate code was read with `eth_getCode` at the latest block over RPC. Verdicts come from the DelegaVet
client at commit `{commit}`.

## Labels and attribution

Malicious labels are from Huang et al., "Revealing the Dark Side of Smart Accounts: An Empirical Study of
EIP-7702 Incurred Risks in Blockchain Ecosystem" (USENIX Security 2026), artifact
https://zenodo.org/records/17895541, CC-BY-4.0. Benign labels are wallet-vendor delegate addresses taken
from vendor documentation or SDK source (URL per row). Codes whose sources disagree are labelled
`conflict` and were excluded from both sets in the evaluation.

## License

Proposed: CC-BY-4.0 for the tables and labels compiled here; the labels from Huang et al. remain under
their CC-BY-4.0 terms (attribution above). Delegate bytecode is public chain data.
"""

if __name__ == "__main__":
    main()
