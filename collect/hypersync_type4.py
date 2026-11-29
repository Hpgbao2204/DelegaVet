"""Bulk export of EIP-7702 (type 4) transactions and their authorization lists from Envio HyperSync.

One paginated query per chain replaces scanning every block over RPC. The authority (the EOA that
signed an authorization) is not part of the transaction, so it is recovered here from the signature:

    authority = ecrecover(keccak256(0x05 || rlp([chain_id, address, nonce])), y_parity, r, s)

Output CSV columns: chain, block, tx_hash, tx_index, sender, auth_index, auth_chain_id, account,
delegate, auth_nonce, status. An authorization whose nonce did not match is still listed: the table
records what was signed, which is what the vetting decision concerns.

    ENVIO_API_TOKEN=... python -m collect.hypersync_type4 --chain 1 --from-block 22431084 --out auths_1.csv
"""

from __future__ import annotations

import argparse
import csv
import http.client
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterator

URLS = {
    1: "https://eth.hypersync.xyz",
    10: "https://optimism.hypersync.xyz",
    56: "https://bsc.hypersync.xyz",
    8453: "https://base.hypersync.xyz",
    42161: "https://arbitrum.hypersync.xyz",
}

TX_FIELDS = ["block_number", "hash", "transaction_index", "from", "type", "status", "authorization_list"]


# ---------------------------------------------------------------- authority recovery


def _rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    return _rlp_len(len(b), 0x80) + b


def _rlp_len(n: int, offset: int) -> bytes:
    if n < 56:
        return bytes([offset + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(nb)]) + nb


def _int_bytes(x: int) -> bytes:
    return b"" if x == 0 else x.to_bytes((x.bit_length() + 7) // 8, "big")


def rlp_list(items: list[bytes]) -> bytes:
    body = b"".join(_rlp_bytes(i) for i in items)
    return _rlp_len(len(body), 0xC0) + body


def keccak256(data: bytes) -> bytes:
    from Crypto.Hash import keccak  # pycryptodome

    return keccak.new(data=data, digest_bits=256).digest()


def authorization_digest(chain_id: int, address: str, nonce: int) -> bytes:
    payload = rlp_list([_int_bytes(chain_id), bytes.fromhex(address.removeprefix("0x")), _int_bytes(nonce)])
    return keccak256(b"\x05" + payload)


def recover_authority(chain_id: int, address: str, nonce: int, y_parity: int, r: int, s: int) -> str | None:
    from coincurve import PublicKey

    if y_parity not in (0, 1) or not (0 < r < 2**256) or not (0 < s < 2**256):
        return None
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([y_parity])
    try:
        pub = PublicKey.from_signature_and_message(sig, authorization_digest(chain_id, address, nonce), hasher=None)
    except Exception:
        return None
    return "0x" + keccak256(pub.format(compressed=False)[1:])[-20:].hex()


def _q(x) -> int:
    if x is None:
        return 0
    if isinstance(x, int):
        return x
    return int(x, 16) if str(x).startswith("0x") else int(x)


# ---------------------------------------------------------------- HyperSync paging


def query_pages(url: str, token: str, from_block: int, to_block: int | None, timeout: float = 120.0) -> Iterator[dict]:
    nxt = from_block
    while True:
        body = {
            "from_block": nxt,
            "transactions": [{"type": [4]}],
            "field_selection": {"transaction": TX_FIELDS},
        }
        if to_block is not None:
            body["to_block"] = to_block
        req = urllib.request.Request(
            url.rstrip("/") + "/query",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        failures = 0
        while True:
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    page = json.loads(resp.read())
                break
            except urllib.error.HTTPError as exc:
                # 429: the token's rate limit. Wait as told (Retry-After) or back off up to 10 minutes,
                # without giving up: the limit lifts with time.
                failures += 1
                if exc.code != 429 and failures >= 8:
                    raise
                retry = exc.headers.get("Retry-After") if exc.headers else None
                wait = float(retry) if retry and retry.replace(".", "", 1).isdigit() else min(2 ** min(failures, 10), 600)
                time.sleep(wait)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException,
                    json.JSONDecodeError):
                failures += 1
                if failures >= 12:
                    raise
                time.sleep(min(2**failures, 300))
        yield page
        new_next = page.get("next_block")
        height = page.get("archive_height")
        if new_next is None or new_next <= nxt or (to_block is not None and new_next >= to_block):
            return
        if height is not None and new_next > height:
            return
        nxt = new_next


def transactions(page: dict) -> Iterator[dict]:
    data = page.get("data", [])
    batches = data if isinstance(data, list) else [data]
    for batch in batches:
        for tx in batch.get("transactions", []) or []:
            al = tx.get("authorization_list")
            if isinstance(al, str):
                tx["authorization_list"] = decode_authorization_list(al)
            yield tx


_AUTH_FIELDS = ("chainId", "address", "nonce", "yParity", "r", "s")


def decode_authorization_list(blob: str) -> list[dict]:
    """The JSON API returns the list as a hex blob in binary (bincode-style) form: a u64 little-endian
    count, then per authorization six u64-length-prefixed UTF-8 hex strings in the order
    chainId, address, nonce, yParity, r, s."""
    raw = bytes.fromhex(blob.removeprefix("0x"))
    pos = 0

    def u64() -> int:
        nonlocal pos
        v = int.from_bytes(raw[pos:pos + 8], "little")
        pos += 8
        return v

    count = u64()
    out = []
    for _ in range(count):
        item = {}
        for f in _AUTH_FIELDS:
            n = u64()
            item[f] = raw[pos:pos + n].decode()
            pos += n
        out.append(item)
    if pos != len(raw):
        raise ValueError(f"authorization list blob: {len(raw) - pos} trailing bytes")
    return out


def rows_for(chain: int, tx: dict) -> Iterator[list]:
    for i, a in enumerate(tx.get("authorization_list") or []):
        cid, addr, nonce = _q(a.get("chainId")), a.get("address", "").lower(), _q(a.get("nonce"))
        account = recover_authority(cid, addr, nonce, _q(a.get("yParity")), _q(a.get("r")), _q(a.get("s")))
        yield [chain, _q(tx.get("block_number")), tx.get("hash"), _q(tx.get("transaction_index")),
               (tx.get("from") or "").lower(), i, cid, account or "", addr, nonce, _q(tx.get("status"))]


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", type=int, required=True)
    ap.add_argument("--from-block", type=int, required=True, help="first block with EIP-7702 enabled")
    ap.add_argument("--to-block", type=int, default=None, help="exclusive")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--url", default=None)
    args = ap.parse_args(argv)
    token = os.environ.get("ENVIO_API_TOKEN") or os.environ.get("HYPERSYNC_TOKEN")
    if not token:
        raise SystemExit("set ENVIO_API_TOKEN or HYPERSYNC_TOKEN")
    url = args.url or URLS[args.chain]
    n_tx = n_auth = 0
    # Resumable: after each page the checkpoint holds "<next_block> <csv byte offset>". A restart cuts the
    # CSV back to that offset (dropping a partially written page) and continues from that block.
    ckpt = args.out.with_suffix(args.out.suffix + ".ckpt")
    start = args.from_block
    if ckpt.exists() and args.out.exists():
        try:
            nb, offset = map(int, ckpt.read_text().split())
        except ValueError:  # damaged checkpoint (e.g. written while the storage quota was full)
            from .repair_segment import plan

            offset, nb, _ = plan(args.out)
            print(f"checkpoint unreadable: recovered from the CSV, block {nb} offset {offset}", flush=True)
        with args.out.open("r+b") as fh:
            fh.truncate(offset)
            fh.seek(max(0, offset - (1 << 24)))
            damaged = b"\0" in fh.read()
        if damaged:  # zero-filled data before the checkpoint: cut back to the last intact block
            from .repair_segment import plan

            offset, nb, _ = plan(args.out)
            with args.out.open("r+b") as fh:
                fh.truncate(offset)
            print(f"zero-filled data before the checkpoint: resuming at block {nb} offset {offset}", flush=True)
        start, mode = nb, "a"
        print(f"resuming at block {nb}", flush=True)
    else:
        mode = "w"
    with args.out.open(mode, newline="") as fh:
        w = csv.writer(fh)
        if mode == "w":
            w.writerow(["chain", "block", "tx_hash", "tx_index", "sender", "auth_index", "auth_chain_id",
                        "account", "delegate", "auth_nonce", "status"])
        for page in query_pages(url, token, start, args.to_block):
            for tx in transactions(page):
                n_tx += 1
                for row in rows_for(args.chain, tx):
                    n_auth += 1
                    w.writerow(row)
            fh.flush()
            if page.get("next_block") is not None:
                tmp = ckpt.with_suffix(".tmp")
                text = f"{page['next_block']} {fh.tell()}"
                with tmp.open("w") as ck:
                    ck.write(text)
                    ck.flush()
                    os.fsync(ck.fileno())
                if tmp.read_text() != text:  # a full quota can leave the file empty or zeroed
                    raise SystemExit("checkpoint write did not persist (storage quota?)")
                tmp.replace(ckpt)
            print(f"next_block={page.get('next_block')} txs={n_tx} auths={n_auth}", flush=True)
    print(f"done: {n_tx} type-4 transactions, {n_auth} authorizations -> {args.out}")


if __name__ == "__main__":
    main()
