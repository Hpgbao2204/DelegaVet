from __future__ import annotations

import pytest

coincurve = pytest.importorskip("coincurve")
pytest.importorskip("Crypto")

from collect.hypersync_type4 import authorization_digest, keccak256, recover_authority, rlp_list, rows_for  # noqa: E402


def test_rlp_matches_known_encodings():
    assert rlp_list([]) == bytes([0xC0])
    assert rlp_list([b"dog", b"cat"]) == bytes([0xC8, 0x83]) + b"dog" + bytes([0x83]) + b"cat"
    assert rlp_list([b""]) == bytes([0xC1, 0x80])
    assert rlp_list([b"\x01"]) == bytes([0xC1, 0x01])


def test_keccak_empty():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def test_recovers_signer_of_authorization():
    key = coincurve.PrivateKey(bytes.fromhex("11" * 32))
    expected = "0x" + keccak256(key.public_key.format(compressed=False)[1:])[-20:].hex()
    delegate = "0x" + "ab" * 20
    digest = authorization_digest(1, delegate, 7)
    sig = key.sign_recoverable(digest, hasher=None)
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    assert recover_authority(1, delegate, 7, v, r, s) == expected
    assert recover_authority(1, delegate, 8, v, r, s) != expected  # nonce is bound
    tx = {"block_number": "0x10", "hash": "0xh", "transaction_index": 2, "from": "0xS", "status": 1,
          "authorization_list": [{"chainId": "0x1", "address": delegate, "nonce": "0x7",
                                  "yParity": hex(v), "r": hex(r), "s": hex(s)}]}
    (row,) = list(rows_for(1, tx))
    assert row[1] == 16 and row[7] == expected and row[8] == delegate


def test_decodes_binary_authorization_list():
    from collect.hypersync_type4 import decode_authorization_list

    def s(x: str) -> bytes:
        return len(x).to_bytes(8, "little") + x.encode()

    vals = ["0x1", "0x" + "ee" * 20, "0x7c6", "0x1", "0x" + "7" * 63, "0x" + "5" * 64]
    blob = "0x" + ((1).to_bytes(8, "little") + b"".join(s(v) for v in vals)).hex()
    (a,) = decode_authorization_list(blob)
    assert a == dict(zip(("chainId", "address", "nonce", "yParity", "r", "s"), vals))
