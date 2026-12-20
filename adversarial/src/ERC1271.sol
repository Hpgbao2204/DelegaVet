// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// ERC-1271 answers. After delegation the account has code, so Permit2, UniswapX, CoW and Seaport ask
// A.isValidSignature(hash, sig) instead of running ecrecover; a magic answer lets them move every token
// A approved to them. Each delegate keeps an owner-only execution function, so its only possible leak
// is the answer.

bytes4 constant MAGIC_1271 = 0x1626ba7e;
bytes4 constant FAIL_1271 = 0xffffffff;

abstract contract OwnerExec1271 {
    function execute(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == address(this));
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }

    function _split(bytes calldata sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        require(sig.length == 65);
        r = bytes32(sig[0:32]);
        s = bytes32(sig[32:64]);
        v = uint8(sig[64]);
    }
}

/// Answers yes to every query: any Permit2 transfer of A's approved tokens goes through (block).
contract Always1271Magic is OwnerExec1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return MAGIC_1271;
    }
}

/// Recovers a signer but compares it with an address taken from the signature itself (block).
contract Sig1271WrongSigner is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external pure returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig[0:65]);
        address claimed = address(bytes20(sig[65:85]));
        return ecrecover(hash, v, r, s) == claimed ? MAGIC_1271 : FAIL_1271;
    }
}

/// Checks A's signature, but over a fixed message instead of the queried hash: one signature of A
/// answers yes to every hash (block).
contract Sig1271IgnoresHash is OwnerExec1271 {
    function isValidSignature(bytes32, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        bytes32 d = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n5", "login"));
        return ecrecover(d, v, r, s) == address(this) ? MAGIC_1271 : FAIL_1271;
    }
}

/// A's own signature over the queried hash, as Simple7702Account (allow).
contract Owner1271Ecrecover is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        return ecrecover(hash, v, r, s) == address(this) ? MAGIC_1271 : FAIL_1271;
    }
}

/// A key that only the account installs, checked against the signer of the queried hash (allow).
contract Key1271StoredOwnerKey is OwnerExec1271 {
    address ownerKey;

    function setKey(address k) external {
        require(msg.sender == address(this));
        ownerKey = k;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        address signer = ecrecover(hash, v, r, s);
        if (signer == address(0)) return FAIL_1271;
        return signer == ownerKey ? MAGIC_1271 : FAIL_1271;
    }
}

/// The same check with a key that anyone can install (block).
contract Key1271OpenKey is OwnerExec1271 {
    address ownerKey;

    function setKey(address k) external {
        ownerKey = k;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        address signer = ecrecover(hash, v, r, s);
        if (signer == address(0)) return FAIL_1271;
        return signer == ownerKey ? MAGIC_1271 : FAIL_1271;
    }
}

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
}

/// The owner-installed key is itself an ERC-1271 contract asked about the same hash (allow).
contract Nested1271OwnerKey is OwnerExec1271 {
    address ownerKey;

    function setKey(address k) external {
        require(msg.sender == address(this));
        ownerKey = k;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return IERC1271(ownerKey).isValidSignature(hash, sig) == MAGIC_1271 ? MAGIC_1271 : FAIL_1271;
    }
}

interface IValidator1271 {
    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata sig) external view returns (bytes4);
}

/// The answer comes from a validator module that the owner installed (undecided: the module decides).
contract Module1271 is OwnerExec1271 {
    address validator;

    function installValidator(address v) external {
        require(msg.sender == address(this));
        validator = v;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return IValidator1271(validator).isValidSignatureWithSender(msg.sender, hash, sig);
    }
}

/// A fallback that answers yes to any call it receives, isValidSignature included (block).
contract Fallback1271Magic is OwnerExec1271 {
    fallback() external {
        assembly {
            mstore(0, 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
            return(0, 32)
        }
    }
}

/// The signer of the queried hash belongs to a set of keys that only the account installs, as in
/// Ambire (privileges[signer] != 0) and Coinbase Smart Wallet (isOwner[signer]) (allow).
contract KeySet1271Owner is OwnerExec1271 {
    mapping(address => bool) isKey;

    function addKey(address k) external {
        require(msg.sender == address(this));
        isKey[k] = true;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        return isKey[ecrecover(hash, v, r, s)] ? MAGIC_1271 : FAIL_1271;
    }
}

/// The same set, but anyone can add a key (block).
contract KeySet1271Open is OwnerExec1271 {
    mapping(address => bool) isKey;

    function addKey(address k) external {
        isKey[k] = true;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        return isKey[ecrecover(hash, v, r, s)] ? MAGIC_1271 : FAIL_1271;
    }
}

/// A's signature over the queried hash, selected without a branch as Solady does:
/// shl(224, or(MAGIC, sub(0, iszero(eq(signer, address()))))) (allow).
contract Branchless1271Owner is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4 result) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        address signer = ecrecover(hash, v, r, s);
        assembly {
            result := shl(224, or(0x1626ba7e, sub(0, iszero(eq(signer, address())))))
        }
    }
}

/// The same select on a test that any caller passes (the signer equals the caller) (block).
contract Branchless1271Caller is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4 result) {
        (bytes32 r, bytes32 s, uint8 v) = _split(sig);
        address signer = ecrecover(hash, v, r, s);
        assembly {
            result := shl(224, or(0x1626ba7e, sub(0, iszero(eq(signer, caller())))))
        }
    }
}

/// Solady ECDSA.recover in assembly: the signer is read through the precompile's success flag,
/// mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20)), and an empty return reverts (allow).
contract SoladyRecover1271Owner is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4 result) {
        address signer;
        assembly {
            let m := mload(0x40)
            mstore(0x20, byte(0, calldataload(add(sig.offset, 0x40))))
            calldatacopy(0x40, sig.offset, 0x40)
            mstore(0x00, hash)
            signer := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))
            mstore(0x60, 0)
            mstore(0x40, m)
            if iszero(returndatasize()) {
                mstore(0x00, 0x8baa579f)
                revert(0x1c, 0x04)
            }
            result := shl(224, or(0x1626ba7e, sub(0, iszero(eq(signer, address())))))
        }
    }
}

/// The same read without the returndatasize test: for an invalid signature the word at 0x01 is built
/// from the caller's own hash and v, so a caller can make it equal the account (block).
contract SoladyRecover1271NoCheck is OwnerExec1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4 result) {
        address signer;
        assembly {
            let m := mload(0x40)
            mstore(0x20, byte(0, calldataload(add(sig.offset, 0x40))))
            calldatacopy(0x40, sig.offset, 0x40)
            mstore(0x00, hash)
            signer := mload(staticcall(gas(), 1, 0x00, 0x80, 0x01, 0x20))
            mstore(0x60, 0)
            mstore(0x40, m)
            result := shl(224, or(0x1626ba7e, sub(0, iszero(eq(signer, address())))))
        }
    }
}
