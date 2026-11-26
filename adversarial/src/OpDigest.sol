// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation, ENTRY_POINT} from "./Smoke.sol";

// Accounts that sign their own EIP-712 digest of the user operation instead of userOpHash (as MetaMask's
// delegator does). The digest is bound only if it covers ADDRESS, CHAINID, every field except the
// signature, and the entry point unless a single entry point is accepted.

address constant ENTRY_POINT_V08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

abstract contract OpDigestBase {
    bytes32 constant OP_TYPEHASH = keccak256("PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData,address entryPoint)");

    function _domain() internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"), block.chainid, address(this)));
    }

    function _check(bytes32 structHash, bytes calldata sig) internal view returns (uint256) {
        bytes32 d = keccak256(abi.encodePacked(hex"1901", _domain(), structHash));
        (bytes32 r, bytes32 s, uint8 v) = abi.decode(sig, (bytes32, bytes32, uint8));
        return ecrecover(d, v, r, s) == address(this) ? 0 : 1;
    }

    function execute(address target, uint256 value, bytes calldata data) external virtual {
        require(msg.sender == ENTRY_POINT);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// Covers every field and the entry point: bound, allowed.
contract OpDigestFull is OpDigestBase {
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == ENTRY_POINT);
        bytes32 h = keccak256(abi.encode(OP_TYPEHASH, op.sender, op.nonce, keccak256(op.initCode), keccak256(op.callData),
            op.accountGasLimits, op.preVerificationGas, op.gasFees, keccak256(op.paymasterAndData), ENTRY_POINT));
        return _check(h, op.signature);
    }
}

/// Omits gasFees: a bundler can raise the fees the account pays. Not bound: undecided.
contract OpDigestNoGasFees is OpDigestBase {
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == ENTRY_POINT);
        bytes32 h = keccak256(abi.encode(OP_TYPEHASH, op.sender, op.nonce, keccak256(op.initCode), keccak256(op.callData),
            op.accountGasLimits, op.preVerificationGas, keccak256(op.paymasterAndData), ENTRY_POINT));
        return _check(h, op.signature);
    }
}

/// Accepts two entry points and does not sign which one: replay across them. Not bound: undecided.
contract OpDigestTwoEntryPoints is OpDigestBase {
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == ENTRY_POINT || msg.sender == ENTRY_POINT_V08);
        bytes32 h = keccak256(abi.encode(OP_TYPEHASH, op.sender, op.nonce, keccak256(op.initCode), keccak256(op.callData),
            op.accountGasLimits, op.preVerificationGas, op.gasFees, keccak256(op.paymasterAndData)));
        return _check(h, op.signature);
    }

    function execute(address target, uint256 value, bytes calldata data) external override {
        require(msg.sender == ENTRY_POINT || msg.sender == ENTRY_POINT_V08);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}
