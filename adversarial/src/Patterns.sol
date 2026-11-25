// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation, ENTRY_POINT} from "./Smoke.sol";

// Base variant of patterns P2, P4, P5, P6, P7 with repaired twins (P1, P3 are in Smoke.sol; P8 is a
// storage-residue case whose code is P3InitRepaired). Variants 2..6 of each pattern are generated from
// these by changing compiler settings, inlining, proxies, and code layout.

/// P2 flawed: validation succeeds without checking any signature.
contract P2PermissiveValidationFlawed {
    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external view returns (uint256) {
        require(msg.sender == ENTRY_POINT);
        return 0;
    }

    function execute(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == ENTRY_POINT);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P2 repaired: validation recovers the account's signature over the operation hash.
contract P2PermissiveValidationRepaired {
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256)
        external
        view
        returns (uint256)
    {
        require(msg.sender == ENTRY_POINT);
        (bytes32 r, bytes32 s, uint8 v) = abi.decode(op.signature, (bytes32, bytes32, uint8));
        if (ecrecover(userOpHash, v, r, s) != address(this)) return 1;
        return 0;
    }

    function execute(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == ENTRY_POINT);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P4 flawed: a failed recovery (zero) matches an unset signer slot.
contract P4FailedRecoveryFlawed {
    address signer;
    uint256 nonce;

    function setSigner(address s_) external {
        require(msg.sender == address(this));
        signer = s_;
    }

    function exec(address target, uint256 value, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(address(this), block.chainid, nonce, target, value, data));
        nonce++;
        require(ecrecover(d, v, r, s) == signer);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P4 repaired: the recovered signer must be nonzero.
contract P4FailedRecoveryRepaired {
    address signer;
    uint256 nonce;

    function setSigner(address s_) external {
        require(msg.sender == address(this));
        signer = s_;
    }

    function exec(address target, uint256 value, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(address(this), block.chainid, nonce, target, value, data));
        nonce++;
        address rec = ecrecover(d, v, r, s);
        require(rec != address(0));
        require(rec == signer);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P5 flawed: the owner's signature is not bound to account, chain, or nonce (replayable).
contract P5UnboundSignatureFlawed {
    function exec(address target, uint256 value, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(target, value, data));
        require(ecrecover(d, v, r, s) == address(this));
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P5 repaired: the digest covers the account, the chain, a nonce, and the effect.
contract P5UnboundSignatureRepaired {
    uint256 nonce;

    function exec(address target, uint256 value, bytes calldata data, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 d = keccak256(abi.encode(address(this), block.chainid, nonce, target, value, data));
        nonce++;
        require(ecrecover(d, v, r, s) == address(this));
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P6 flawed: an unguarded write to a slot computed from input can overwrite the owner key.
contract P6ComputedWriteFlawed {
    address owner;

    function setOwner(address o) external {
        require(msg.sender == address(this));
        owner = o;
    }

    function poke(uint256 slot, uint256 value) external {
        assembly {
            sstore(slot, value)
        }
    }

    function exec(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == owner);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P6 repaired: the unguarded write goes to a mapping element keyed by the caller.
contract P6ComputedWriteRepaired {
    address owner;
    mapping(address => uint256) notes;

    function setOwner(address o) external {
        require(msg.sender == address(this));
        owner = o;
    }

    function poke(uint256 value) external {
        notes[msg.sender] = value;
    }

    function exec(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == owner);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}
