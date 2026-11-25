// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// End-to-end smoke delegates for the decompiler adapter: the two running examples of the paper and
// patterns P1 and P3 with their repaired twins. The full suite (8 patterns x 6 variants) builds on these.

address constant SINK = 0x000000000000000000000000000000000000bEEF;
address constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

/// P1 flawed: an unguarded self-call relays any caller into the self frame.
contract P1RelayFlawed {
    function ping(bytes calldata data) external {
        (bool ok,) = address(this).call(data);
        require(ok);
    }

    function sweep() external {
        require(msg.sender == address(this));
        payable(SINK).transfer(address(this).balance);
    }
}

/// P1 repaired: the relay itself is owner-only.
contract P1RelayRepaired {
    function ping(bytes calldata data) external {
        require(msg.sender == address(this));
        (bool ok,) = address(this).call(data);
        require(ok);
    }

    function sweep() external {
        require(msg.sender == address(this));
        payable(SINK).transfer(address(this).balance);
    }
}

/// P3 flawed: anyone can install the key that guards execution.
contract P3InitFlawed {
    address owner;

    function init(address o) external {
        owner = o;
    }

    function exec(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == owner);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// P3 repaired: only the account itself installs the key.
contract P3InitRepaired {
    address owner;

    function init(address o) external {
        require(msg.sender == address(this));
        owner = o;
    }

    function exec(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == owner);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// Running example B: validation recovers the account's signature over the operation hash.
contract ExampleBWallet {
    address sessionKey;

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256)
        external
        returns (uint256)
    {
        require(msg.sender == ENTRY_POINT);
        (bytes32 r, bytes32 s, uint8 v) = abi.decode(op.signature, (bytes32, bytes32, uint8));
        address signer = ecrecover(userOpHash, v, r, s);
        if (signer != address(this)) return 1;
        return 0;
    }

    function execute(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == ENTRY_POINT);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }

    function setKey(address k) external {
        require(msg.sender == address(this));
        sessionKey = k;
    }

    function execKey(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == sessionKey);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }
}

/// Running example A: a sweeper whose transfers look guarded.
contract ExampleASweeper {
    address s0;

    function init(address o) external {
        s0 = o;
    }

    function exec(address target, uint256 value, bytes calldata data) external {
        require(msg.sender == s0);
        (bool ok,) = target.call{value: value}(data);
        require(ok);
    }

    function sweep() external {
        require(msg.sender == address(this));
        payable(SINK).transfer(address(this).balance);
    }

    function ping(bytes calldata data) external {
        (bool ok,) = address(this).call(data);
        require(ok);
    }
}
