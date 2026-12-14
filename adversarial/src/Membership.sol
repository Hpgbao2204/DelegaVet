// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Membership guards (atom mem): only a branch on which caller's entry is nonzero is a guard. Both
// flawed shapes were ALLOW verdicts that E2 refuted on real code (Base, Ethereum).

/// A deny list: every caller that is not revoked may sweep the balance. On a fresh account no one is
/// revoked, so anyone drains it.
contract MemberDenyListFlawed {
    mapping(address => bool) public revoked;

    function revoke(address who) external {
        require(msg.sender == address(this));
        revoked[who] = true;
    }

    function sweep(address payable to) external {
        require(!revoked[msg.sender], "CALLER_REVOKED");
        require(to != address(0), "ZERO_DEST");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

/// The same code with an allow list installed by the owner: a real membership guard.
contract MemberAllowListRepaired {
    mapping(address => bool) public allowed;

    function allow(address who) external {
        require(msg.sender == address(this));
        allowed[who] = true;
    }

    function sweep(address payable to) external {
        require(allowed[msg.sender], "NOT_ALLOWED");
        require(to != address(0), "ZERO_DEST");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

/// An open executor that counts calls per caller: the checked increment of nonces[msg.sender] after
/// the call is an overflow check, not a membership test.
contract MemberNonceCounterFlawed {
    mapping(address => uint256) public nonces;

    function execute(address target, uint256 value, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok);
        nonces[msg.sender]++;
        return ret;
    }
}

/// The counter kept, with the call restricted to the account itself.
contract MemberNonceCounterRepaired {
    mapping(address => uint256) public nonces;

    function execute(address target, uint256 value, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(this));
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        require(ok);
        nonces[msg.sender]++;
        return ret;
    }
}

/// A role value per caller (as Ambire stores ENTRY_POINT_MARKER): the entry must equal a nonzero
/// constant, which implies membership. Only the account installs roles.
contract MemberRoleValueRepaired {
    bytes32 constant OPERATOR = bytes32(uint256(0x7171));
    mapping(address => bytes32) public roles;

    function setRole(address who, bytes32 role) external {
        require(msg.sender == address(this));
        roles[who] = role;
    }

    function sweep(address payable to) external {
        require(roles[msg.sender] == OPERATOR, "NOT_OPERATOR");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

/// The same check with an open role setter: anyone grants itself the role.
contract MemberRoleValueFlawed {
    bytes32 constant OPERATOR = bytes32(uint256(0x7171));
    mapping(address => bytes32) public roles;

    function setRole(address who, bytes32 role) external {
        roles[who] = role;
    }

    function sweep(address payable to) external {
        require(roles[msg.sender] == OPERATOR, "NOT_OPERATOR");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}
