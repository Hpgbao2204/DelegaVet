// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ENTRY_POINT} from "./Smoke.sol";

// Caller-funded deposits (Def. 1 exception) and the cases that must stay effects.

interface IEntryPointDeposit {
    function depositTo(address account) external payable;
    function withdrawTo(address payable to, uint256 amount) external;
}

/// The MetaMask addDeposit pattern: caller's msg.value deposited for the account. Not an effect.
contract DepositOk {
    function addDeposit() external payable {
        IEntryPointDeposit(ENTRY_POINT).depositTo{value: msg.value}(address(this));
    }
}

/// Constant target that is not an entry point: still an effect.
contract DepositOtherTarget {
    function addDeposit() external payable {
        IEntryPointDeposit(0x000000000000000000000000000000000000dEaD).depositTo{value: msg.value}(address(this));
    }
}

/// Entry point, but withdrawTo moves the account's deposit to the caller: an effect.
contract DepositWithdraw {
    function pull(uint256 amount) external {
        IEntryPointDeposit(ENTRY_POINT).withdrawTo(payable(msg.sender), amount);
    }
}

/// depositTo with a calldata-chosen beneficiary: an effect.
contract DepositToArg {
    function addDeposit(address who) external payable {
        IEntryPointDeposit(ENTRY_POINT).depositTo{value: msg.value}(who);
    }
}

/// Value from the account's balance, not from msg.value: an effect.
contract DepositFromBalance {
    function addDeposit() external payable {
        IEntryPointDeposit(ENTRY_POINT).depositTo{value: address(this).balance}(address(this));
    }
}

/// The deposit is fine externally, but an unguarded relay reaches it in a self frame, where msg.value
/// is paid from the account's balance: an effect.
contract DepositViaSelfCall {
    function addDeposit() external payable {
        IEntryPointDeposit(ENTRY_POINT).depositTo{value: msg.value}(address(this));
    }

    function relay(uint256 amount) external {
        (bool ok,) = address(this).call{value: amount}(abi.encodeCall(this.addDeposit, ()));
        require(ok);
    }
}
