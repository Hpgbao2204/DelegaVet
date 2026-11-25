// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// P7: a delegate call to a constant library. The library's code runs in the account; the flaw is a
// path from an unguarded function of the delegate into the library's transfer.

library SendLib {
    function sendAll(address to) external {
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

/// P7 flawed: anyone reaches the library's transfer.
contract P7LibraryPathFlawed {
    function sweepTo(address to) external {
        SendLib.sendAll(to);
    }
}

/// P7 repaired: only the account reaches it.
contract P7LibraryPathRepaired {
    function sweepTo(address to) external {
        require(msg.sender == address(this));
        SendLib.sendAll(to);
    }
}
