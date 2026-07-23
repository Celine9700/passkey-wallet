// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {PasskeyAccount} from "./PasskeyAccount.sol";

interface ISenderCreatorSource {
    function senderCreator() external view returns (address);
}

/// @notice Creates one account per owner key and salt. The address commits to both.
contract PasskeyAccountFactory {
    PasskeyAccount public immutable implementation;
    address private immutable _senderCreator;

    error OnlySenderCreator();

    constructor(PasskeyAccount implementation_) {
        implementation = implementation_;
        _senderCreator = ISenderCreatorSource(address(implementation_.entryPoint())).senderCreator();
    }

    /// @dev Restrict deployment so another caller can't create the account first and cause an AA10 error.
    function createAccount(bytes32 x, bytes32 y, uint256 salt) external returns (address account) {
        if (msg.sender != _senderCreator) revert OnlySenderCreator();
        account = Clones.cloneDeterministic(address(implementation), _salt(x, y, salt));
        PasskeyAccount(payable(account)).initialize(x, y);
    }

    function getAddress(bytes32 x, bytes32 y, uint256 salt) external view returns (address) {
        return Clones.predictDeterministicAddress(address(implementation), _salt(x, y, salt));
    }

    function _salt(bytes32 x, bytes32 y, uint256 salt) private pure returns (bytes32) {
        return keccak256(abi.encode(x, y, salt));
    }
}
