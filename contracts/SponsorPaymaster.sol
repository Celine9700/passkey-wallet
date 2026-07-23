// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {BasePaymaster} from "@account-abstraction/contracts/core/BasePaymaster.sol";
import {_packValidationData} from "@account-abstraction/contracts/core/Helpers.sol";
import {UserOperationLib} from "@account-abstraction/contracts/core/UserOperationLib.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @notice Pays gas for operations that carry an unexpired quote from `quoteSigner`.
/// paymasterData = validUntil (6 bytes) || signature (65 bytes)
contract SponsorPaymaster is BasePaymaster {
    address public immutable quoteSigner;

    constructor(IEntryPoint entryPoint_, address quoteSigner_) BasePaymaster(entryPoint_) {
        quoteSigner = quoteSigner_;
    }

    /// @notice Covers every field of the operation except the user's signature and this quote's signature.
    function quoteHash(PackedUserOperation calldata op, uint48 validUntil) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    block.chainid,
                    address(this),
                    op.sender,
                    op.nonce,
                    keccak256(op.initCode),
                    keccak256(op.callData),
                    op.accountGasLimits,
                    op.preVerificationGas,
                    op.gasFees,
                    // the two paymaster gas limits
                    bytes32(op.paymasterAndData[UserOperationLib.PAYMASTER_VALIDATION_GAS_OFFSET:UserOperationLib.PAYMASTER_DATA_OFFSET]),
                    validUntil
                )
            );
    }

    function _validatePaymasterUserOp(
        PackedUserOperation calldata op,
        bytes32,
        uint256
    ) internal view override returns (bytes memory, uint256) {
        bytes calldata data = op.paymasterAndData[UserOperationLib.PAYMASTER_DATA_OFFSET:];
        if (data.length != 71) return ("", _packValidationData(true, 0, 0));
        uint48 validUntil = uint48(bytes6(data[:6]));
        (address recovered, , ) = ECDSA.tryRecover(
            MessageHashUtils.toEthSignedMessageHash(quoteHash(op, validUntil)),
            data[6:]
        );
        // Reject zero because EntryPoint treats it as a quote that never expires.
        bool failed = validUntil == 0 || recovered != quoteSigner;
        return ("", _packValidationData(failed, validUntil, 0));
    }
}
