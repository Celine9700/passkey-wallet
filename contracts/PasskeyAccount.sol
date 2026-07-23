// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Account} from "@openzeppelin/contracts/account/Account.sol";
import {ERC4337Utils} from "@openzeppelin/contracts/account/utils/draft-ERC4337Utils.sol";
import {IEntryPoint, PackedUserOperation} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

/// @title Passkey account with a daily cap, scoped sessions and delayed recovery.
/// @notice OpenZeppelin handles ERC-4337 and verifies signatures. This contract sets the spending and recovery rules.
///
/// The account has no generic `execute`, batch calls, `approve`, ERC-1271 `isValidSignature` or upgrade path.
/// Every token transfer goes through `_spend`, so the same cap applies to all of them.
///
/// EntryPoint validates the whole bundle before it runs the first call. An earlier call can revoke
/// a session or replace the owner, so we recheck the rules at execution. Owner and recovery calls
/// carry the owner's `epoch`. Session calls carry the session ID.
contract PasskeyAccount is Account, Initializable {
    using SafeERC20 for IERC20;

    struct PublicKey {
        bytes32 x;
        bytes32 y;
    }

    struct Session {
        PublicKey key;
        address recipient;
        bytes4 action;
        uint48 validUntil; // 0 means this session ID has never been granted
        uint32 epoch;
        uint64 chainId;
        bool revoked;
        uint128 budget;
        uint128 spent;
    }

    struct Recovery {
        PublicKey newOwner;
        uint48 readyAt; // 0 means no recovery is pending
    }

    uint256 public constant RECOVERY_DELAY = 24 hours;
    uint256 public constant MAX_SESSION_LIFETIME = 30 days;

    IEntryPoint private immutable _entryPoint;
    /// @notice The only token this account can spend. Every other token has a cap of zero.
    IERC20 public immutable token;
    uint256 public immutable dailyLimit;

    PublicKey public owner;
    PublicKey public backup;
    Recovery public recovery;
    /// @notice Replacing the owner increments this value and invalidates existing sessions and signed owner calls.
    uint32 public epoch;
    /// @notice Each recovery or backup change increments this nonce to invalidate old recovery signatures.
    uint32 public recoveryNonce;
    mapping(uint256 utcDay => uint256 amount) public spentOn;
    mapping(bytes32 id => Session) public sessions;

    event Paid(address indexed token, address indexed to, uint256 amount, uint256 remainingToday);
    event SessionGranted(bytes32 indexed id, address indexed recipient, uint256 budget, uint48 validUntil);
    event SessionRevoked(bytes32 indexed id);
    event BackupSet(bytes32 x, bytes32 y);
    event RecoveryStarted(uint32 indexed recoveryNonce, bytes32 newX, bytes32 newY, uint48 readyAt);
    event RecoveryCancelled(uint32 indexed recoveryNonce);
    event OwnerReplaced(uint32 indexed epoch, bytes32 x, bytes32 y);

    error InvalidKey();
    error StaleEpoch(uint32 current);
    error StaleRecovery(uint32 current);
    error UnsupportedToken(address token);
    error InvalidPayment();
    error DailyLimitExceeded(uint256 requested, uint256 remaining);
    error InvalidSessionTerms();
    error SessionUsed(bytes32 id);
    error SessionInactive(bytes32 id);
    error SessionExpired(bytes32 id);
    error SessionScope(bytes32 id);
    error SessionBudgetExceeded(uint256 requested, uint256 remaining);
    error BackupProofInvalid();
    error NoRecovery();
    error RecoveryNotReady(uint48 readyAt);

    /// @dev Owner and recovery calls name the epoch they were signed for.
    modifier authorized(uint32 epoch_) {
        _checkEntryPoint();
        if (epoch_ != epoch) revert StaleEpoch(epoch);
        _;
    }

    constructor(IEntryPoint entryPoint_, IERC20 token_, uint256 dailyLimit_) {
        _entryPoint = entryPoint_;
        token = token_;
        dailyLimit = dailyLimit_;
        _disableInitializers();
    }

    /// @dev The factory initializes the clone in the same transaction that creates it.
    function initialize(bytes32 x, bytes32 y) external initializer {
        if (!P256.isValidPublicKey(x, y)) revert InvalidKey();
        owner = PublicKey(x, y);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    // Views

    function remainingToday() public view returns (uint256) {
        return dailyLimit - spentOn[block.timestamp / 1 days];
    }

    /// @notice A key can be granted once. Revoking it is final.
    function sessionId(bytes32 x, bytes32 y) public pure returns (bytes32) {
        return keccak256(abi.encode(x, y));
    }

    /// @notice The new backup signs this challenge to prove it controls the key for this account and chain.
    function backupChallenge(bytes32 x, bytes32 y) public view returns (bytes32) {
        return keccak256(abi.encode("PasskeyAccount.setBackup", block.chainid, address(this), epoch, recoveryNonce, x, y));
    }

    // Owner calls

    function pay(uint32 epoch_, address token_, address to, uint256 amount) external authorized(epoch_) {
        _spend(token_, to, amount);
    }

    function grantSession(
        uint32 epoch_,
        bytes32 x,
        bytes32 y,
        bytes4 action,
        uint64 chainId,
        address recipient,
        uint48 validUntil,
        uint128 budget
    ) external authorized(epoch_) {
        if (!P256.isValidPublicKey(x, y)) revert InvalidKey();
        if (
            action != this.sessionPay.selector ||
            chainId != block.chainid ||
            recipient == address(0) ||
            budget == 0 ||
            validUntil <= block.timestamp ||
            validUntil > block.timestamp + MAX_SESSION_LIFETIME
        ) revert InvalidSessionTerms();
        bytes32 id = sessionId(x, y);
        if (sessions[id].validUntil != 0) revert SessionUsed(id);
        sessions[id] = Session(PublicKey(x, y), recipient, action, validUntil, epoch, chainId, false, budget, 0);
        emit SessionGranted(id, recipient, budget, validUntil);
    }

    function revokeSession(uint32 epoch_, bytes32 id) external authorized(epoch_) {
        Session storage s = sessions[id];
        if (s.validUntil == 0) revert SessionInactive(id);
        s.revoked = true;
        emit SessionRevoked(id);
    }

    /// @notice Set or replace the backup. The owner approves the change and the new backup proves it can sign.
    function setBackup(uint32 epoch_, bytes32 x, bytes32 y, bytes calldata proof) external authorized(epoch_) {
        PublicKey memory key = PublicKey(x, y);
        if (!P256.isValidPublicKey(x, y) || x == owner.x) revert InvalidKey();
        if (!_verify(key, backupChallenge(x, y), proof)) revert BackupProofInvalid();
        backup = key;
        delete recovery;
        ++recoveryNonce;
        emit BackupSet(x, y);
    }

    function cancelRecovery(uint32 epoch_) external authorized(epoch_) {
        if (recovery.readyAt == 0) revert NoRecovery();
        emit RecoveryCancelled(recoveryNonce);
        delete recovery;
        ++recoveryNonce;
    }

    // Backup and recovery

    function startRecovery(uint32 epoch_, uint32 recoveryNonce_, bytes32 x, bytes32 y) external authorized(epoch_) {
        if (recoveryNonce_ != recoveryNonce) revert StaleRecovery(recoveryNonce);
        // Same x is the same key or its negation, which has the same private key up to sign.
        if (!P256.isValidPublicKey(x, y) || x == owner.x || x == backup.x) revert InvalidKey();
        uint48 readyAt = uint48(block.timestamp + RECOVERY_DELAY);
        recovery = Recovery(PublicKey(x, y), readyAt);
        emit RecoveryStarted(++recoveryNonce, x, y, readyAt);
    }

    function finalizeRecovery(uint32 epoch_, uint32 recoveryNonce_) external authorized(epoch_) {
        if (recoveryNonce_ != recoveryNonce) revert StaleRecovery(recoveryNonce);
        Recovery memory r = recovery;
        if (r.readyAt == 0) revert NoRecovery();
        if (block.timestamp < r.readyAt) revert RecoveryNotReady(r.readyAt);
        owner = r.newOwner;
        delete recovery;
        ++recoveryNonce;
        emit OwnerReplaced(++epoch, r.newOwner.x, r.newOwner.y);
    }

    // Session payments

    function sessionPay(bytes32 id, address token_, address to, uint256 amount) external onlyEntryPoint {
        Session storage s = sessions[id];
        if (s.validUntil == 0 || s.revoked || s.epoch != epoch) revert SessionInactive(id);
        if (block.timestamp > s.validUntil) revert SessionExpired(id);
        if (s.action != msg.sig || s.chainId != block.chainid || s.recipient != to) revert SessionScope(id);
        uint256 left = s.budget - s.spent;
        if (amount > left) revert SessionBudgetExceeded(amount, left);
        s.spent += uint128(amount); // amount <= left <= type(uint128).max
        _spend(token_, to, amount);
    }

    // Internal checks

    /// @dev All token transfers go through here. A failed transfer rolls back the allowance change too.
    function _spend(address token_, address to, uint256 amount) private {
        if (token_ != address(token)) revert UnsupportedToken(token_);
        if (amount == 0 || to == address(0) || to == address(this) || to == token_) revert InvalidPayment();
        uint256 remaining = remainingToday();
        if (amount > remaining) revert DailyLimitExceeded(amount, remaining);
        spentOn[block.timestamp / 1 days] += amount;
        emit Paid(token_, to, amount, remaining - amount);
        token.safeTransfer(to, amount);
    }

    /// @dev The selector determines which credential must sign. Reject any unlisted selector.
    function _validateUserOp(
        PackedUserOperation calldata op,
        bytes32 hash,
        bytes calldata signature
    ) internal override returns (uint256) {
        if (op.callData.length < 36) return ERC4337Utils.SIG_VALIDATION_FAILED;
        bytes4 selector = bytes4(op.callData[:4]);

        if (
            selector == this.pay.selector ||
            selector == this.grantSession.selector ||
            selector == this.revokeSession.selector ||
            selector == this.setBackup.selector ||
            selector == this.cancelRecovery.selector
        ) return super._validateUserOp(op, hash, signature);

        // Only the owner can pay gas from the account's ether. Session and backup calls need a sponsor.
        if (op.paymasterAndData.length == 0) return ERC4337Utils.SIG_VALIDATION_FAILED;

        if (selector == this.startRecovery.selector || selector == this.finalizeRecovery.selector) {
            return
                _verify(backup, hash, signature)
                    ? ERC4337Utils.SIG_VALIDATION_SUCCESS
                    : ERC4337Utils.SIG_VALIDATION_FAILED;
        }
        if (selector == this.sessionPay.selector && signature.length == 64) {
            Session storage s = sessions[bytes32(op.callData[4:36])];
            bool ok = s.validUntil != 0 &&
                !s.revoked &&
                s.epoch == epoch &&
                // Match the SDK's WebCrypto call, which hashes the challenge with SHA-256 before signing.
                P256.verify(
                    sha256(abi.encodePacked(hash)),
                    bytes32(signature[:32]),
                    bytes32(signature[32:]),
                    s.key.x,
                    s.key.y
                );
            return ERC4337Utils.packValidationData(ok, 0, s.validUntil);
        }
        return ERC4337Utils.SIG_VALIDATION_FAILED;
    }

    function _rawSignatureValidation(bytes32 hash, bytes calldata signature) internal view override returns (bool) {
        return _verify(owner, hash, signature);
    }

    /// @dev Checks type, challenge, user presence, user verification and the P-256 signature.
    /// The browser and status service check the origin and relying party ID off chain.
    function _verify(PublicKey memory key, bytes32 challenge, bytes calldata signature) private view returns (bool) {
        (bool decoded, WebAuthn.WebAuthnAuth calldata auth) = WebAuthn.tryDecodeAuth(signature);
        return decoded && WebAuthn.verify(abi.encodePacked(challenge), auth, key.x, key.y);
    }
}
