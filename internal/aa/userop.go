// Package aa implements the ERC-4337 v0.8 operations shared by the service, local bundler and tests.
package aa

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"

	"passkeywallet/contracts"
)

// UserOp is the unpacked JSON-RPC form of a user operation (ERC-7769, EntryPoint v0.7 and later).
type UserOp struct {
	Sender                        common.Address  `json:"sender"`
	Nonce                         *hexutil.Big    `json:"nonce"`
	Factory                       *common.Address `json:"factory,omitempty"`
	FactoryData                   hexutil.Bytes   `json:"factoryData,omitempty"`
	CallData                      hexutil.Bytes   `json:"callData"`
	CallGasLimit                  hexutil.Uint64  `json:"callGasLimit"`
	VerificationGasLimit          hexutil.Uint64  `json:"verificationGasLimit"`
	PreVerificationGas            hexutil.Uint64  `json:"preVerificationGas"`
	MaxFeePerGas                  *hexutil.Big    `json:"maxFeePerGas"`
	MaxPriorityFeePerGas          *hexutil.Big    `json:"maxPriorityFeePerGas"`
	Paymaster                     *common.Address `json:"paymaster,omitempty"`
	PaymasterVerificationGasLimit hexutil.Uint64  `json:"paymasterVerificationGasLimit,omitempty"`
	PaymasterPostOpGasLimit       hexutil.Uint64  `json:"paymasterPostOpGasLimit,omitempty"`
	PaymasterData                 hexutil.Bytes   `json:"paymasterData,omitempty"`
	Signature                     hexutil.Bytes   `json:"signature,omitempty"`
}

// Packed is the on-chain form. Field names match the ABI tuple.
type Packed struct {
	Sender             common.Address
	Nonce              *big.Int
	InitCode           []byte
	CallData           []byte
	AccountGasLimits   [32]byte
	PreVerificationGas *big.Int
	GasFees            [32]byte
	PaymasterAndData   []byte
	Signature          []byte
}

// Validate rejects untrusted RPC values that would change or overflow during packing.
func (o *UserOp) Validate() error {
	if o.Nonce == nil || o.MaxFeePerGas == nil || o.MaxPriorityFeePerGas == nil {
		return fmt.Errorf("nonce, maxFeePerGas and maxPriorityFeePerGas are required")
	}
	if o.Nonce.ToInt().BitLen() > 256 || o.MaxFeePerGas.ToInt().BitLen() > 128 || o.MaxPriorityFeePerGas.ToInt().BitLen() > 128 {
		return fmt.Errorf("numeric field out of range")
	}
	return nil
}

func pack128(hi, lo *big.Int) (out [32]byte) {
	hi.FillBytes(out[:16])
	lo.FillBytes(out[16:])
	return out
}

func u64(v hexutil.Uint64) *big.Int { return new(big.Int).SetUint64(uint64(v)) }

func (o *UserOp) Pack() Packed {
	p := Packed{
		Sender: o.Sender, Nonce: o.Nonce.ToInt(), CallData: o.CallData, Signature: o.Signature,
		InitCode: []byte{}, PaymasterAndData: []byte{},
		AccountGasLimits:   pack128(u64(o.VerificationGasLimit), u64(o.CallGasLimit)),
		PreVerificationGas: u64(o.PreVerificationGas),
		GasFees:            pack128(o.MaxPriorityFeePerGas.ToInt(), o.MaxFeePerGas.ToInt()),
	}
	if o.Factory != nil {
		p.InitCode = append(o.Factory.Bytes(), o.FactoryData...)
	}
	if o.Paymaster != nil {
		limits := pack128(u64(o.PaymasterVerificationGasLimit), u64(o.PaymasterPostOpGasLimit))
		p.PaymasterAndData = append(append(o.Paymaster.Bytes(), limits[:]...), o.PaymasterData...)
	}
	if p.CallData == nil {
		p.CallData = []byte{}
	}
	if p.Signature == nil {
		p.Signature = []byte{}
	}
	return p
}

// MaxCost returns the most the payer could owe, in wei.
func (o *UserOp) MaxCost() *big.Int {
	gas := new(big.Int)
	for _, g := range []hexutil.Uint64{o.CallGasLimit, o.VerificationGasLimit, o.PreVerificationGas, o.PaymasterVerificationGasLimit, o.PaymasterPostOpGasLimit} {
		gas.Add(gas, u64(g))
	}
	return gas.Mul(gas, o.MaxFeePerGas.ToInt())
}

var packedTypeHash = crypto.Keccak256([]byte("PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"))

func word(v *big.Int) []byte { return math.U256Bytes(new(big.Int).Set(v)) }

// Hash is EntryPoint.getUserOpHash for v0.8. It binds the operation to the chain and the EntryPoint.
func (o *UserOp) Hash(entryPoint common.Address, chainID *big.Int) common.Hash {
	p := o.Pack()
	domain := crypto.Keccak256(
		crypto.Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
		crypto.Keccak256([]byte("ERC4337")), crypto.Keccak256([]byte("1")),
		word(chainID), common.LeftPadBytes(entryPoint.Bytes(), 32),
	)
	body := crypto.Keccak256(
		packedTypeHash, common.LeftPadBytes(p.Sender.Bytes(), 32), word(p.Nonce),
		crypto.Keccak256(p.InitCode), crypto.Keccak256(p.CallData),
		p.AccountGasLimits[:], word(p.PreVerificationGas), p.GasFees[:], crypto.Keccak256(p.PaymasterAndData),
	)
	return crypto.Keccak256Hash([]byte{0x19, 0x01}, domain, body)
}

// SignSponsorship fills PaymasterData with an expiring quote, matching SponsorPaymaster.quoteHash.
func (o *UserOp) SignSponsorship(key *ecdsa.PrivateKey, chainID *big.Int, validUntil uint64) error {
	if o.Paymaster == nil {
		return fmt.Errorf("paymaster not set")
	}
	expiry := new(big.Int).SetUint64(validUntil)
	limits := pack128(u64(o.PaymasterVerificationGasLimit), u64(o.PaymasterPostOpGasLimit))
	p := o.Pack()
	h := crypto.Keccak256(
		word(chainID), common.LeftPadBytes(o.Paymaster.Bytes(), 32), common.LeftPadBytes(p.Sender.Bytes(), 32), word(p.Nonce),
		crypto.Keccak256(p.InitCode), crypto.Keccak256(p.CallData), p.AccountGasLimits[:],
		word(p.PreVerificationGas), p.GasFees[:], limits[:], word(expiry),
	)
	sig, err := crypto.Sign(crypto.Keccak256([]byte("\x19Ethereum Signed Message:\n32"), h), key)
	if err != nil {
		return err
	}
	sig[64] += 27
	o.PaymasterData = append(expiry.FillBytes(make([]byte, 6)), sig...)
	return nil
}

func mustType(t string) abi.Type {
	ty, err := abi.NewType(t, "", nil)
	if err != nil {
		panic(err)
	}
	return ty
}

var assertionArgs = abi.Arguments{
	{Type: mustType("bytes32")}, {Type: mustType("bytes32")}, {Type: mustType("uint256")},
	{Type: mustType("uint256")}, {Type: mustType("bytes")}, {Type: mustType("string")},
}

// EncodeAssertion packs OpenZeppelin's WebAuthnAuth struct using the contract ABI.
func EncodeAssertion(r, s *big.Int, challengeIndex, typeIndex int, authData, clientData []byte) ([]byte, error) {
	var rb, sb [32]byte
	r.FillBytes(rb[:])
	s.FillBytes(sb[:])
	return assertionArgs.Pack(rb, sb, big.NewInt(int64(challengeIndex)), big.NewInt(int64(typeIndex)), authData, string(clientData))
}

// DecodeAssertion unpacks the assertion so the service can check the origin and relying party.
func DecodeAssertion(b []byte) (r, s *big.Int, authData, clientData []byte, err error) {
	v, err := assertionArgs.Unpack(b)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("decode assertion: %w", err)
	}
	rb, sb := v[0].([32]byte), v[1].([32]byte)
	return new(big.Int).SetBytes(rb[:]), new(big.Int).SetBytes(sb[:]), v[4].([]byte), []byte(v[5].(string)), nil
}

// RevertReason decodes a custom error or Error(string) from any of the project's contracts.
func RevertReason(data []byte) string {
	if len(data) < 4 {
		return "reverted without a reason"
	}
	if s, err := abi.UnpackRevert(data); err == nil {
		return s
	}
	var id [4]byte
	copy(id[:], data)
	for _, a := range []contracts.Artifact{contracts.Account, contracts.Token, contracts.Paymaster, contracts.EntryPoint, contracts.Factory} {
		if e, err := a.ABI.ErrorByID(id); err == nil {
			args, err := e.Inputs.Unpack(data[4:])
			if err != nil {
				return e.Name
			}
			s := e.Name + "("
			for i, v := range args {
				if i > 0 {
					s += ", "
				}
				if b, ok := v.([]byte); ok {
					s += RevertReason(b)
				} else {
					s += fmt.Sprint(v)
				}
			}
			return s + ")"
		}
	}
	return hexutil.Encode(data)
}

var backupArgs = abi.Arguments{
	{Type: mustType("string")}, {Type: mustType("uint256")}, {Type: mustType("address")},
	{Type: mustType("uint32")}, {Type: mustType("uint32")}, {Type: mustType("bytes32")}, {Type: mustType("bytes32")},
}

// BackupChallenge is PasskeyAccount.backupChallenge, computed before the account is deployed.
func BackupChallenge(chainID *big.Int, account common.Address, epoch, recoveryNonce uint32, x, y common.Hash) (common.Hash, error) {
	b, err := backupArgs.Pack("PasskeyAccount.setBackup", chainID, account, epoch, recoveryNonce, x, y)
	return crypto.Keccak256Hash(b), err
}
