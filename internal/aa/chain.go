package aa

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient/simulated"

	"passkeywallet/contracts"
)

// Create2Deployer is the well-known deterministic deployment proxy present on public networks.
var (
	Create2Deployer = common.HexToAddress("0x4e59b44847b379578588920cA78FbF26c0B4956C")
	create2Code     = common.FromHex("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3")
	// EntryPointSalt and the published v0.8.0 bytecode give the local EntryPoint
	// the same address and code it has on public networks.
	EntryPointSalt = common.HexToHash("0x0a59dbff790c23c976a548690c27297883cc66b4c67024f9117b0238995e35e9")
	EntryPointV08  = common.HexToAddress("0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108")
)

const DailyLimit = 20_000_000 // 20.00 TEST6

// Profile pins everything a client must agree on before it signs. The SDK compiles it in.
type Profile struct {
	Name              string                    `json:"name"`
	Kind              string                    `json:"kind"` // "simulated" or "testnet"
	ChainID           uint64                    `json:"chainId"`
	EntryPoint        common.Address            `json:"entryPoint"`
	EntryPointVersion string                    `json:"entryPointVersion"`
	Factory           common.Address            `json:"factory"`
	Implementation    common.Address            `json:"implementation"`
	Paymaster         common.Address            `json:"paymaster"`
	Token             TokenInfo                 `json:"token"`
	DailyLimit        string                    `json:"dailyLimitBaseUnits"`
	Recipients        map[string]common.Address `json:"recipients"`
	Confirmations     uint64                    `json:"confirmations"`
	FromBlock         uint64                    `json:"fromBlock"`
	RpID              string                    `json:"rpId"`
	Origins           []string                  `json:"origins"`
	Clock             string                    `json:"clock"`
}

type TokenInfo struct {
	Symbol   string         `json:"symbol"`
	Address  common.Address `json:"address"`
	Decimals int            `json:"decimals"`
}

func LoadProfile(path string) (Profile, error) {
	var p Profile
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("profile %s: %w", path, err)
	}
	return p, nil
}

func (p Profile) Chain() *big.Int { return new(big.Int).SetUint64(p.ChainID) }

// Sender submits transactions with one key. Set Mine for chains that need manual block production.
type Sender struct {
	Client simulated.Client
	Key    *ecdsa.PrivateKey
	Mine   func()
}

func (s Sender) Address() common.Address { return crypto.PubkeyToAddress(s.Key.PublicKey) }

// Send signs and submits a transaction. Pass zero for gas to request an estimate.
func (s Sender) Send(ctx context.Context, to *common.Address, value *big.Int, data []byte, gas uint64) (*types.Transaction, error) {
	nonce, err := s.Client.PendingNonceAt(ctx, s.Address())
	if err != nil {
		return nil, err
	}
	head, err := s.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	tip, err := s.Client.SuggestGasTipCap(ctx)
	if err != nil {
		return nil, err
	}
	id, err := s.Client.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	feeCap := new(big.Int).Add(tip, new(big.Int).Mul(head.BaseFee, big.NewInt(2)))
	if gas == 0 {
		if gas, err = s.Client.EstimateGas(ctx, ethereum.CallMsg{From: s.Address(), To: to, Value: value, Data: data}); err != nil {
			return nil, fmt.Errorf("estimate gas: %w", err)
		}
	}
	tx, err := types.SignNewTx(s.Key, types.LatestSignerForChainID(id), &types.DynamicFeeTx{
		ChainID: id, Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: gas, To: to, Value: value, Data: data,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Client.SendTransaction(ctx, tx); err != nil {
		return nil, err
	}
	if s.Mine != nil {
		s.Mine()
	}
	return tx, nil
}

// Do sends and waits for a successful receipt.
func (s Sender) Do(ctx context.Context, to *common.Address, value *big.Int, data []byte) (*types.Receipt, error) {
	tx, err := s.Send(ctx, to, value, data, 0)
	if err != nil {
		return nil, err
	}
	for {
		r, err := s.Client.TransactionReceipt(ctx, tx.Hash())
		if err == nil {
			if r.Status != types.ReceiptStatusSuccessful {
				return r, fmt.Errorf("transaction %s reverted", tx.Hash())
			}
			return r, nil
		}
		if !errors.Is(err, ethereum.NotFound) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (s Sender) create(ctx context.Context, a contracts.Artifact, args ...any) (common.Address, error) {
	in, err := a.ABI.Pack("", args...)
	if err != nil {
		return common.Address{}, err
	}
	r, err := s.Do(ctx, nil, nil, append(append([]byte{}, a.Bytecode...), in...))
	if err != nil {
		return common.Address{}, err
	}
	return r.ContractAddress, nil
}

// Deploy installs the contracts and funds the paymaster. It returns the addresses a profile needs.
func Deploy(ctx context.Context, s Sender, quoteSigner common.Address, sponsorDeposit *big.Int) (Profile, error) {
	fail := func(what string, err error) (Profile, error) {
		return Profile{}, fmt.Errorf("deploy %s: %w", what, err)
	}
	id, err := s.Client.ChainID(ctx)
	if err != nil {
		return fail("chain id", err)
	}
	from, err := s.Client.BlockNumber(ctx)
	if err != nil {
		return fail("block number", err)
	}
	code, err := s.Client.CodeAt(ctx, EntryPointV08, nil)
	if err != nil {
		return fail("entry point lookup", err)
	}
	if len(code) == 0 {
		if _, err := s.Do(ctx, &Create2Deployer, nil, append(EntryPointSalt.Bytes(), contracts.EntryPoint.Bytecode...)); err != nil {
			return fail("entry point", err)
		}
	}
	token, err := s.create(ctx, contracts.Token)
	if err != nil {
		return fail("token", err)
	}
	impl, err := s.create(ctx, contracts.Account, EntryPointV08, token, big.NewInt(DailyLimit))
	if err != nil {
		return fail("account", err)
	}
	factory, err := s.create(ctx, contracts.Factory, impl)
	if err != nil {
		return fail("factory", err)
	}
	paymaster, err := s.create(ctx, contracts.Paymaster, EntryPointV08, quoteSigner)
	if err != nil {
		return fail("paymaster", err)
	}
	deposit, err := contracts.Paymaster.ABI.Pack("deposit")
	if err != nil {
		return fail("deposit", err)
	}
	if _, err := s.Do(ctx, &paymaster, sponsorDeposit, deposit); err != nil {
		return fail("sponsor deposit", err)
	}
	return Profile{
		ChainID: id.Uint64(), EntryPoint: EntryPointV08, EntryPointVersion: "0.8.0", Factory: factory, Implementation: impl,
		Paymaster: paymaster, Token: TokenInfo{"TEST6", token, 6}, DailyLimit: fmt.Sprint(DailyLimit), FromBlock: from,
	}, nil
}

// Read calls a view function at the latest block and returns its decoded outputs.
func Read(ctx context.Context, c bind.ContractCaller, a abi.ABI, to common.Address, method string, args ...any) ([]any, error) {
	return ReadAt(ctx, c, nil, a, to, method, args...)
}

// ReadAt calls a view at a specific block so several reads can share the same state.
func ReadAt(ctx context.Context, c bind.ContractCaller, block *big.Int, a abi.ABI, to common.Address, method string, args ...any) ([]any, error) {
	in, err := a.Pack(method, args...)
	if err != nil {
		return nil, err
	}
	out, err := c.CallContract(ctx, ethereum.CallMsg{To: &to, Data: in}, block)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	return a.Unpack(method, out)
}

// AccountAddress asks the factory for the address the account will have once deployed.
func AccountAddress(ctx context.Context, c bind.ContractCaller, p Profile, x, y common.Hash, salt int64) (common.Address, error) {
	v, err := Read(ctx, c, contracts.Factory.ABI, p.Factory, "getAddress", x, y, big.NewInt(salt))
	if err != nil {
		return common.Address{}, err
	}
	return v[0].(common.Address), nil
}
