// Package bundler runs an ERC-4337 bundler and ERC-7677 sponsor over JSON-RPC on test networks.
// It sends one operation per bundle, keeps no mempool and reads receipts from chain logs.
package bundler

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rpc"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
)

type Bundler struct {
	Profile  aa.Profile
	Sender   aa.Sender // pays gas for handleOps and is refunded by the paymaster's deposit
	QuoteKey *ecdsa.PrivateKey
	MaxCost  *big.Int    // sponsor ceiling per operation, in wei
	Refuse   atomic.Bool // sponsor refuses every quote, for fault scenarios

	mu sync.Mutex // one bundle at a time, so transaction nonces stay in order
}

const quoteTTL = 300 // seconds of chain time

// rpcError carries an ERC-7769 error code.
type rpcError struct {
	code int
	msg  string
}

func (e rpcError) Error() string  { return e.msg }
func (e rpcError) ErrorCode() int { return e.code }

func (b *Bundler) Handler() (http.Handler, error) {
	s := rpc.NewServer()
	if err := s.RegisterName("eth", &ethAPI{b}); err != nil {
		return nil, err
	}
	if err := s.RegisterName("pm", &pmAPI{b}); err != nil {
		return nil, err
	}
	return s, nil
}

type ethAPI struct{ b *Bundler }

func (a *ethAPI) ChainId() hexutil.Uint64 { return hexutil.Uint64(a.b.Profile.ChainID) }

func (a *ethAPI) SupportedEntryPoints() []common.Address {
	return []common.Address{a.b.Profile.EntryPoint}
}

func (b *Bundler) check(op *aa.UserOp, entryPoint common.Address) error {
	if entryPoint != b.Profile.EntryPoint {
		return rpcError{-32602, "unsupported EntryPoint"}
	}
	if err := op.Validate(); err != nil {
		return rpcError{-32602, err.Error()}
	}
	return nil
}

// SendUserOperation simulates the bundle, submits it and returns the operation hash.
func (a *ethAPI) SendUserOperation(ctx context.Context, op aa.UserOp, entryPoint common.Address) (common.Hash, error) {
	b := a.b
	if err := b.check(&op, entryPoint); err != nil {
		return common.Hash{}, err
	}
	gas := uint64(200_000)
	for _, g := range []hexutil.Uint64{op.CallGasLimit, op.VerificationGasLimit, op.PreVerificationGas, op.PaymasterVerificationGasLimit, op.PaymasterPostOpGasLimit} {
		if g > 10_000_000 {
			return common.Hash{}, rpcError{-32602, "gas limit too high"}
		}
		gas += uint64(g)
	}
	if gas > 1<<24 { // EIP-7825 transaction gas cap
		return common.Hash{}, rpcError{-32602, "gas limits exceed the transaction cap"}
	}
	data, err := contracts.EntryPoint.ABI.Pack("handleOps", []aa.Packed{op.Pack()}, b.Sender.Address())
	if err != nil {
		return common.Hash{}, rpcError{-32602, err.Error()}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	msg := ethereum.CallMsg{From: b.Sender.Address(), To: &b.Profile.EntryPoint, Data: data, Gas: gas}
	if _, err := b.Sender.Client.CallContract(ctx, msg, nil); err != nil {
		return common.Hash{}, rejection(err)
	}
	if _, err := b.Sender.Send(ctx, &b.Profile.EntryPoint, nil, data, gas); err != nil {
		return common.Hash{}, fmt.Errorf("submit bundle: %w", err)
	}
	return op.Hash(entryPoint, b.Profile.Chain()), nil
}

func rejection(err error) error {
	var de rpc.DataError
	if !errors.As(err, &de) {
		return err
	}
	data, _ := de.ErrorData().(string)
	reason := aa.RevertReason(common.FromHex(data))
	code := -32500
	switch {
	case strings.Contains(reason, "AA22"), strings.Contains(reason, "AA32"):
		code = -32503
	case strings.Contains(reason, "AA3"):
		code = -32501
	}
	return rpcError{code, reason}
}

// Receipt is the part of the ERC-7769 receipt the wallet uses.
type Receipt struct {
	UserOpHash    common.Hash    `json:"userOpHash"`
	EntryPoint    common.Address `json:"entryPoint"`
	Sender        common.Address `json:"sender"`
	Nonce         *hexutil.Big   `json:"nonce"`
	Paymaster     common.Address `json:"paymaster"`
	ActualGasCost *hexutil.Big   `json:"actualGasCost"`
	ActualGasUsed *hexutil.Big   `json:"actualGasUsed"`
	Success       bool           `json:"success"`
	Reason        string         `json:"reason,omitempty"`
	Logs          []*types.Log   `json:"logs"`
	Receipt       *types.Receipt `json:"receipt"`
}

var opEvent = contracts.EntryPoint.ABI.Events["UserOperationEvent"]

// GetUserOperationReceipt returns null while the operation is not in a block.
func (a *ethAPI) GetUserOperationReceipt(ctx context.Context, hash common.Hash) (*Receipt, error) {
	b := a.b
	logs, err := b.Sender.Client.FilterLogs(ctx, ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(b.Profile.FromBlock), Addresses: []common.Address{b.Profile.EntryPoint},
		Topics: [][]common.Hash{{opEvent.ID}, {hash}},
	})
	if err != nil || len(logs) == 0 {
		return nil, err
	}
	r, err := b.Sender.Client.TransactionReceipt(ctx, logs[0].TxHash)
	if err != nil {
		return nil, err
	}
	return Parse(r, b.Profile.EntryPoint, hash)
}

// Parse finds an operation's outcome in a transaction receipt. It returns nil if
// EntryPoint didn't log that operation in the transaction.
func Parse(r *types.Receipt, entryPoint common.Address, hash common.Hash) (*Receipt, error) {
	var out *Receipt
	reason := ""
	for _, l := range r.Logs {
		if l.Address != entryPoint || len(l.Topics) < 2 || l.Topics[1] != hash {
			continue
		}
		switch l.Topics[0] {
		case opEvent.ID:
			v, err := opEvent.Inputs.NonIndexed().Unpack(l.Data)
			if err != nil || len(l.Topics) != 4 {
				return nil, fmt.Errorf("malformed UserOperationEvent: %v", err)
			}
			out = &Receipt{UserOpHash: hash, EntryPoint: entryPoint, Sender: common.BytesToAddress(l.Topics[2][:]),
				Paymaster: common.BytesToAddress(l.Topics[3][:]), Nonce: (*hexutil.Big)(v[0].(*big.Int)), Success: v[1].(bool),
				ActualGasCost: (*hexutil.Big)(v[2].(*big.Int)), ActualGasUsed: (*hexutil.Big)(v[3].(*big.Int)), Logs: r.Logs, Receipt: r}
		case contracts.EntryPoint.ABI.Events["UserOperationRevertReason"].ID:
			v, err := contracts.EntryPoint.ABI.Events["UserOperationRevertReason"].Inputs.NonIndexed().Unpack(l.Data)
			if err != nil {
				return nil, fmt.Errorf("malformed UserOperationRevertReason: %w", err)
			}
			reason = aa.RevertReason(v[1].([]byte))
		}
	}
	if out != nil {
		out.Reason = reason
	}
	return out, nil
}

type pmAPI struct{ b *Bundler }

// Sponsorship adds ValidUntil to the ERC-7677 response. The wallet displays this deadline
// and uses it to decide when a missing operation can no longer land.
type Sponsorship struct {
	Paymaster                     common.Address `json:"paymaster"`
	PaymasterData                 hexutil.Bytes  `json:"paymasterData"`
	PaymasterVerificationGasLimit hexutil.Uint64 `json:"paymasterVerificationGasLimit"`
	PaymasterPostOpGasLimit       hexutil.Uint64 `json:"paymasterPostOpGasLimit"`
	ValidUntil                    hexutil.Uint64 `json:"validUntil"`
	Sponsor                       struct {
		Name string `json:"name"`
	} `json:"sponsor"`
}

// GetPaymasterData signs an expiring quote for exactly this operation.
func (a *pmAPI) GetPaymasterData(ctx context.Context, op aa.UserOp, entryPoint common.Address, chainID hexutil.Uint64, _ map[string]any) (*Sponsorship, error) {
	b := a.b
	if b.Refuse.Load() {
		return nil, rpcError{-32001, "sponsor refused: sponsorship is paused"}
	}
	if uint64(chainID) != b.Profile.ChainID {
		return nil, rpcError{-32602, "unsupported chain"}
	}
	if err := b.check(&op, entryPoint); err != nil {
		return nil, err
	}
	if op.Factory != nil && *op.Factory != b.Profile.Factory {
		return nil, rpcError{-32001, "sponsor refused: unknown factory"}
	}
	op.Paymaster, op.PaymasterVerificationGasLimit, op.PaymasterPostOpGasLimit = &b.Profile.Paymaster, 100_000, 0
	if op.MaxCost().Cmp(b.MaxCost) > 0 {
		return nil, rpcError{-32001, "sponsor refused: cost above the per-operation ceiling"}
	}
	head, err := b.Sender.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := &Sponsorship{Paymaster: b.Profile.Paymaster, PaymasterVerificationGasLimit: op.PaymasterVerificationGasLimit, ValidUntil: hexutil.Uint64(head.Time + quoteTTL)}
	out.Sponsor.Name = "Local test sponsor"
	if b.Profile.Kind != "simulated" {
		out.Sponsor.Name = "Project test sponsor"
	}
	if err := op.SignSponsorship(b.QuoteKey, b.Profile.Chain(), head.Time+quoteTTL); err != nil {
		return nil, err
	}
	out.PaymasterData = op.PaymasterData
	return out, nil
}
