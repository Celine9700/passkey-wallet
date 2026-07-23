package contracts_test

import (
	"context"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/rpc"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
	"passkeywallet/internal/softkey"
)

var (
	ctx  = context.Background()
	shop = common.HexToAddress("0x5000000000000000000000000000000000000001")
	mall = common.HexToAddress("0x5000000000000000000000000000000000000002")
)

// world is one chain with the contracts deployed and one account holding 40.00 TEST6.
type world struct {
	t       testing.TB
	b       *simulated.Backend
	c       simulated.Client
	p       aa.Profile
	owner   *softkey.Passkey
	backup  *softkey.Passkey
	account common.Address
	bundler aa.Sender
	key     int64 // next nonce key, so unrelated operations never share a sequence
}

func newWorld(t testing.TB, o aa.ChainOptions) *world {
	t.Helper()
	b, err := aa.NewLocalChain(o)
	must(t, err)
	t.Cleanup(func() { b.Close() })
	mine := func() { b.Commit() }
	p, err := aa.DeployLocal(ctx, b.Client(), mine)
	must(t, err)
	w := &world{t: t, b: b, c: b.Client(), p: p, owner: newKey(), backup: newKey(),
		bundler: aa.Sender{Client: b.Client(), Key: aa.LocalBundler, Mine: mine}}
	w.account = w.newAccount(w.owner, 0)
	return w
}

func newKey() *softkey.Passkey { return softkey.New("localhost", "http://localhost:8787") }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newAccount deploys via initCode, makes a harmless first call and adds 40.00 TEST6.
func (w *world) newAccount(owner *softkey.Passkey, salt int64) common.Address {
	w.t.Helper()
	x, y := owner.XY()
	addr, err := aa.AccountAddress(ctx, w.c, w.p, x, y, salt)
	must(w.t, err)
	op := w.op(addr, "revokeSession", uint32(0), common.Hash{1})
	op.Factory = &w.p.Factory
	op.FactoryData, err = contracts.Factory.ABI.Pack("createAccount", x, y, big.NewInt(salt))
	must(w.t, err)
	w.sign(op, owner)
	w.wantRevert(op, "SessionInactive") // deployed and authenticated, no effect
	w.mint(addr, 40_000_000)
	return addr
}

func (w *world) mint(to common.Address, amount int64) {
	w.t.Helper()
	data, err := contracts.Token.ABI.Pack("mint", to, big.NewInt(amount))
	must(w.t, err)
	_, err = aa.Sender{Client: w.c, Key: aa.LocalDeployer, Mine: func() { w.b.Commit() }}.Do(ctx, &w.p.Token.Address, nil, data)
	must(w.t, err)
}

func (w *world) now() uint64 {
	h, err := w.c.HeaderByNumber(ctx, nil)
	must(w.t, err)
	return h.Time
}

func (w *world) advance(d time.Duration) { w.t.Helper(); must(w.t, w.b.AdjustTime(d)) }

// raw builds a sponsored, unsigned operation with arbitrary call data on a fresh nonce key.
func (w *world) raw(account common.Address, data []byte) *aa.UserOp {
	w.t.Helper()
	w.key++
	nonce := new(big.Int).Lsh(big.NewInt(w.key), 64)
	return &aa.UserOp{
		Sender: account, Nonce: (*hexutil.Big)(nonce), CallData: data,
		CallGasLimit: 600_000, VerificationGasLimit: 1_000_000, PreVerificationGas: 100_000,
		MaxFeePerGas: (*hexutil.Big)(big.NewInt(3e9)), MaxPriorityFeePerGas: (*hexutil.Big)(big.NewInt(1e9)),
		Paymaster: &w.p.Paymaster, PaymasterVerificationGasLimit: 100_000,
	}
}

func (w *world) op(account common.Address, method string, args ...any) *aa.UserOp {
	w.t.Helper()
	data, err := contracts.Account.ABI.Pack(method, args...)
	must(w.t, err)
	return w.raw(account, data)
}

func (w *world) sponsor(op *aa.UserOp) {
	w.t.Helper()
	if op.Paymaster != nil {
		must(w.t, op.SignSponsorship(aa.LocalSponsor, w.p.Chain(), w.now()+300))
	}
}

func (w *world) hash(op *aa.UserOp) common.Hash { return op.Hash(w.p.EntryPoint, w.p.Chain()) }

func (w *world) sign(op *aa.UserOp, by *softkey.Passkey) *aa.UserOp {
	w.t.Helper()
	w.sponsor(op)
	op.Signature = by.Sign(w.hash(op))
	return op
}

func (w *world) signSession(op *aa.UserOp, by *softkey.Passkey) *aa.UserOp {
	w.t.Helper()
	w.sponsor(op)
	op.Signature = by.SignSession(w.hash(op))
	return op
}

func (w *world) pay(amount int64) *aa.UserOp { return w.payTo(shop, amount) }
func (w *world) payTo(to common.Address, amount int64) *aa.UserOp {
	return w.sign(w.op(w.account, "pay", w.epoch(), w.p.Token.Address, to, big.NewInt(amount)), w.owner)
}

type result struct {
	ok     bool
	reason string
}

// handle sends one bundle. If validation fails, rejected holds EntryPoint's reason.
func (w *world) handle(ops ...*aa.UserOp) (results []result, rejected string) {
	w.t.Helper()
	packed := make([]aa.Packed, len(ops))
	for i, op := range ops {
		packed[i] = op.Pack()
	}
	data, err := contracts.EntryPoint.ABI.Pack("handleOps", packed, w.bundler.Address())
	must(w.t, err)
	const gas = 12_000_000
	if _, err := w.c.PendingCallContract(ctx, ethereum.CallMsg{From: w.bundler.Address(), To: &w.p.EntryPoint, Data: data, Gas: gas}); err != nil {
		var de rpc.DataError
		if e, ok := err.(rpc.DataError); ok {
			de = e
		} else {
			w.t.Fatalf("handleOps call: %v", err)
		}
		return nil, aa.RevertReason(common.FromHex(de.ErrorData().(string)))
	}
	tx, err := w.bundler.Send(ctx, &w.p.EntryPoint, nil, data, gas)
	must(w.t, err)
	r, err := w.c.TransactionReceipt(ctx, tx.Hash())
	must(w.t, err)
	if r.Status != types.ReceiptStatusSuccessful {
		w.t.Fatal("handleOps reverted after a clean simulation")
	}
	results = make([]result, len(ops))
	index := map[common.Hash]int{}
	for i, op := range ops {
		index[w.hash(op)] = i
	}
	ev := contracts.EntryPoint.ABI.Events
	for _, l := range r.Logs {
		if l.Address != w.p.EntryPoint || len(l.Topics) < 2 {
			continue
		}
		i, known := index[l.Topics[1]]
		if !known {
			continue
		}
		switch l.Topics[0] {
		case ev["UserOperationEvent"].ID:
			v, err := ev["UserOperationEvent"].Inputs.NonIndexed().Unpack(l.Data)
			must(w.t, err)
			results[i].ok = v[1].(bool)
		case ev["UserOperationRevertReason"].ID:
			v, err := ev["UserOperationRevertReason"].Inputs.NonIndexed().Unpack(l.Data)
			must(w.t, err)
			results[i].reason = aa.RevertReason(v[1].([]byte))
		}
	}
	return results, ""
}

func (w *world) wantOK(op *aa.UserOp) {
	w.t.Helper()
	r, rejected := w.handle(op)
	if rejected != "" || !r[0].ok {
		w.t.Fatalf("want success, got rejected=%q result=%+v", rejected, r)
	}
}

// wantRevert expects validation to pass and execution to fail with the named error.
func (w *world) wantRevert(op *aa.UserOp, reason string) {
	w.t.Helper()
	r, rejected := w.handle(op)
	if rejected != "" || r[0].ok || !strings.HasPrefix(r[0].reason, reason) {
		w.t.Fatalf("want revert %s, got rejected=%q result=%+v", reason, rejected, r)
	}
}

// wantRejected checks that validation stops the operation before it runs.
func (w *world) wantRejected(op *aa.UserOp, code string) {
	w.t.Helper()
	if r, rejected := w.handle(op); !strings.Contains(rejected, code) {
		w.t.Fatalf("want rejection %s, got %q %+v", code, rejected, r)
	}
}

func (w *world) read(method string, args ...any) []any {
	w.t.Helper()
	v, err := aa.Read(ctx, w.c, contracts.Account.ABI, w.account, method, args...)
	must(w.t, err)
	return v
}

func (w *world) epoch() uint32         { w.t.Helper(); return w.read("epoch")[0].(uint32) }
func (w *world) recoveryNonce() uint32 { w.t.Helper(); return w.read("recoveryNonce")[0].(uint32) }
func (w *world) left() int64           { w.t.Helper(); return w.read("remainingToday")[0].(*big.Int).Int64() }

func (w *world) balance(a common.Address) int64 {
	w.t.Helper()
	v, err := aa.Read(ctx, w.c, contracts.Token.ABI, w.p.Token.Address, "balanceOf", a)
	must(w.t, err)
	return v[0].(*big.Int).Int64()
}

func (w *world) want(balance, left int64) {
	w.t.Helper()
	if b, l := w.balance(w.account), w.left(); b != balance || l != left {
		w.t.Fatalf("balance %d allowance %d, want %d and %d", b, l, balance, left)
	}
}

func (w *world) setBackupOp(key *softkey.Passkey) *aa.UserOp {
	w.t.Helper()
	x, y := key.XY()
	challenge := common.Hash(w.read("backupChallenge", x, y)[0].([32]byte))
	return w.sign(w.op(w.account, "setBackup", w.epoch(), x, y, key.Sign(challenge)), w.owner)
}

type terms struct {
	recipient common.Address
	budget    int64
	ttl       time.Duration
	chain     uint64
	action    [4]byte
}

func (w *world) terms() terms {
	return terms{shop, 5_000_000, time.Hour, w.p.ChainID, [4]byte(contracts.Account.ABI.Methods["sessionPay"].ID)}
}

func (w *world) grantOp(key *softkey.Passkey, s terms) *aa.UserOp {
	w.t.Helper()
	x, y := key.XY()
	until := new(big.Int).SetUint64(w.now() + uint64(s.ttl/time.Second))
	return w.sign(w.op(w.account, "grantSession", w.epoch(), x, y, s.action, s.chain, s.recipient, until, big.NewInt(s.budget)), w.owner)
}

func sid(key *softkey.Passkey) common.Hash {
	x, y := key.XY()
	return common.BytesToHash(keccak(x[:], y[:]))
}

func (w *world) sessionPayOp(key *softkey.Passkey, to common.Address, amount int64) *aa.UserOp {
	w.t.Helper()
	return w.signSession(w.op(w.account, "sessionPay", sid(key), w.p.Token.Address, to, big.NewInt(amount)), key)
}

// recover completes the replacement after the recovery delay.
func (w *world) recover(newOwner *softkey.Passkey) {
	w.t.Helper()
	x, y := newOwner.XY()
	w.wantOK(w.sign(w.op(w.account, "startRecovery", w.epoch(), w.recoveryNonce(), x, y), w.backup))
	w.advance(24 * time.Hour)
	w.wantOK(w.sign(w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce()), w.backup))
}
