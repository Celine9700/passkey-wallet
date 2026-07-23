package contracts_test

import (
	"math/big"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
	"passkeywallet/internal/softkey"
)

func keccak(b ...[]byte) []byte { return crypto.Keccak256(b...) }

// P4-01. Check the pinned contracts together before testing spending rules.

func TestP4_01_PinnedEntryPointAccountAndPasskey(t *testing.T) {
	for name, o := range map[string]aa.ChainOptions{"precompile": {}, "solidity_fallback": {NoP256: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, o) // newWorld already authenticated a harmless call through initCode
			op := w.pay(12_500_000)
			v, err := aa.Read(ctx, w.c, contracts.EntryPoint.ABI, w.p.EntryPoint, "getUserOpHash", op.Pack())
			must(t, err)
			if got := common.Hash(v[0].([32]byte)); got != w.hash(op) {
				t.Fatalf("local hash %s, EntryPoint %s", w.hash(op), got)
			}
			w.wantOK(op)
			w.want(27_500_000, 7_500_000)
		})
	}
}

// The contract checks the assertion. The browser and service check origin and rpId.
func TestP4_01_AssertionChecksOnChain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	refused := map[string]func(k *softkey.Passkey){
		"no user verification": func(k *softkey.Passkey) { k.Flags = 0x01 },
		"no user presence":     func(k *softkey.Passkey) { k.Flags = 0x04 },
		"registration type":    func(k *softkey.Passkey) { k.Type = "webauthn.create" },
		"malleable high s":     func(k *softkey.Passkey) { k.KeepHigh = true },
		"different key":        func(k *softkey.Passkey) { k.Key = newKey().Key },
	}
	for name, change := range refused {
		t.Run(name, func(t *testing.T) {
			bad := *w.owner
			change(&bad)
			op := w.pay(1)
			op.Signature = bad.Sign(w.hash(op))
			w.wantRejected(op, "AA24")
		})
	}
	t.Run("challenge for another operation", func(t *testing.T) {
		a, b := w.pay(1), w.pay(2)
		b.Signature = a.Signature
		w.wantRejected(b, "AA24")
	})
	t.Run("every field is bound", func(t *testing.T) {
		for name, change := range map[string]func(*aa.UserOp){
			"nonce":     func(o *aa.UserOp) { o.Nonce = (*hexutil.Big)(big.NewInt(999 << 32)) },
			"call data": func(o *aa.UserOp) { o.CallData[len(o.CallData)-1] ^= 1 },
			"fee":       func(o *aa.UserOp) { o.MaxFeePerGas = (*hexutil.Big)(big.NewInt(4e9)) },
			"gas":       func(o *aa.UserOp) { o.CallGasLimit++ },
		} {
			op := w.pay(1)
			change(op)
			w.sponsor(op) // a colluding sponsor signs the changed terms
			if _, rejected := w.handle(op); !strings.Contains(rejected, "AA2") {
				t.Errorf("%s was not bound: %q", name, rejected)
			}
		}
	})
	t.Run("origin and rpId are not checked on chain", func(t *testing.T) {
		phish := *w.owner
		phish.Origin, phish.RpID = "https://evil.example", "evil.example"
		op := w.pay(1)
		op.Signature = phish.Sign(w.hash(op))
		w.wantOK(op) // the browser and service must catch what passes on chain
	})
}

func TestP4_01_SponsorQuoteIsBoundAndExpires(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	resign := func(op *aa.UserOp) *aa.UserOp { op.Signature = w.owner.Sign(w.hash(op)); return op }

	expired := w.pay(1)
	must(t, expired.SignSponsorship(aa.LocalSponsor, w.p.Chain(), w.now()-1))
	w.wantRejected(resign(expired), "AA32")

	forever := w.pay(1)
	must(t, forever.SignSponsorship(aa.LocalSponsor, w.p.Chain(), 0))
	w.wantRejected(resign(forever), "AA34")

	forged := w.pay(1)
	must(t, forged.SignSponsorship(aa.LocalBundler, w.p.Chain(), w.now()+300))
	w.wantRejected(resign(forged), "AA34")

	reused, other := w.pay(1), w.pay(2)
	reused.PaymasterData = other.PaymasterData
	w.wantRejected(resign(reused), "AA34")
}

// P4-03. Spending limits

func TestP4_03_ExactLimit(t *testing.T) {
	for name, c := range map[string]struct {
		amount        int64
		ok            bool
		balance, left int64
	}{
		"7.500000 succeeds": {7_500_000, true, 20_000_000, 0},
		"7.500001 fails":    {7_500_001, false, 27_500_000, 7_500_000},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, aa.ChainOptions{})
			w.want(40_000_000, 20_000_000)
			w.wantOK(w.pay(12_500_000))
			w.want(27_500_000, 7_500_000)
			if c.ok {
				w.wantOK(w.pay(c.amount))
			} else {
				w.wantRevert(w.pay(c.amount), "DailyLimitExceeded(7500001, 7500000)")
			}
			w.want(c.balance, c.left)
			if got := w.balance(shop); got != 40_000_000-c.balance {
				t.Fatalf("shop received %d", got)
			}
		})
	}
}

func TestP4_03_UTCDayBoundary(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	midnight := aa.LocalClock.Add(12 * time.Hour).Unix()
	w.advance(time.Duration(midnight-3-int64(w.now())) * time.Second)
	w.wantOK(w.pay(20_000_000)) // still January 1st
	if w.now() >= uint64(midnight) {
		t.Fatalf("clock passed midnight early")
	}
	w.want(20_000_000, 0)
	w.advance(time.Duration(midnight-int64(w.now())) * time.Second)
	if w.now() != uint64(midnight) {
		t.Fatalf("clock is %d, want %d", w.now(), midnight)
	}
	w.want(20_000_000, 20_000_000)
	w.wantOK(w.pay(20_000_000))
	w.want(0, 0)
}

func TestP4_03_ConcurrentRequestsShareOneAllowance(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	r, rejected := w.handle(w.pay(12_500_000), w.pay(12_500_000)) // both pass validation before either runs
	if rejected != "" || !r[0].ok || r[1].ok || !strings.HasPrefix(r[1].reason, "DailyLimitExceeded(12500000, 7500000)") {
		t.Fatalf("%q %+v", rejected, r)
	}
	w.want(27_500_000, 7_500_000)
}

func TestP4_03_RevertedPurchaseConsumesNoAllowance(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	w.wantOK(w.pay(20_000_000))
	w.advance(24 * time.Hour)
	w.wantOK(w.pay(15_000_000))
	w.advance(24 * time.Hour) // 5.00 left in the account, 20.00 of allowance
	w.want(5_000_000, 20_000_000)
	w.wantRevert(w.pay(5_000_001), "ERC20InsufficientBalance")
	w.want(5_000_000, 20_000_000)

	// If gas runs out after we update the allowance, that update must roll back.
	starved := 0
	for gas := uint64(30_000); gas <= 90_000; gas += 4_000 {
		op := w.pay(5_000_000)
		op.CallGasLimit = hexutil.Uint64(gas)
		w.sign(op, w.owner)
		r, rejected := w.handle(op)
		if rejected != "" {
			t.Fatal(rejected)
		}
		if r[0].ok {
			w.want(0, 15_000_000)
			break
		}
		starved++
		w.want(5_000_000, 20_000_000)
	}
	if starved == 0 || w.balance(w.account) != 0 {
		t.Fatalf("gas sweep did not cover both outcomes: starved %d", starved)
	}

	// The same holds for a session budget.
	s := newKey()
	w.wantOK(w.grantOp(s, w.terms()))
	w.wantRevert(w.sessionPayOp(s, shop, 1_000_000), "ERC20InsufficientBalance")
	w.mint(w.account, 5_000_000)
	w.wantOK(w.sessionPayOp(s, shop, 5_000_000)) // the full 5.00 budget is intact
	w.want(0, 10_000_000)
}

// P4-03. Attempts to bypass the spending rules

func TestP4_03_Bypass_NoGenericCalls(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	addr, u256 := "address", "uint256"
	transfer, err := contracts.Token.ABI.Pack("transfer", mall, big.NewInt(30_000_000))
	must(t, err)
	payAll, err := contracts.Account.ABI.Pack("pay", uint32(0), w.p.Token.Address, mall, big.NewInt(1))
	must(t, err)
	tok, self, ep := w.p.Token.Address, w.account, w.p.EntryPoint
	encode := func(sig string, args ...any) []byte { return packSig(t, sig, args...) }
	calls := map[string][]byte{
		"empty call data":                 {},
		"short selector":                  {0xa9, 0x05},
		"approve":                         encode("approve("+addr+","+u256+")", mall, big.NewInt(1)),
		"transferFrom":                    encode("transferFrom("+addr+","+addr+","+u256+")", self, mall, big.NewInt(1)),
		"token call through execute":      encode("execute(address,uint256,bytes)", tok, big.NewInt(0), transfer),
		"self call through execute":       encode("execute(address,uint256,bytes)", self, big.NewInt(0), payAll),
		"EntryPoint call through execute": encode("execute(address,uint256,bytes)", ep, big.NewInt(0), []byte{}),
		"delegatecall":                    encode("executeDelegateCall(address,bytes)", tok, transfer),
		"ERC-7821 or ERC-7579 batch":      encode("execute(bytes32,bytes)", [32]byte{1}, transfer),
		"account batch":                   encode("executeBatch(address[],uint256[],bytes[])", []common.Address{tok, tok}, []*big.Int{new(big.Int), new(big.Int)}, [][]byte{transfer, transfer}),
		"executeUserOp wrapper":           append(common.FromHex("0x8dd7712f"), payAll...),
		"ERC-1271 or permit signature":    encode("isValidSignature(bytes32,bytes)", [32]byte{1}, []byte{}),
		"initialize again":                encode("initialize(bytes32,bytes32)", [32]byte{1}, [32]byte{2}),
		"validateUserOp":                  append(contracts.Account.ABI.Methods["validateUserOp"].ID, make([]byte, 64)...),
	}
	for name, data := range calls {
		t.Run(name, func(t *testing.T) {
			w.wantRejected(w.sign(w.raw(w.account, data), w.owner), "AA24") // even with the owner's signature
		})
	}
	w.want(40_000_000, 20_000_000)
	v, err := aa.Read(ctx, w.c, contracts.Token.ABI, tok, "allowance", self, mall)
	must(t, err)
	if v[0].(*big.Int).Sign() != 0 {
		t.Fatal("an allowance exists")
	}

	// Review every new state-changing function before adding it to this list.
	allowed := map[string]bool{"pay": true, "grantSession": true, "revokeSession": true, "setBackup": true, "cancelRecovery": true,
		"startRecovery": true, "finalizeRecovery": true, "sessionPay": true, "initialize": true, "validateUserOp": true}
	for name, m := range contracts.Account.ABI.Methods {
		if !m.IsConstant() && !allowed[name] {
			t.Errorf("unreviewed state-changing function %s", name)
		}
	}
}

func TestP4_03_Bypass_DirectCallersAndTokens(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	attacker := aa.Sender{Client: w.c, Key: aa.LocalDeployer, Mine: func() { w.b.Commit() }}
	id, op := common.Hash{1}, w.pay(1)
	for method, args := range map[string][]any{
		"pay":              {uint32(0), w.p.Token.Address, mall, big.NewInt(1)},
		"sessionPay":       {id, w.p.Token.Address, mall, big.NewInt(1)},
		"revokeSession":    {uint32(0), id},
		"cancelRecovery":   {uint32(0)},
		"finalizeRecovery": {uint32(0), uint32(0)},
		"validateUserOp":   {op.Pack(), w.hash(op), new(big.Int)},
		"initialize":       {common.Hash{1}, common.Hash{2}},
	} {
		data, err := contracts.Account.ABI.Pack(method, args...)
		must(t, err)
		if _, err := attacker.Do(ctx, &w.account, nil, data); err == nil {
			t.Errorf("%s accepted a direct call", method)
		}
	}
	// The shared implementation cannot be initialized either.
	x, y := newKey().XY()
	data, err := contracts.Account.ABI.Pack("initialize", x, y)
	must(t, err)
	if _, err := attacker.Do(ctx, &w.p.Implementation, nil, data); err == nil {
		t.Error("implementation was initialized")
	}
	// Any token other than TEST6 has a cap of zero.
	other := w.sign(w.op(w.account, "pay", uint32(0), w.p.Implementation, shop, big.NewInt(1)), w.owner)
	w.wantRevert(other, "UnsupportedToken")
	for _, to := range []common.Address{{}, w.account, w.p.Token.Address} {
		w.wantRevert(w.payTo(to, 1), "InvalidPayment")
	}
	w.wantRevert(w.pay(0), "InvalidPayment")
	w.want(40_000_000, 20_000_000)
}

func TestP4_03_Bypass_ReplayAcrossTimeAccountAndChain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	op := w.pay(1_000_000)
	w.wantOK(op)
	w.wantRejected(op, "AA25") // the same operation again

	second := w.newAccount(w.owner, 1) // same owner key, different account
	if second == w.account {
		t.Fatal("salt did not change the address")
	}
	moved := w.pay(1_000_000)
	moved.Sender = second
	w.sponsor(moved)
	w.wantRejected(moved, "AA24")

	// Keep every address the same so the chain ID alone has to stop the replay.
	twin := newWorld(t, aa.ChainOptions{ChainID: 7331})
	twin.owner = w.owner
	twin.account = twin.newAccount(w.owner, 0)
	if twin.account != w.account || twin.p.EntryPoint != w.p.EntryPoint {
		t.Fatal("twin chain has different addresses, the test proves nothing")
	}
	foreign := w.pay(1_000_000)
	twin.sponsor(foreign) // the sponsor on the other chain cooperates
	twin.wantRejected(foreign, "AA24")
	foreign.Signature = w.owner.Sign(twin.hash(foreign))
	twin.wantOK(foreign) // signing again for the other chain should work

	// A backup proof is bound to account and chain as well.
	k := newKey()
	x, y := k.XY()
	proof := k.Sign(common.Hash(w.read("backupChallenge", x, y)[0].([32]byte)))
	twin.wantRevert(twin.sign(twin.op(twin.account, "setBackup", twin.epoch(), x, y, proof), twin.owner), "BackupProofInvalid")
	w.wantOK(w.sign(w.op(w.account, "setBackup", w.epoch(), x, y, proof), w.owner))
}

// P4-03. Sessions

func TestP4_03_SessionScope(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	s := newKey()
	w.wantOK(w.grantOp(s, w.terms())) // shop-1, 5.00, one hour

	w.wantRevert(w.sessionPayOp(s, mall, 1), "SessionScope") // recipient
	w.wantRevert(w.sessionPayOp(s, shop, 5_000_001), "SessionBudgetExceeded(5000001, 5000000)")
	w.wantOK(w.sessionPayOp(s, shop, 3_000_000))
	w.wantRevert(w.sessionPayOp(s, shop, 2_000_001), "SessionBudgetExceeded(2000001, 2000000)")
	w.wantOK(w.sessionPayOp(s, shop, 2_000_000))
	w.want(35_000_000, 15_000_000)

	// Neither signature format should let a session key raise its limits, grant more sessions or change recovery.
	x, y := newKey().XY()
	tm := w.terms()
	for name, op := range map[string]*aa.UserOp{
		"pay": w.op(w.account, "pay", uint32(0), w.p.Token.Address, shop, big.NewInt(1)),
		"grantSession": w.op(w.account, "grantSession", uint32(0), x, y, tm.action, tm.chain, shop,
			new(big.Int).SetUint64(w.now()+60), big.NewInt(1e12)),
		"cancelRecovery":   w.op(w.account, "cancelRecovery", uint32(0)),
		"startRecovery":    w.op(w.account, "startRecovery", uint32(0), uint32(0), x, y),
		"finalizeRecovery": w.op(w.account, "finalizeRecovery", uint32(0), uint32(0)),
	} {
		t.Run(name, func(t *testing.T) {
			w.wantRejected(w.signSession(op, s), "AA24")
			w.wantRejected(w.sign(op, s), "AA24")
		})
	}
	// One session cannot use another session's id.
	s2 := newKey()
	w.wantOK(w.grantOp(s2, w.terms()))
	stolen := w.op(w.account, "sessionPay", sid(s2), w.p.Token.Address, shop, big.NewInt(1))
	w.wantRejected(w.signSession(stolen, s), "AA24")

	// The session has 18.00 left, but the whole account can only spend 15.00 more today.
	big18 := newKey()
	tm.budget = 18_000_000
	w.wantOK(w.grantOp(big18, tm))
	w.wantRevert(w.sessionPayOp(big18, shop, 15_000_001), "DailyLimitExceeded")
	w.wantOK(w.sessionPayOp(big18, shop, 15_000_000))
	w.want(20_000_000, 0)
}

func TestP4_03_SessionTermsAreValidated(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	for name, change := range map[string]func(*terms){
		"other chain":     func(s *terms) { s.chain = 1 },
		"other action":    func(s *terms) { s.action = [4]byte(contracts.Account.ABI.Methods["pay"].ID) },
		"no recipient":    func(s *terms) { s.recipient = common.Address{} },
		"no budget":       func(s *terms) { s.budget = 0 },
		"already expired": func(s *terms) { s.ttl = 0 },
		"too long":        func(s *terms) { s.ttl = 31 * 24 * time.Hour },
	} {
		tm := w.terms()
		change(&tm)
		t.Run(name, func(t *testing.T) { w.wantRevert(w.grantOp(newKey(), tm), "InvalidSessionTerms") })
	}
	s := newKey()
	w.wantOK(w.grantOp(s, w.terms()))
	more := w.terms()
	more.budget = 19_000_000
	w.wantRevert(w.grantOp(s, more), "SessionUsed") // a key is granted once
}

func TestP4_03_SessionExpiryAndRevocation(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	s := newKey()
	w.wantOK(w.grantOp(s, w.terms()))
	w.wantOK(w.sessionPayOp(s, shop, 1_000_000))
	w.advance(time.Hour + time.Second)
	w.wantRejected(w.sessionPayOp(s, shop, 1), "AA22")

	r := newKey()
	w.wantOK(w.grantOp(r, w.terms()))
	revoke := func() *aa.UserOp {
		return w.sign(w.op(w.account, "revokeSession", w.epoch(), sid(r)), w.owner)
	}
	// Both operations passed validation. Revoking the session first must still stop the payment at execution.
	res, rejected := w.handle(revoke(), w.sessionPayOp(r, shop, 1))
	if rejected != "" || !res[0].ok || res[1].ok || !strings.HasPrefix(res[1].reason, "SessionInactive") {
		t.Fatalf("%q %+v", rejected, res)
	}
	w.wantRejected(w.sessionPayOp(r, shop, 1), "AA24")
	w.wantRevert(w.grantOp(r, w.terms()), "SessionUsed") // revocation is final
	w.want(39_000_000, 19_000_000)
}

// Ether is not covered by the token cap, so no key other than the owner's may spend it on gas.
func TestP4_03_Bypass_GasDrain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	_, err := aa.Sender{Client: w.c, Key: aa.LocalDeployer, Mine: func() { w.b.Commit() }}.Do(ctx, &w.account, aa.Ether(1), nil)
	must(t, err)
	s := newKey()
	w.wantOK(w.grantOp(s, w.terms()))
	w.wantOK(w.setBackupOp(w.backup))
	unsponsored := func(op *aa.UserOp) *aa.UserOp {
		op.Paymaster, op.PaymasterData, op.PaymasterVerificationGasLimit = nil, nil, 0
		return op
	}
	w.wantRejected(w.signSession(unsponsored(w.sessionPayOp(s, shop, 1)), s), "AA24")
	x, y := newKey().XY()
	w.wantRejected(w.sign(unsponsored(w.op(w.account, "startRecovery", uint32(0), w.recoveryNonce(), x, y)), w.backup), "AA24")
	before, err := w.c.BalanceAt(ctx, w.account, nil)
	must(t, err)
	if before.Cmp(aa.Ether(1)) != 0 {
		t.Fatal("ether was spent")
	}
	w.wantOK(w.sign(unsponsored(w.op(w.account, "pay", uint32(0), w.p.Token.Address, shop, big.NewInt(1))), w.owner)) // the owner's escape hatch
}

// P4-03. Backup and recovery

func TestP4_03_BackupNeedsOwnerApprovalAndProof(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	x, y := w.backup.XY()
	challenge := common.Hash(w.read("backupChallenge", x, y)[0].([32]byte))

	// With no backup set, nobody can start a recovery.
	nx, ny := newKey().XY()
	w.wantRejected(w.sign(w.op(w.account, "startRecovery", uint32(0), uint32(0), nx, ny), w.backup), "AA24")

	w.wantRevert(w.sign(w.op(w.account, "setBackup", uint32(0), x, y, newKey().Sign(challenge)), w.owner), "BackupProofInvalid")
	w.wantRevert(w.sign(w.op(w.account, "setBackup", uint32(0), x, y, []byte{}), w.owner), "BackupProofInvalid")
	w.wantRejected(w.sign(w.op(w.account, "setBackup", uint32(0), x, y, w.backup.Sign(challenge)), w.backup), "AA24")
	ox, oy := w.owner.XY()
	own := w.owner.Sign(common.Hash(w.read("backupChallenge", ox, oy)[0].([32]byte)))
	w.wantRevert(w.sign(w.op(w.account, "setBackup", uint32(0), ox, oy, own), w.owner), "InvalidKey") // not independent

	w.wantOK(w.setBackupOp(w.backup))
	// The backup can only recover. It cannot spend.
	w.wantRejected(w.sign(w.op(w.account, "pay", uint32(0), w.p.Token.Address, shop, big.NewInt(1)), w.backup), "AA24")
}

func TestP4_03_RecoveryDelayAndReplacement(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	w.wantOK(w.setBackupOp(w.backup))
	s := newKey()
	long := w.terms()
	long.ttl = 7 * 24 * time.Hour
	w.wantOK(w.grantOp(s, long))

	next := newKey()
	x, y := next.XY()
	w.wantOK(w.sign(w.op(w.account, "startRecovery", w.epoch(), w.recoveryNonce(), x, y), w.backup))
	ready := w.read("recovery")[1].(*big.Int).Uint64()
	finalize := func() *aa.UserOp {
		return w.sign(w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce()), w.backup)
	}
	w.wantRevert(finalize(), "RecoveryNotReady")
	w.advance(time.Duration(ready-w.now()-3) * time.Second)
	w.wantRevert(finalize(), "RecoveryNotReady") // mined within the last seconds of the delay
	if w.now() >= ready {
		t.Fatal("clock overshot, the early check proved nothing")
	}
	w.wantOK(w.pay(1_000_000)) // the owner keeps control during the delay
	w.advance(time.Duration(ready-w.now()) * time.Second)

	// Replace the owner first. The old owner's payment and session payment already passed validation but must now fail.
	oldPay, oldSession := w.pay(1_000_000), w.sessionPayOp(s, shop, 1_000_000)
	res, rejected := w.handle(finalize(), oldPay, oldSession)
	if rejected != "" || !res[0].ok || res[1].ok || res[2].ok {
		t.Fatalf("%q %+v", rejected, res)
	}
	if !strings.HasPrefix(res[1].reason, "StaleEpoch") || !strings.HasPrefix(res[2].reason, "SessionInactive") {
		t.Fatalf("%+v", res)
	}
	w.wantRejected(w.pay(1), "AA24")                   // old owner
	w.wantRejected(w.sessionPayOp(s, shop, 1), "AA24") // old session
	w.owner = next
	w.wantOK(w.pay(1_000_000))
	w.want(38_000_000, 18_000_000) // both 1.00 payments fall on January 2nd
}

func TestP4_03_RecoveryCancellationAndStaleSignatures(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	w.wantOK(w.setBackupOp(w.backup))
	thief := newKey()
	tx, ty := thief.XY()
	start := func() *aa.UserOp {
		return w.sign(w.op(w.account, "startRecovery", w.epoch(), w.recoveryNonce(), tx, ty), w.backup)
	}
	first, withheld, kept := start(), start(), start() // three signatures for the same request, two kept back
	w.wantOK(first)
	staleFinalize, staleFinalize2 := w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce()), w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce())
	w.wantRevert(w.sign(withheld, w.backup), "StaleRecovery") // cannot restart the clock either

	// Only the owner can cancel a pending recovery.
	w.wantRejected(w.sign(w.op(w.account, "cancelRecovery", w.epoch()), w.backup), "AA24")
	w.wantOK(w.sign(w.op(w.account, "cancelRecovery", w.epoch()), w.owner))
	w.wantRevert(w.sign(w.op(w.account, "cancelRecovery", w.epoch()), w.owner), "NoRecovery")

	w.advance(25 * time.Hour)
	w.wantRevert(w.sign(staleFinalize, w.backup), "StaleRecovery")
	w.wantRevert(w.sign(w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce()), w.backup), "NoRecovery")
	w.wantRevert(w.sign(kept, w.backup), "StaleRecovery")

	// A signature that finalizes the first recovery must not finalize a later one.
	x, y := newKey().XY()
	w.wantOK(w.sign(w.op(w.account, "startRecovery", w.epoch(), w.recoveryNonce(), x, y), w.backup))
	w.advance(25 * time.Hour)
	w.wantRevert(w.sign(staleFinalize2, w.backup), "StaleRecovery")

	// Replacing the backup drops the pending recovery and the old backup's authority.
	old := w.backup
	w.backup = newKey()
	w.wantOK(w.setBackupOp(w.backup))
	w.wantRejected(w.sign(w.op(w.account, "finalizeRecovery", w.epoch(), w.recoveryNonce()), old), "AA24")
	ox, oy := w.owner.XY()
	if v := w.read("owner"); common.Hash(v[0].([32]byte)) != ox || common.Hash(v[1].([32]byte)) != oy {
		t.Fatal("owner changed")
	}
}

func TestP4_01_FactoryCannotBeFrontRun(t *testing.T) {
	t.Parallel()
	w := newWorld(t, aa.ChainOptions{})
	x, y := newKey().XY()
	data, err := contracts.Factory.ABI.Pack("createAccount", x, y, big.NewInt(0))
	must(t, err)
	if _, err := w.bundler.Do(ctx, &w.p.Factory, nil, data); err == nil {
		t.Fatal("factory accepted a direct call")
	}
}

// P4-03. Compare random sequences with an independent model.

func TestP4_03_GeneratedSequences(t *testing.T) {
	for seed := int64(1); seed <= 4; seed++ {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewSource(seed))
			w := newWorld(t, aa.ChainOptions{})
			w.wantOK(w.setBackupOp(w.backup))
			type session struct {
				key    *softkey.Passkey
				left   int64
				until  uint64
				active bool
			}
			balance, spent, shopGot := int64(40_000_000), map[uint64]int64{}, int64(0)
			var sessions []*session
			counts := map[string]int{}
			for step := 0; step < 120; step++ {
				amount := []int64{1, 2_500_000, 7_500_000, 7_500_001, 12_500_000, 20_000_000, 20_000_001, rng.Int63n(21_000_000) + 1}[rng.Intn(8)]
				kind := rng.Intn(20)
				switch {
				case kind < 7: // owner payment
					op := w.pay(amount)
					r, rejected := w.handle(op)
					day := w.now() / 86400
					want := amount <= 20_000_000-spent[day] && amount <= balance
					if rejected != "" || r[0].ok != want {
						t.Fatalf("seed %d step %d: pay %d want %v got %q %+v", seed, step, amount, want, rejected, r)
					}
					if want {
						balance, shopGot, spent[day] = balance-amount, shopGot+amount, spent[day]+amount
					}
					counts[map[bool]string{true: "paid", false: "declined"}[want]]++
				case kind < 14 && len(sessions) > 0: // session payment
					s := sessions[rng.Intn(len(sessions))]
					amount %= 6_000_000
					amount++
					r, rejected := w.handle(w.sessionPayOp(s.key, shop, amount))
					now := w.now()
					want := s.active && now <= s.until && amount <= s.left && amount <= 20_000_000-spent[now/86400] && amount <= balance
					if ok := rejected == "" && r[0].ok; ok != want {
						t.Fatalf("seed %d step %d: session %+v pay %d want %v got %q %+v", seed, step, s, amount, want, rejected, r)
					}
					if want {
						balance, shopGot, spent[now/86400], s.left = balance-amount, shopGot+amount, spent[now/86400]+amount, s.left-amount
					}
					counts[map[bool]string{true: "session paid", false: "session declined"}[want]]++
				case kind < 16:
					s := &session{key: newKey(), left: rng.Int63n(10_000_000) + 1, active: true}
					tm := w.terms()
					tm.budget, tm.ttl = s.left, time.Duration(rng.Intn(30)+1)*time.Hour
					s.until = w.now() + uint64(tm.ttl/time.Second)
					w.wantOK(w.grantOp(s.key, tm))
					sessions = append(sessions, s)
				case kind == 16 && len(sessions) > 0:
					s := sessions[rng.Intn(len(sessions))]
					w.wantOK(w.sign(w.op(w.account, "revokeSession", w.epoch(), sid(s.key)), w.owner))
					s.active = false
				case kind == 17 && rng.Intn(3) == 0: // replacement ends every session
					next := newKey()
					w.recover(next)
					w.owner = next
					for _, s := range sessions {
						s.active = false
					}
					counts["recovered"]++
				default:
					w.advance(time.Duration(rng.Intn(10*3600)+1) * time.Second)
				}
				if balance < 5_000_000 {
					w.mint(w.account, 40_000_000)
					balance += 40_000_000
				}
				w.want(balance, 20_000_000-spent[w.now()/86400])
				if got := w.balance(shop); got != shopGot {
					t.Fatalf("shop %d want %d", got, shopGot)
				}
			}
			t.Logf("seed %d: %v", seed, counts)
			for _, k := range []string{"paid", "declined", "session paid", "session declined"} {
				if counts[k] == 0 {
					t.Errorf("seed %d never exercised %q", seed, k)
				}
			}
		})
	}
}
