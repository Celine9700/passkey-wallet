package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"

	"passkeywallet/contracts"
	"passkeywallet/internal/aa"
	"passkeywallet/internal/harness"
	"passkeywallet/internal/service"
	"passkeywallet/internal/softkey"
)

// A fresh local deployment should match the profile the client ships with.
func TestP4_01_LocalProfileIsPinned(t *testing.T) {
	t.Parallel()
	b, err := aa.NewLocalChain(aa.ChainOptions{})
	must(t, err)
	defer b.Close()
	got, err := aa.DeployLocal(ctx, b.Client(), func() { b.Commit() })
	must(t, err)
	gotJSON, err := json.MarshalIndent(got, "", "  ")
	must(t, err)
	want, err := os.ReadFile(filepath.Join(root, "profiles/local-a.json"))
	must(t, err)
	if !bytes.Equal(bytes.TrimSpace(want), gotJSON) {
		t.Fatalf("profiles/local-a.json is stale; a deployment gives\n%s", gotJSON)
	}
}

func TestP4_01_EnrollmentAndFirstCall(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	st, err := d.State()
	must(t, err)
	if !st.Deployed || st.BackupX == (common.Hash{}) {
		t.Fatalf("%+v", st)
	}
	wantFunds(t, d, "40000000", "20000000")
	t.Logf("simulated enrollment: account %s, EntryPoint %s, chain %d", d.Account, s.Profile.EntryPoint, s.Profile.ChainID)
}

// The service checks origin and relying party before forwarding any approval to the bundler.
func TestP4_01_AssertionBoundaryInService(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	sent := s.Proxy.Sent()
	v, err := d.Quote(harness.Pay("boundary", "1000000"))
	must(t, err)
	for name, change := range map[string]func(*softkey.Passkey){
		"origin":            func(k *softkey.Passkey) { k.Origin = "http://localhost.evil.example" },
		"relying party":     func(k *softkey.Passkey) { k.RpID = "evil.example" },
		"user verification": func(k *softkey.Passkey) { k.Flags = 0x01 },
		"ceremony type":     func(k *softkey.Passkey) { k.Type = "webauthn.create" },
		"key":               func(k *softkey.Passkey) { k.Key = s.NewKey().Key },
	} {
		k := *d.Owner
		change(&k)
		_, err := d.Submit(v, &k)
		if e := wantCode(t, err, "assertion_rejected"); e.Status != 403 {
			t.Errorf("%s: %v", name, e)
		}
	}
	_, err = d.SubmitRaw(v, d.Owner.Sign(common.Hash{1})) // challenge for something else
	wantCode(t, err, "assertion_rejected")
	_, err = d.Submit(v, d.Backup) // right ceremony, wrong role
	wantCode(t, err, "assertion_rejected")
	if s.Proxy.Sent() != sent {
		t.Fatal("a refused approval reached the bundler")
	}
	_, err = d.Submit(v, d.Owner)
	must(t, err)
	v, err = d.Wait("boundary")
	wantState(t, v, err, service.Confirmed)
}

func TestP4_04_DuplicateRequestsRetainOneID(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	sent := s.Proxy.Sent()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := d.Quote(harness.Pay("buy-17", "12500000")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	v, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	if v.MaxUserFee != "0" || !v.Sponsored || v.ExpiresAt == 0 || v.State != service.Prepared {
		t.Fatalf("%+v", v)
	}
	again, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	if again.OperationHash != v.OperationHash || again.QuoteID != v.QuoteID {
		t.Fatal("an unchanged request changed its quote")
	}
	_, err = d.Quote(harness.Pay("buy-17", "12500001"))
	wantCode(t, err, "terms_changed")

	sig := d.Owner.Sign(v.OperationHash)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := d.SubmitRaw(v, sig)
			if err != nil || out.OperationHash != v.OperationHash {
				t.Errorf("%+v %v", out, err)
			}
		}()
	}
	wg.Wait()
	done, err := d.Wait("buy-17")
	wantState(t, done, err, service.Confirmed)
	if n := s.Proxy.Sent() - sent; n != 1 {
		t.Fatalf("%d submissions reached the bundler", n)
	}
	if done.Transaction == "" || common.HexToHash(done.Transaction) == done.OperationHash {
		t.Fatal("transaction and operation identifiers must both be present and differ")
	}
	// A retry must return the original purchase with the original terms, even after completion.
	_, err = d.Quote(harness.Pay("buy-17", "1"))
	wantCode(t, err, "terms_changed")
	repeat, err := d.Quote(harness.Pay("buy-17", "12500000"))
	wantState(t, repeat, err, service.Confirmed)
	wantFunds(t, d, "27500000", "7500000")
}

// fault holds back one payment and returns the stack while its outcome is still unknown.
func fault(t *testing.T) (*harness.Stack, *harness.Device, chan bool) {
	t.Helper()
	s := start(t, harness.Options{SubmitTimeout: 300 * time.Millisecond})
	d := enrolled(t, s, "pk_test_acme")
	deliver := make(chan bool, 1)
	s.Proxy.BeforeSend(func() bool { return <-deliver })
	v, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	v, err = d.Submit(v, d.Owner)
	wantState(t, v, err, service.Unknown)
	s.Proxy.BeforeSend(nil)
	return s, d, deliver
}

func TestP4_04_TimeoutStaysUnknownUntilReconciled(t *testing.T) {
	t.Parallel()
	t.Run("late delivery is found", func(t *testing.T) {
		t.Parallel()
		_, d, deliver := fault(t)
		for range 3 {
			v, err := d.Status("buy-17")
			wantState(t, v, err, service.Unknown)
			time.Sleep(200 * time.Millisecond)
		}
		_, err := d.Quote(harness.Pay("buy-18", "1000000")) // no other attempt meanwhile
		if e := wantCode(t, err, "unresolved_operation"); e.Details["requestId"] != "buy-17" {
			t.Fatalf("%+v", e)
		}
		deliver <- true
		v, err := d.Wait("buy-17")
		wantState(t, v, err, service.Confirmed)
		wantFunds(t, d, "27500000", "7500000")
		_, err = d.Run(harness.Pay("buy-18", "1000000"), d.Owner)
		must(t, err)
	})
	t.Run("lost delivery expires", func(t *testing.T) {
		t.Parallel()
		s, d, deliver := fault(t)
		deliver <- false
		v, err := d.Status("buy-17")
		wantState(t, v, err, service.Unknown)
		must(t, s.Control("advance", map[string]any{"seconds": 301}))
		v, err = d.Status("buy-17")
		wantState(t, v, err, service.Expired)
		wantFunds(t, d, "40000000", "20000000")
		_, err = d.Run(harness.Pay("buy-18", "12500000"), d.Owner)
		must(t, err)
		wantFunds(t, d, "27500000", "7500000")
	})
	t.Run("a receipt for a vanished transaction does not hide the outcome", func(t *testing.T) {
		t.Parallel()
		s, d, deliver := fault(t)
		s.Proxy.StaleReceipts(true)
		deliver <- true
		v, err := d.Wait("buy-17")
		wantState(t, v, err, service.Confirmed)

		s, d, deliver = fault(t)
		s.Proxy.StaleReceipts(true)
		deliver <- false
		must(t, s.Control("advance", map[string]any{"seconds": 301}))
		v, err = d.Status("buy-17")
		wantState(t, v, err, service.Expired)
	})
	t.Run("included but reverted is a failure", func(t *testing.T) {
		t.Parallel()
		s, d, deliver := fault(t)
		// Another payment uses the allowance before the delayed operation arrives.
		direct(t, s, d, "12500000")
		deliver <- true
		v, err := d.Wait("buy-17")
		wantState(t, v, err, service.Failed)
		if !strings.HasPrefix(v.Reason, "DailyLimitExceeded(12500000, 7500000)") || v.Transaction == "" {
			t.Fatalf("%+v", v)
		}
		wantFunds(t, d, "27500000", "7500000")
	})
}

// direct submits a payment to the bundler without the service, on another nonce key.
func direct(t *testing.T, s *harness.Stack, d *harness.Device, amount string) {
	t.Helper()
	c, err := rpc.DialContext(ctx, s.Proxy.URL)
	must(t, err)
	defer c.Close()
	n, _ := new(big.Int).SetString(amount, 10)
	data, err := contracts.Account.ABI.Pack("pay", uint32(0), s.Profile.Token.Address, s.Profile.Recipients["shop-1"], n)
	must(t, err)
	st, err := d.State()
	must(t, err)
	op := aa.UserOp{Sender: d.Account, Nonce: (*hexutil.Big)(new(big.Int).Lsh(big.NewInt(7), 64)), CallData: data, CallGasLimit: 250_000, VerificationGasLimit: 500_000,
		PreVerificationGas: 100_000, MaxFeePerGas: (*hexutil.Big)(big.NewInt(3e9)), MaxPriorityFeePerGas: (*hexutil.Big)(big.NewInt(1e9)),
		Paymaster: &s.Profile.Paymaster, PaymasterVerificationGasLimit: 100_000}
	must(t, op.SignSponsorship(aa.LocalSponsor, s.Profile.Chain(), st.Time+300))
	op.Signature = d.Owner.Sign(op.Hash(s.Profile.EntryPoint, s.Profile.Chain()))
	var h common.Hash
	must(t, c.Call(&h, "eth_sendUserOperation", op, s.Profile.EntryPoint))
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var r *struct{ Success bool }
		must(t, c.Call(&r, "eth_getUserOperationReceipt", h))
		if r != nil {
			if !r.Success {
				t.Fatal("direct payment reverted")
			}
			return
		}
		if time.Now().After(end) {
			t.Fatal("no receipt for the direct payment")
		}
	}
}

func TestP4_04_SIGKILLAfterSubmissionHasOneFinancialEffect(t *testing.T) {
	t.Parallel()
	t.Run("killed after the bundler accepted", func(t *testing.T) {
		t.Parallel()
		s := start(t, harness.Options{})
		d := enrolled(t, s, "pk_test_acme")
		sent := s.Proxy.Sent()
		v, err := d.Quote(harness.Pay("buy-17", "12500000"))
		must(t, err)
		sig := d.Owner.Sign(v.OperationHash)
		s.Proxy.AfterSend(func() { // stop after the bundler gets the operation but before the service hears back
			if err := s.KillService(); err != nil {
				t.Error(err)
			}
		})
		if _, err := d.SubmitRaw(v, sig); err == nil {
			t.Fatal("the service answered although it was killed")
		}
		s.Proxy.AfterSend(nil)
		must(t, s.StartService(ctx, harness.Options{}))

		var wg sync.WaitGroup // the client has discovered the refresh button
		for range 5 {
			wg.Add(2)
			go func() { defer wg.Done(); d.SubmitRaw(v, sig) }()
			go func() { defer wg.Done(); d.Quote(harness.Pay("buy-17", "12500000")) }()
		}
		wg.Wait()
		got, err := d.Wait("buy-17")
		wantState(t, got, err, service.Confirmed)
		if got.OperationHash != v.OperationHash {
			t.Fatal("recovered another operation")
		}
		if n := s.Proxy.Sent() - sent; n != 1 {
			t.Fatalf("%d submissions", n)
		}
		wantFunds(t, d, "27500000", "7500000")
	})
	t.Run("killed before delivery, delivered after restart", func(t *testing.T) {
		t.Parallel()
		s := start(t, harness.Options{})
		d := enrolled(t, s, "pk_test_acme")
		v, err := d.Quote(harness.Pay("buy-17", "12500000"))
		must(t, err)
		deliver := make(chan bool)
		s.Proxy.BeforeSend(func() bool {
			if err := s.KillService(); err != nil {
				t.Error(err)
			}
			return <-deliver
		})
		d.Submit(v, d.Owner)
		s.Proxy.BeforeSend(nil)
		must(t, s.StartService(ctx, harness.Options{}))
		got, err := d.Status("buy-17") // the request was saved before the reply went missing
		wantState(t, got, err, service.Unknown)
		_, err = d.Quote(harness.Pay("buy-18", "12500000"))
		wantCode(t, err, "unresolved_operation")
		deliver <- true
		got, err = d.Wait("buy-17")
		wantState(t, got, err, service.Confirmed)
		wantFunds(t, d, "27500000", "7500000")
	})
}

func TestP4_04_ExpiredQuoteNeedsFreshApproval(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	v, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	must(t, s.Control("advance", map[string]any{"seconds": 301}))
	_, err = d.Submit(v, d.Owner)
	wantCode(t, err, "quote_expired")
	fresh, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	if fresh.RequestID != v.RequestID || fresh.QuoteID == v.QuoteID || fresh.OperationHash == v.OperationHash {
		t.Fatal("quote was not refreshed")
	}
	_, err = d.Submit(v, d.Owner)
	wantCode(t, err, "quote_superseded")
	_, err = d.SubmitRaw(fresh, d.Owner.Sign(v.OperationHash)) // the old approval does not carry over
	wantCode(t, err, "assertion_rejected")
	_, err = d.Submit(fresh, d.Owner)
	must(t, err)
	got, err := d.Wait("buy-17")
	wantState(t, got, err, service.Confirmed)
}

func TestP4_04_RecordsAreIsolated(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	a, b := enrolled(t, s, "pk_test_acme"), enrolled(t, s, "pk_test_acme")
	_, err := a.Run(harness.Pay("buy-17", "12500000"), a.Owner)
	must(t, err)

	_, err = b.Status("buy-17") // another account of the same tenant
	wantCode(t, err, "not_found")
	mine, err := b.Quote(harness.Pay("buy-17", "1000000")) // the same id is free there
	must(t, err)
	if mine.Account != b.Account {
		t.Fatal("quote for the wrong account")
	}
	// Another tenant, even with the same owner key and account.
	c := s.NewDevice("pk_test_globex")
	c.Owner = a.Owner
	wantCode(t, c.Login(a.Owner), "unauthorized")
	must(t, c.Register())
	if c.Account != a.Account {
		t.Fatal("expected the same on-chain account")
	}
	_, err = c.Status("buy-17")
	wantCode(t, err, "not_found")

	// Knowing a public key is not enough to open its account's records.
	thief := s.NewDevice("pk_test_acme")
	fake := *a.Owner
	fake.Key = s.NewKey().Key
	x, y := a.Owner.XY()
	var ch struct{ Challenge string }
	must(t, thief.Do("POST", "/v1/login/challenge", nil, &ch))
	err = thief.Do("POST", "/v1/accounts", map[string]any{"credentialId": s.NewKey().ID, "x": x, "y": y, "challenge": ch.Challenge, "assertion": hexutil.Bytes(fake.Sign(common.Hash{}))}, nil)
	wantCode(t, err, "assertion_rejected")
	thief.Token = "guess"
	_, err = thief.State()
	wantCode(t, err, "unauthorized")
	thief.Tenant = "pk_live_other"
	wantCode(t, thief.Register(), "unauthorized")
}

// Records written for one network are invisible, and unusable, on another.
func TestP4_04_RecordsAreIsolatedByNetwork(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	_, err := d.Run(harness.Pay("buy-17", "12500000"), d.Owner)
	must(t, err)
	p := s.Profile
	p.ChainID = 7331
	b, err := json.Marshal(p)
	must(t, err)
	file := filepath.Join(t.TempDir(), "other.json")
	must(t, os.WriteFile(file, b, 0o600))
	out, err := exec.Command(bin, "serve", "-profile", file, "-tenants", filepath.Join(root, "profiles/tenants.json"), "-rpc", s.ChainURL, "-bundler", s.Proxy.URL,
		"-addr", "127.0.0.1:0", "-db", filepath.Join(t.TempDir(), "x.db")).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "network mismatch") {
		t.Fatalf("service started on the wrong network: %v %s", err, out)
	}
	q := harness.Pay("buy-19", "1")
	q.Profile = "sepolia-a"
	var v service.View
	wantCode(t, d.Do("POST", "/v1/quotes", q, &v), "network_mismatch")
}

func TestP4_04_BadInputIsRefused(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	for name, change := range map[string]func(*service.Terms){
		"negative":       func(q *service.Terms) { q.Amount = "-1" },
		"zero":           func(q *service.Terms) { q.Amount = "0" },
		"decimal":        func(q *service.Terms) { q.Amount = "12.5" },
		"exponent":       func(q *service.Terms) { q.Amount = "1e6" },
		"huge":           func(q *service.Terms) { q.Amount = strings.Repeat("9", 80) },
		"recipient":      func(q *service.Terms) { q.Recipient = "shop-9" },
		"request id":     func(q *service.Terms) { q.RequestID = "../x" },
		"unknown action": func(q *service.Terms) { q.Action = "execute" },
	} {
		q := harness.Pay("bad", "1")
		change(&q)
		if _, err := d.Quote(q); err == nil {
			t.Errorf("%s was accepted", name)
		} else {
			wantCode(t, err, "invalid_request")
		}
	}
	wantCode(t, d.Do("POST", "/v1/quotes", map[string]any{"requestId": "x", "gasPrice": 1}, nil), "invalid_request")
	q := harness.Pay("tok", "1")
	q.Token = "USDC"
	_, err := d.Quote(q)
	wantCode(t, err, "unsupported_token")
}

func TestP4_05_WebAppIsServedWithStrictHeaders(t *testing.T) {
	t.Parallel()
	web := t.TempDir()
	must(t, os.WriteFile(filepath.Join(web, "index.html"), []byte("<title>x</title>"), 0o600))
	s := start(t, harness.Options{Web: web})
	r, err := http.Get(s.URL + "/")
	must(t, err)
	r.Body.Close()
	if csp := r.Header.Get("Content-Security-Policy"); r.StatusCode != 200 || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || r.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("%d %v", r.StatusCode, r.Header)
	}
	req, err := http.NewRequest("POST", s.URL+"/v1/login/challenge", nil)
	must(t, err)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("X-Tenant-Key", "pk_test_acme")
	r, err = http.DefaultClient.Do(req)
	must(t, err)
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("a foreign origin got %d", r.StatusCode)
	}
}

// Sign-in challenges are single-use and must come from this service.
func TestP4_01_LoginChallengeWorksOnce(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := s.NewDevice("pk_test_acme")
	must(t, d.Register())
	var c struct {
		Challenge string `json:"challenge"`
	}
	must(t, d.Do("POST", "/v1/login/challenge", nil, &c))
	raw, err := base64.RawURLEncoding.DecodeString(c.Challenge)
	must(t, err)
	login := map[string]any{"challenge": c.Challenge, "credentialId": d.Owner.ID, "assertion": hexutil.Bytes(d.Owner.Sign(common.BytesToHash(raw)))}
	must(t, d.Do("POST", "/v1/login", login, nil))
	wantCode(t, d.Do("POST", "/v1/login", login, nil), "unauthorized")

	own := common.Hash{7} // never issued
	login = map[string]any{"challenge": base64.RawURLEncoding.EncodeToString(own[:]), "credentialId": d.Owner.ID, "assertion": hexutil.Bytes(d.Owner.Sign(own))}
	wantCode(t, d.Do("POST", "/v1/login", login, nil), "unauthorized")
}
