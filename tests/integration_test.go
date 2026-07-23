package tests

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"passkeywallet/internal/harness"
	"passkeywallet/internal/service"
)

// P4-05 uses separate processes and software passkeys. See e2e/ for the browser test.
func TestP4_05_LocalFaultScenarios(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")

	// The sponsor declined. Check for both a zero charge and an empty pending list.
	must(t, s.Control("sponsor", map[string]any{"refuse": true}))
	_, err := d.Quote(harness.Pay("buy-17", "12500000"))
	wantCode(t, err, "sponsor_refused")
	must(t, s.Control("sponsor", map[string]any{"refuse": false}))
	wantFunds(t, d, "40000000", "20000000")

	// Complete receipt.
	v, err := d.Run(harness.Pay("buy-17", "12500000"), d.Owner)
	must(t, err)
	if v.NetworkKind != "simulated" || v.Transaction == "" || v.Block == 0 || v.AccountState.Balance != "27500000" || v.AccountState.RemainingToday != "7500000" {
		t.Fatalf("%+v", v)
	}
	// Over the limit.
	_, err = d.Quote(harness.Pay("buy-18", "7500001"))
	if e := wantCode(t, err, "over_daily_limit"); e.Details["remaining"] != "7500000" {
		t.Fatalf("%+v", e)
	}

	// Use a session once, then revoke it.
	key, id, err := d.Grant("5000000", 3600)
	must(t, err)
	sessionPay := func(req, amount string) service.Terms {
		return service.Terms{RequestID: req, Action: "sessionPay", Token: "TEST6", Recipient: "shop-1", Amount: amount, SessionID: id}
	}
	q, err := d.Quote(sessionPay("s-1", "2000000"))
	must(t, err)
	_, err = d.SubmitRaw(q, key.SignSession(q.OperationHash))
	must(t, err)
	v, err = d.Wait("s-1")
	wantState(t, v, err, service.Confirmed)
	wantFunds(t, d, "25500000", "5500000")
	_, err = d.Quote(sessionPay("s-2", "3000001"))
	wantCode(t, err, "over_session_budget")
	other := sessionPay("s-3", "1")
	other.Recipient = "shop-2"
	_, err = d.Quote(other)
	wantCode(t, err, "session_scope")
	_, err = d.Run(service.Terms{Action: "revokeSession", SessionID: id}, d.Owner)
	must(t, err)
	_, err = d.Quote(sessionPay("s-4", "1"))
	wantCode(t, err, "session_inactive")

	// The second device starts with only the backup passkey. It has no token or owner key.
	second := s.NewDevice("pk_test_acme")
	second.Owner = s.NewKey()
	must(t, second.Login(d.Backup))
	if second.Account != d.Account {
		t.Fatal("the backup passkey opened another account")
	}
	recoverTerms := func() service.Terms {
		x, y := second.Owner.XY()
		return service.Terms{Action: "startRecovery", CredentialID: second.Owner.ID, X: x.Hex(), Y: y.Hex()}
	}
	finalize := service.Terms{Action: "finalizeRecovery"}
	_, err = second.Run(recoverTerms(), d.Backup)
	must(t, err)
	_, err = second.Quote(finalize)
	wantCode(t, err, "recovery_not_ready")
	_, err = d.Run(service.Terms{Action: "cancelRecovery"}, d.Owner) // the owner still has the first device and cancels
	must(t, err)
	must(t, s.Control("advance", map[string]any{"seconds": 86400}))
	_, err = second.Quote(finalize)
	wantCode(t, err, "no_recovery")
	_, err = second.Run(recoverTerms(), d.Backup) // this time the owner has lost the first device
	must(t, err)
	must(t, s.Control("advance", map[string]any{"seconds": 86400}))
	_, err = second.Run(finalize, d.Backup)
	must(t, err)

	_, err = d.State() // the lost device's token is gone
	wantCode(t, err, "unauthorized")
	wantCode(t, d.Login(d.Owner), "unauthorized")
	q, err = second.Quote(harness.Pay("buy-20", "7500000"))
	must(t, err)
	_, err = second.Submit(q, d.Owner)
	wantCode(t, err, "assertion_rejected")
	_, err = second.Submit(q, second.Owner)
	must(t, err)
	v, err = second.Wait("buy-20")
	wantState(t, v, err, service.Confirmed)
	wantFunds(t, second, "18000000", "12500000")
	must(t, second.Login(second.Owner))
}

// Approval signatures stay in memory. The backup's proof of possession is part of the call data,
// so we store it with the quote and publish it on chain.
func TestP4_04_NoApprovalSignaturesOnDisk(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	d := enrolled(t, s, "pk_test_acme")
	v, err := d.Quote(harness.Pay("buy-17", "12500000"))
	must(t, err)
	sig := d.Owner.Sign(v.OperationHash)
	_, err = d.SubmitRaw(v, sig)
	must(t, err)
	v, err = d.Wait("buy-17")
	wantState(t, v, err, service.Confirmed)
	files, err := os.ReadDir(s.Dir)
	must(t, err)
	seen := false
	for _, f := range files {
		b, err := os.ReadFile(s.Dir + "/" + f.Name())
		must(t, err)
		text := string(b)
		seen = seen || strings.Contains(text, v.OperationHash.Hex()) // confirm we're searching the right data
		if strings.Contains(text, hex.EncodeToString(sig[:64])) || strings.Contains(text, string(sig[:64])) || strings.Contains(text, d.Token) {
			t.Errorf("%s contains an approval signature or a bearer token", f.Name())
		}
	}
	if !seen {
		t.Fatal("the operation was not found on disk")
	}
}
