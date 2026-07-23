package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"passkeywallet/internal/harness"
	"passkeywallet/internal/service"
)

// runDemo runs the network and service in separate processes and uses software passkeys.
// For the same flow in a browser, run e2e/run-from-windows.sh.
func runDemo(ctx context.Context, _ []string) error {
	bin, err := os.Executable()
	if err != nil {
		return err
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "p4-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	s, err := harness.Start(ctx, bin, root, dir, harness.Options{})
	if err != nil {
		return err
	}
	defer s.Stop()
	say := func(format string, a ...any) { fmt.Printf(format+"\n", a...) }
	money := func(d *harness.Device) error {
		st, err := d.State()
		if err == nil {
			say("   balance %s TEST6, left today %s TEST6", units(st.Balance), units(st.RemainingToday))
		}
		return err
	}
	declined := func(what string, err error, code string) error {
		var e *harness.Error
		if !errors.As(err, &e) || e.Code != code {
			return fmt.Errorf("%s: expected %s, got %v", what, code, err)
		}
		say("   declined, %s: %s", e.Code, e.Message)
		return nil
	}

	say("All results below are simulated: chain %d, clock fixed at 2030-01-01, valueless TEST6.", s.Profile.ChainID)
	say("\n1. Enroll an owner passkey and a separate backup passkey")
	d := s.NewDevice("pk_test_acme")
	if err := d.Enroll(); err != nil {
		return err
	}
	say("   account %s, EntryPoint %s", d.Account, s.Profile.EntryPoint)
	if err := money(d); err != nil {
		return err
	}

	say("\n2. Review and approve 12.50 TEST6")
	v, err := d.Quote(harness.Pay("buy-17", "12500000"))
	if err != nil {
		return err
	}
	say("   to shop-1 %s", s.Profile.Recipients["shop-1"])
	say("   sponsor %q, fee you pay %s, offer ends at chain time %d", v.Sponsor, v.MaxUserFee, v.ExpiresAt)
	say("   operation %s", v.OperationHash)
	sig := d.Owner.Sign(v.OperationHash)

	say("\n3. Interrupt status delivery: SIGKILL the service after the bundler accepted, before it could answer")
	var killed error
	s.Proxy.AfterSend(func() { killed = s.KillService() })
	if _, err := d.SubmitRaw(v, sig); err == nil {
		return errors.New("the killed service answered")
	}
	if killed != nil {
		return killed
	}
	s.Proxy.AfterSend(nil)
	say("   the browser got no answer, so the payment is unknown, not failed and not paid")

	say("\n4. Restart, reload and recover the same receipt")
	if err := s.StartService(ctx, harness.Options{}); err != nil {
		return err
	}
	sent := s.Proxy.Sent()
	if _, err := d.SubmitRaw(v, sig); err != nil { // one click was apparently too few
		return err
	}
	got, err := d.Wait("buy-17")
	if err != nil {
		return err
	}
	if got.State != service.Confirmed || got.OperationHash != v.OperationHash || s.Proxy.Sent() != sent {
		return fmt.Errorf("recovery went wrong: %+v", got)
	}
	say("   %s: same operation %s", got.State, got.OperationHash)
	say("   transaction %s in block %d; the retry submitted nothing", got.Transaction, got.Block)
	if err := money(d); err != nil {
		return err
	}

	say("\n5. Try 7.500001 with 7.50 left")
	_, err = d.Quote(harness.Pay("buy-18", "7500001"))
	if err := declined("over limit", err, "over_daily_limit"); err != nil {
		return err
	}

	say("\n6. Allow a session up to 5.00 TEST6 to shop-1, use it, then revoke it")
	key, id, err := d.Grant("5000000", 3600)
	if err != nil {
		return err
	}
	use := service.Terms{RequestID: "session-1", Action: "sessionPay", Token: "TEST6", Recipient: "shop-1", Amount: "1000000", SessionID: id}
	q, err := d.Quote(use)
	if err != nil {
		return err
	}
	if _, err := d.SubmitRaw(q, key.SignSession(q.OperationHash)); err != nil {
		return err
	}
	if _, err := d.Wait("session-1"); err != nil {
		return err
	}
	say("   session paid 1.00 without a passkey prompt")
	if _, err := d.Run(service.Terms{Action: "revokeSession", SessionID: id}, d.Owner); err != nil {
		return err
	}
	use.RequestID = "session-2"
	_, err = d.Quote(use)
	if err := declined("revoked session", err, "session_inactive"); err != nil {
		return err
	}

	say("\n7. Lose the device: recover on a second one that has only the backup passkey")
	second := s.NewDevice("pk_test_acme")
	if err := second.Login(d.Backup); err != nil {
		return err
	}
	x, y := second.Owner.XY()
	if _, err := second.Run(service.Terms{Action: "startRecovery", CredentialID: second.Owner.ID, X: x.Hex(), Y: y.Hex()}, d.Backup); err != nil {
		return err
	}
	_, err = second.Quote(service.Terms{Action: "finalizeRecovery"})
	if err := declined("early finish", err, "recovery_not_ready"); err != nil {
		return err
	}
	if err := s.Control("advance", map[string]any{"seconds": 86400}); err != nil {
		return err
	}
	say("   simulated clock moved 24 hours")
	if _, err := second.Run(service.Terms{Action: "finalizeRecovery"}, d.Backup); err != nil {
		return err
	}
	if q, err = second.Quote(harness.Pay("buy-19", "1000000")); err != nil {
		return err
	}
	_, err = second.Submit(q, d.Owner)
	if err := declined("old owner", err, "assertion_rejected"); err != nil {
		return err
	}
	if _, err := second.Submit(q, second.Owner); err != nil {
		return err
	}
	if _, err := second.Wait("buy-19"); err != nil {
		return err
	}
	say("   the new passkey paid 1.00 from the same account %s", second.Account)
	if err := money(second); err != nil {
		return err
	}
	say("\nDone. Log and database were in %s and are now removed.", filepath.Base(dir))
	return nil
}

// units formats a six-decimal balance and keeps at least two decimal places.
func units(base string) string {
	for len(base) < 7 {
		base = "0" + base
	}
	whole, frac := base[:len(base)-6], base[len(base)-6:]
	for len(frac) > 2 && frac[len(frac)-1] == '0' {
		frac = frac[:len(frac)-1]
	}
	return whole + "." + frac
}
