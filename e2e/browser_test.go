// Package e2e tests the wallet in Chrome with virtual authenticators. Start the stack with make serve.
// Tests skip unless E2E_CHROME points to Chrome. The Windows helper is run-from-windows.sh.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
)

type browser struct {
	t    *testing.T
	name string
	ctx  context.Context
	axe  string
	out  string

	mu       sync.Mutex
	problems []string
	lost     int
}

// open launches Chrome with a fresh profile that the test removes when it finishes.
func open(t *testing.T, name, url string) *browser {
	t.Helper()
	dir, err := os.MkdirTemp("", "p4-chrome-"+name+"-")
	if err != nil {
		t.Fatal(err)
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(os.Getenv("E2E_CHROME")), chromedp.UserDataDir(dir), chromedp.WindowSize(420, 900))
	actx, stopAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	ctx, stopTab := chromedp.NewContext(actx)
	b := &browser{t: t, name: name, ctx: ctx, out: os.Getenv("E2E_OUT")}
	t.Cleanup(func() {
		if err := chromedp.Cancel(ctx); err != nil {
			t.Logf("close %s: %v", name, err)
		}
		stopTab()
		stopAlloc()
		for range 50 { // Windows releases profile files shortly after the process ends
			if err = os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Logf("could not remove %s: %v", dir, err)
	})
	src, err := os.ReadFile(os.Getenv("E2E_AXE"))
	if err != nil {
		t.Fatalf("E2E_AXE: %v", err)
	}
	b.axe = string(src)
	if err := chromedp.Do(ctx); err != nil { // start Chrome without a timeout so it stays open for the whole test
		t.Fatalf("start Chrome: %v", err)
	}
	err = chromedp.Listen(ctx, func(ev any) {
		switch e := ev.(type) {
		case *runtime.EventExceptionThrown:
			b.problem("exception: " + e.ExceptionDetails.Text)
		case *cdplog.EventEntryAdded:
			if e.Entry.Source == cdplog.EntrySourceSecurity {
				b.problem("security log: " + e.Entry.Text)
			}
		case *fetch.EventRequestPaused:
			b.mu.Lock()
			b.lost++
			b.mu.Unlock()
			go chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: e.RequestID, ErrorReason: network.ErrorReasonConnectionReset})
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	call(b, webauthn.Enable, webauthn.EnableParams{})
	b.run(chromedp.Navigate(url), visible("#start"))
	return b
}

func (b *browser) problem(s string) { b.mu.Lock(); b.problems = append(b.problems, s); b.mu.Unlock() }

const patience = 25 * time.Second

func (b *browser) fail(err error) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, 5*time.Second)
	defer cancel()
	page, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`JSON.stringify({alert: document.getElementById("alert")?.textContent, busy: document.getElementById("busy")?.textContent,
		screen: [...document.querySelectorAll("section:not([hidden])")].map(s => s.id + ":" + (s.dataset.state ?? "") + " " + s.innerText.slice(0, 300))})`))
	b.t.Fatalf("%s: %v\n%s\nproblems: %v", b.name, err, page, b.problems)
}

func (b *browser) run(steps ...chromedp.Action[chromedp.Void]) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, patience)
	defer cancel()
	if err := chromedp.Do(ctx, steps...); err != nil {
		b.fail(err)
	}
}

func eval[T any](b *browser, js string, o ...chromedp.EvaluateOption) T {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, patience)
	defer cancel()
	v, err := chromedp.Run(ctx, chromedp.Evaluate[T](js, o...))
	if err != nil {
		b.fail(fmt.Errorf("evaluate %.80s: %w", js, err))
	}
	return v
}

func call[P, R any](b *browser, c cdp.Command[P, R], params P) R {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, patience)
	defer cancel()
	r, err := chromedp.Call(ctx, c, params)
	if err != nil {
		b.fail(fmt.Errorf("%s: %w", c.Method, err))
	}
	return r
}

func visible(sel string) chromedp.Action[chromedp.Void] {
	return chromedp.WaitVisible(chromedp.CSS(sel))
}
func hidden(sel string) chromedp.Action[chromedp.Void] {
	return chromedp.WaitNotVisible(chromedp.CSS(sel))
}

// until polls a JavaScript condition.
func (b *browser) until(js string) {
	b.t.Helper()
	for end := time.Now().Add(patience); !eval[bool](b, js); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			b.fail(fmt.Errorf("never became true: %s", js))
		}
	}
}

func (b *browser) idle() {
	b.t.Helper()
	b.until(`document.getElementById("busy")?.textContent === "" && !document.querySelector("button:disabled")`)
}

func (b *browser) authenticator(transport webauthn.AuthenticatorTransport) webauthn.AuthenticatorID {
	b.t.Helper()
	return call(b, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{Options: &webauthn.VirtualAuthenticatorOptions{
		Protocol: webauthn.AuthenticatorProtocolCtap2, Transport: transport, HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true}}).AuthenticatorID
}

func (b *browser) presence(id webauthn.AuthenticatorID, on bool) {
	b.t.Helper()
	call(b, webauthn.SetAutomaticPresenceSimulation, webauthn.SetAutomaticPresenceSimulationParams{AuthenticatorID: id, Enabled: on})
}

func (b *browser) reload(sel string) { b.t.Helper(); b.run(chromedp.Reload(), visible(sel)); b.idle() }

func (b *browser) click(id string) {
	b.t.Helper()
	b.idle()
	b.run(chromedp.Click(chromedp.CSS("#"+id), chromedp.NodeVisible))
}

// screen waits for the heading to get focus and checks accessibility in both themes.
func (b *browser) screen(id string) {
	b.t.Helper()
	b.run(visible("#" + id))
	b.idle()
	if focus := eval[string](b, `document.activeElement?.closest("section")?.id + " " + document.activeElement?.tagName`); focus != id+" H1" {
		b.t.Errorf("%s: focus is on %q, want the heading of %s", b.name, focus, id)
	}
	for _, theme := range []string{"light", "dark"} {
		call(b, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: theme}}})
		eval[int](b, b.axe+"; 0")
		out := eval[string](b, `axe.run(document, {resultTypes: ["violations"]}).then(r => JSON.stringify({passes: r.passes.length, violations: r.violations.map(v => v.id + ": " + v.nodes.map(n => n.html).join(" | "))}))`, chromedp.EvalAwaitPromise)
		var r struct {
			Passes     int
			Violations []string
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil || r.Passes == 0 {
			b.t.Fatalf("axe did not run: %v %s", err, out)
		}
		for _, v := range r.Violations {
			b.t.Errorf("accessibility: %s %s: %s", id, theme, v)
		}
		axeRuns++
	}
	if b.out != "" {
		ctx, cancel := context.WithTimeout(b.ctx, patience)
		defer cancel()
		img, err := chromedp.Run(ctx, chromedp.FullScreenshot(85))
		if err != nil {
			b.fail(err)
		}
		shots++
		if err := os.WriteFile(filepath.Join(b.out, fmt.Sprintf("%02d-%s-%s.jpg", shots, b.name, id)), img, 0o600); err != nil {
			b.t.Error(err)
		}
	}
}

var axeRuns, shots int

func (b *browser) text(id string) string {
	b.t.Helper()
	return eval[string](b, fmt.Sprintf(`document.getElementById(%q).innerText`, id))
}

func (b *browser) wantText(id string, parts ...string) {
	b.t.Helper()
	s := b.text(id)
	for _, p := range parts {
		if !strings.Contains(s, p) {
			b.t.Fatalf("%s: #%s lacks %q:\n%s", b.name, id, p, s)
		}
	}
}

func (b *browser) state(want string) {
	b.t.Helper()
	b.run(visible(fmt.Sprintf(`#result[data-state=%q]`, want)))
}

func (b *browser) wantAlert(part string) {
	b.t.Helper()
	b.until(`document.getElementById("alert")?.textContent !== ""`)
	b.idle()
	b.wantText("alert", part)
}

// confirm approves the current request and returns home once it succeeds.
func (b *browser) confirm() {
	b.t.Helper()
	b.click("confirm")
	b.state("confirmed")
	b.click("done")
}

func (b *browser) amount(v string) {
	b.t.Helper()
	b.run(chromedp.SetValue(chromedp.CSS("#amount"), ""), chromedp.SendKeys(chromedp.CSS("#amount"), v+"\r"))
	b.screen("disclosure")
}

func (b *browser) field(name string) string {
	b.t.Helper()
	return eval[string](b, fmt.Sprintf(`[...document.querySelectorAll("#approve:not([hidden]) dt, #result:not([hidden]) dt")].find(e => e.textContent === %q)?.nextElementSibling.textContent ?? ""`, name))
}

func TestP4_05_BrowserJourney(t *testing.T) {
	if os.Getenv("E2E_CHROME") == "" {
		t.Skip("E2E_CHROME is not set; run e2e/run-from-windows.sh")
	}
	url := os.Getenv("E2E_URL")
	first := open(t, "phone", url)
	step := func(s string) { t.Helper(); t.Logf("observed in Chrome: %s", s) }

	platform := first.authenticator(webauthn.AuthenticatorTransportInternal)
	first.screen("start")
	first.click("create")
	first.screen("backup")
	step("owner passkey created and account opened")

	// Enroll the backup on a separate security key. Only that key should answer during setup.
	key := first.authenticator(webauthn.AuthenticatorTransportUsb)
	first.presence(platform, false)
	first.click("add-backup")
	first.screen("approve")
	first.wantText("approve-title", "backup")
	first.presence(key, false) // put the security key away so only the phone answers
	first.presence(platform, true)
	first.confirm()
	first.screen("home")
	first.wantText("balance", "40.00")
	first.wantText("left", "20.00")
	step("backup passkey proved, approved by the owner and set on chain")

	// Drop every payment response. After a reload, the page should find the original receipt.
	first.amount("12.50")
	first.click("decline")
	first.screen("approve")
	first.wantText("preview", "12.50 TEST6", "0x5000000000000000000000000000000000000001", "local-a, chain 1337 (simulated)", "Local test sponsor", "2030-01-0")
	if fee := first.field("Fee you pay"); fee != "0" {
		t.Fatalf("fee %q", fee)
	}
	op := first.field("Operation")
	call(first, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: "*/v1/operations*", RequestStage: fetch.RequestStageResponse}}})
	first.click("confirm")
	first.state("unknown")
	first.wantText("result-text", "Do not repeat it")
	call(first, fetch.Disable, cdp.Empty{})
	first.run(chromedp.Reload())
	first.state("confirmed")
	first.screen("result")
	if got := first.field("Operation"); got != op || len(op) != 66 {
		t.Fatalf("recovered %q, approved %q", got, op)
	}
	if tx := first.field("Transaction"); len(tx) != 66 || tx == op {
		t.Fatalf("transaction %q", tx)
	}
	if first.field("Balance") != "27.50 TEST6" || first.field("Left today") != "7.50 TEST6" {
		t.Fatalf("balance %q left %q", first.field("Balance"), first.field("Left today"))
	}
	first.mu.Lock()
	lost := first.lost
	first.mu.Unlock()
	if lost == 0 {
		t.Fatal("no response was lost, the reload proved nothing")
	}
	first.click("done")
	first.run(visible("#home"))
	step(fmt.Sprintf("%d answers lost, page reloaded, same operation %s recovered; 27.50 left, 7.50 allowance", lost, op))

	first.amount("7.500001")
	first.click("decline")
	first.wantAlert("7.50 TEST6 today")
	step("7.500001 declined")

	first.click("refuse")
	first.amount("1.00")
	first.click("share")
	first.wantAlert("sponsor said no")
	first.reload("#home")
	first.click("refuse") // the toggle resets on reload, so click twice to turn refusal off
	first.click("refuse")
	first.idle()
	if eval[string](first, `document.getElementById("refuse").getAttribute("aria-pressed")`) != "false" {
		t.Fatal("sponsor still refuses")
	}
	first.wantText("balance", "27.50")
	step("sponsor refusal charged nothing")

	first.click("grant")
	first.screen("approve")
	first.wantText("preview", "5.00 TEST6 in total")
	first.confirm()
	first.screen("home")
	first.click("session-pay")
	first.state("confirmed")
	first.click("done")
	first.run(visible("#active-session"))
	first.wantText("balance", "26.50")
	first.click("revoke")
	first.screen("approve")
	first.confirm()
	first.run(visible("#home"), hidden("#active-session"))
	step("session paid 1.00 without a passkey prompt, then was revoked")

	// Start another Chrome profile on a second device. Bring only the security key.
	creds := call(first, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: key}).Credentials
	if len(creds) != 1 {
		t.Fatalf("security key holds %d credentials", len(creds))
	}
	moved := creds[0]
	second := open(t, "laptop", url)
	carried := second.authenticator(webauthn.AuthenticatorTransportUsb)
	// Use a plain map to omit a field the generated struct always sends and this authenticator rejects.
	call(second, cdp.Command[map[string]any, cdp.Empty]{Method: webauthn.CommandAddCredential}, map[string]any{"authenticatorId": carried, "credential": map[string]any{
		"credentialId": moved.CredentialID, "isResidentCredential": true, "rpId": moved.RpID, "privateKey": moved.PrivateKey, "userHandle": moved.UserHandle, "signCount": moved.SignCount}})
	second.click("recover")
	second.screen("approve")
	second.wantText("approve-title", "Start passkey replacement")
	second.confirm()
	second.screen("home")
	if a, b := first.text("account"), second.text("account"); a != b || len(a) != 42 {
		t.Fatalf("accounts %s and %s", a, b)
	}
	first.reload("#recovery") // the owner is told and could cancel
	second.click("finish-recovery")
	second.wantAlert("24 hour delay is not over")
	second.click("advance")
	second.screen("home")
	second.click("finish-recovery")
	second.screen("approve")
	second.confirm()
	second.run(visible("#home"), hidden("#recovery"))
	step("second device replaced the owner after the simulated 24 hours")

	second.amount("20.00")
	second.click("decline")
	second.screen("approve")
	second.confirm()
	second.run(visible("#home"))
	second.wantText("balance", "6.50")
	second.wantText("left", "0.00")
	first.reload("#start")
	first.wantAlert("no longer has access")
	step("the new passkey paid 20.00 on the new day; the first device is signed out")

	for _, b := range []*browser{first, second} {
		b.mu.Lock()
		if len(b.problems) > 0 {
			t.Errorf("%s: %v", b.name, b.problems)
		}
		b.mu.Unlock()
	}
	version := eval[string](second, `navigator.userAgentData.brands.map(b => b.brand + " " + b.version).join(", ")`)
	summary, _ := json.Marshal(map[string]any{"browser": version, "axeRuns": axeRuns, "screensInBothThemes": axeRuns / 2})
	t.Logf("accessibility: axe-core found no violations; %s", summary)
}
