// Package tests runs the network and service in separate processes so we can kill the service and reopen its SQLite files.
package tests

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"testing"

	"passkeywallet/internal/harness"
	"passkeywallet/internal/service"
)

var (
	ctx  = context.Background()
	root string
	bin  string
)

func TestMain(m *testing.M) {
	var err error
	if root, err = filepath.Abs(".."); err != nil {
		log.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "p4-bin-")
	if err != nil {
		log.Fatal(err)
	}
	if bin, err = harness.Build(root, dir); err != nil {
		log.Fatal(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func start(t *testing.T, o harness.Options) *harness.Stack {
	t.Helper()
	s, err := harness.Start(ctx, bin, root, t.TempDir(), o)
	must(t, err)
	t.Cleanup(func() {
		s.Stop()
		b, err := os.ReadFile(s.Log.Name())
		if err != nil {
			t.Error(err)
		}
		if bytes.Contains(b, []byte("DATA RACE")) || bytes.Contains(b, []byte("panic")) { // each process writes failures to its own log
			t.Error("a wallet process raced or panicked")
		}
		if t.Failed() {
			t.Logf("process log:\n%s", b)
		}
	})
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func enrolled(t *testing.T, s *harness.Stack, tenant string) *harness.Device {
	t.Helper()
	d := s.NewDevice(tenant)
	must(t, d.Enroll())
	return d
}

func wantCode(t *testing.T, err error, code string) *harness.Error {
	t.Helper()
	var e *harness.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
	return e
}

func wantState(t *testing.T, v *service.View, err error, state string) {
	t.Helper()
	must(t, err)
	if v.State != state {
		t.Fatalf("want %s, got %s (%s)", state, v.State, v.Reason)
	}
}

func wantFunds(t *testing.T, d *harness.Device, balance, left string) {
	t.Helper()
	st, err := d.State()
	must(t, err)
	if st.Balance != balance || st.RemainingToday != left {
		t.Fatalf("balance %s allowance %s, want %s and %s", st.Balance, st.RemainingToday, balance, left)
	}
}
