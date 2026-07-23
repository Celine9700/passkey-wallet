package tests

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"passkeywallet/internal/harness"
)

func command(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func TestP4_02_SDKDrivesEveryAction(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	out := command(t, filepath.Join(root, "sdk"), "node", "test/live.mjs", s.URL, filepath.Join(s.Dir, "profile.json"))
	if !strings.Contains(out, "live SDK run finished") {
		t.Fatal(out)
	}
}

// The sample app should work in an empty directory with just the SDK tarball.
func TestP4_02_CleanSampleAppImportsPackagedSDK(t *testing.T) {
	t.Parallel()
	s := start(t, harness.Options{})
	app := t.TempDir()
	command(t, filepath.Join(root, "sdk"), "npm", "pack", "--ignore-scripts", "--pack-destination", app)
	for _, f := range []string{"package.json", "index.mjs", "authenticator.mjs"} {
		b, err := os.ReadFile(filepath.Join(root, "sample", f))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(app, f), b, 0o600))
	}
	tarballs, err := filepath.Glob(filepath.Join(app, "*.tgz"))
	must(t, err)
	if len(tarballs) != 1 {
		t.Fatalf("tarballs: %v", tarballs)
	}
	command(t, app, "npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline", tarballs[0])
	out := command(t, app, "node", "index.mjs", s.URL, filepath.Join(s.Dir, "profile.json"))
	for _, want := range []string{"pay 12.50 TEST6", "(simulated), fee 0", "membership disclosure: declined", "confirmed: operation 0x", "balance 27.50, allowance left 7.50", "7.500001 declined: over_daily_limit"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	t.Log("\n" + out)
}
