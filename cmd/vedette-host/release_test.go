package main

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// vedette-host -release-network: whatever happens it ends without an error (a package removal never fails because of it) and says
// what it did on one line. What it removes, and that it keeps the choice and consent, is tested in modules/host
// (TestContract_NetRelease_*) on a fake root; here only the ways it ends before it touches anything (a test must never run the removal on the real /etc).

func releaseBox(t *testing.T) recoverBox {
	t.Helper()
	return newRecoverBox(t)
}

func releaseArgs(b recoverBox, more ...string) []string {
	return append([]string{"-config", b.conf, "-state-dir", b.state, "-audit-log", b.audit, "-release-network"}, more...)
}

func TestReleaseNetworkNeverFailsWhateverIsWrong(t *testing.T) {
	t.Parallel()
	b := releaseBox(t)
	env, _ := testEnv(t)
	t.Run("no config", func(t *testing.T) {
		var out bytes.Buffer
		a := append(releaseArgs(b)[2:], "-config", filepath.Join(b.dir, "missing.conf"))
		if err := run(context.Background(), a, &out, env); err != nil || !strings.Contains(out.String(), "skipped") {
			t.Fatalf("%v %q", err, out.String())
		}
	})
	t.Run("not root", func(t *testing.T) {
		e := env
		e.euid = 1000
		var out bytes.Buffer
		if err := run(context.Background(), releaseArgs(b), &out, e); err != nil || !strings.Contains(out.String(), "skipped") {
			t.Fatalf("%v %q", err, out.String())
		}
	})
	t.Run("the daemon runs", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", b.sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		var out bytes.Buffer
		if err := run(context.Background(), releaseArgs(b), &out, env); err != nil || !strings.Contains(out.String(), "is running") {
			t.Fatalf("%v %q", err, out.String())
		}
	})
	t.Run("another flag is a misuse of the command line, not of the package", func(t *testing.T) {
		if err := run(context.Background(), releaseArgs(b, "-bootstrap"), &bytes.Buffer{}, env); err == nil {
			t.Fatal("accepted")
		}
	})
}
