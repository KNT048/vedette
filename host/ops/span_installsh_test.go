package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The SPAN file net.span writes on a box whose network was not handed over goes when the network is handed over (netplan
// holds the SPAN card from then on, and the file would still win over netplan for its card) and at --uninstall. Only a
// plain file goes: a symlink at that name is not the host's.
func TestInstallSh_TheSPANFileGoesAtHandOverAndUninstall(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "05-vedette-span.network")
	run := func() string {
		t.Helper()
		out, err := runInstallShFns(t, dir, []string{"SPAN_FILE=" + f}, []string{"drop_span"}, `drop_span; printf '%s|%s\n' "$span_dropped" "$span_card"`)
		if err != nil {
			t.Fatalf("drop_span: %v\n%s", err, out)
		}
		return strings.TrimSpace(out)
	}
	if got := run(); got != "|" {
		t.Fatalf("no file: %q", got)
	}
	if err := os.WriteFile(f, []byte("[Match]\nName=eth1\n\n[Network]\nDHCP=no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "1|eth1" {
		t.Fatalf("the host's file: %q", got)
	}
	if _, err := os.Lstat(f); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
	target := filepath.Join(dir, "customer.network")
	if err := os.WriteFile(target, []byte("[Match]\nName=eth1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, f); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "|" {
		t.Fatalf("a symlink: %q", got)
	}
	if _, err := os.Lstat(f); err != nil {
		t.Fatalf("the symlink was removed: %v", err)
	}

	// The hand-over drops it only once netplan generate took the new file (a refused hand-over leaves the box as it was), and
	// --uninstall drops it too.
	h := installShFunc(t, "handover")
	gen, drop := strings.Index(h, "if ! netplan generate; then"), strings.Index(h, "\tdrop_span\n")
	if gen < 0 || drop < gen {
		t.Fatalf("handover does not drop the SPAN file after netplan generate:\n%s", h)
	}
	if !strings.Contains(installShFunc(t, "do_uninstall"), "\tdrop_span\n") {
		t.Fatal("--uninstall does not drop the SPAN file")
	}
}
