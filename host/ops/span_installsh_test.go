package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The SPAN file net.span writes on a box whose network was not handed over goes at --uninstall. Only a plain file goes: a symlink
// at that name is not the host's.
func TestInstallSh_TheSPANFileGoesAtUninstall(t *testing.T) {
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

	// --uninstall drops it; the install never does (it changes nothing of the network).
	if strings.Contains(installShFunc(t, "do_install"), "drop_span") {
		t.Fatal("the install drops the SPAN file")
	}
	if !strings.Contains(installShFunc(t, "do_uninstall"), "\tdrop_span\n") {
		t.Fatal("--uninstall does not drop the SPAN file")
	}
}
