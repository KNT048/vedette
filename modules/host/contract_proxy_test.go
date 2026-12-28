package host_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// proxy.set stores the proxy, gives it to the next apt-get and to the distribution's units, reads back through GET /v1/state/proxy, and
// leaves its password in no audit line, run or log of the server; removing it takes all of it back.
func TestContract_Proxy_SetReadAndRemove(t *testing.T) {
	t.Parallel()
	e := startSys(t)
	const pw = "s3cret-Word"
	set := api.ProxySetArgs{ProxySettings: api.ProxySettings{Host: "10.0.0.5", Port: 3128, Username: "box", Password: pw, Bypass: []string{"corp.example"}, ChangedBy: "admin@example.com"}, PasswordSalt: "00112233445566778899aabbccddeeff"}
	if r := result[api.ProxySetResult](t, e.ok(t, api.CmdProxySet, set)); !r.On {
		t.Fatal("not on")
	}
	got, err := e.h.Client.StateProxy(t.Context())
	if err != nil || got.Password != pw || got.Host != "10.0.0.5" || got.ChangedAt.IsZero() || got.ChangedBy != "admin@example.com" {
		t.Fatalf("read back: %s, %v", got.Host, err)
	}
	if n := e.m.Calls("systemctl"); !slices.ContainsFunc(n, func(a []string) bool { return slices.Equal(a, []string{"daemon-reload"}) }) {
		t.Errorf("systemd was not reloaded: %q", n)
	}
	if b, err := e.m.ReadRoot("etc/systemd/system/podman.service.d/50-vedette-proxy.conf"); err != nil || strings.Contains(b, pw) {
		t.Errorf("the drop-in: %v", err)
	}
	page, err := e.h.Client.Audit(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, a := range page.Records {
		line := string(mustJSONBytes(a))
		if strings.Contains(line, pw) || strings.Contains(line, set.PasswordSalt) {
			t.Fatalf("the audit line holds the password or its salt: %s", line)
		}
		seen = seen || strings.Contains(line, api.CmdProxySet)
	}
	if !seen {
		t.Error("the change is not audited")
	}
	_ = filepath.WalkDir(e.m.State, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), "proxy.") {
			return err
		}
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), pw) { //nolint:gosec // G304: a file of the test's own folder
			t.Errorf("%s holds the password", p)
		}
		return nil
	})
	if r := result[api.ProxySetResult](t, e.ok(t, api.CmdProxySet, api.ProxySetArgs{})); r.On {
		t.Fatal("still on")
	}
	if got, err := e.h.Client.StateProxy(t.Context()); err != nil || got.On() {
		t.Fatalf("after the removal: %v, %v", got.On(), err)
	}
	if _, err := e.m.ReadRoot("etc/systemd/system/podman.service.d/50-vedette-proxy.conf"); err == nil {
		t.Error("the drop-in is still there")
	}
}
