package ops

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// The variables of the proxy reach what downloads and nothing else: podman hands its own proxy variables to every container it creates.
func TestProxyVariablesReachOnlyDownloads(t *testing.T) {
	t.Parallel()
	state, root := t.TempDir(), t.TempDir()
	p := api.ProxySettings{Host: "10.0.0.5", Port: 3128, Username: "box", Password: "p w", Bypass: []string{"corp.example"}}
	if err := WriteProxy(state, root, p); err != nil {
		t.Fatal(err)
	}
	podman, apt := proxyEnvOf(state, podmanDownloads), proxyEnvOf(state, aptDownloads)
	want := []string{"http_proxy=http://box:p%20w@10.0.0.5:3128", "https_proxy=http://box:p%20w@10.0.0.5:3128",
		"no_proxy=localhost,127.0.0.1,::1,.local,.lan,.internal,.home.arpa,corp.example"}
	for _, args := range [][]string{{"pull", "-q", "x"}, {"build", "."}} {
		if got := podman(args); !slices.Equal(got, want) {
			t.Errorf("podman %s: %q", args[0], got)
		}
	}
	if got := apt([]string{"-q", "update"}); !slices.Equal(got, want) {
		t.Errorf("apt-get: %q", got)
	}
	for _, args := range [][]string{{"run", "x"}, {"create", "x"}, {"exec", "x"}, {"inspect", "x"}, {"compose", "up"}, nil} {
		if got := podman(args); got != nil {
			t.Errorf("podman %q got the proxy: %q", args, got)
		}
	}
	for _, b := range hostBinaries(state, "vedette-core.service", nil, 1) {
		if (b.ProxyEnv != nil) != (b.Name == binPodman || b.Name == binAptGet) {
			t.Errorf("%s: gets the proxy %v", b.Name, b.ProxyEnv != nil)
		}
	}
	for _, b := range applierBinaries(state, nil) {
		if (b.ProxyEnv != nil) != (b.Name == binAptGet) {
			t.Errorf("applier %s: gets the proxy %v", b.Name, b.ProxyEnv != nil)
		}
	}
}

func TestWriteProxyFilesAndTheirRemoval(t *testing.T) {
	t.Parallel()
	state, root := t.TempDir(), t.TempDir()
	p := api.ProxySettings{Host: "proxy.example", Port: 3128, Username: "box", Password: "secret-word"}
	if err := WriteProxy(state, root, p); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{proxyFile, proxyEnv} {
		st, err := os.Stat(filepath.Join(state, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", f, st, err)
		}
	}
	got, err := ReadProxy(state)
	if err != nil || got.Password != p.Password || got.Host != p.Host {
		t.Fatalf("read back %v, %v", got.Host, err)
	}
	drop := func(u string) string { return filepath.Join(root, "etc/systemd/system", u+".d", proxyDropIn) }
	for _, u := range proxyUnits {
		b, err := os.ReadFile(drop(u))
		if err != nil || !strings.Contains(string(b), "EnvironmentFile=-"+filepath.Join(state, proxyEnv)+"\n") || strings.Contains(string(b), "secret-word") {
			t.Errorf("%s: %q, %v", u, b, err)
		}
	}
	// the folder of a unit that holds somebody else's drop-in stays
	other := filepath.Join(filepath.Dir(drop(proxyUnits[0])), "10-admin.conf")
	if err := os.WriteFile(other, []byte("[Service]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteProxy(state, root, api.ProxySettings{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(state, proxyFile), filepath.Join(state, proxyEnv), drop(proxyUnits[0]), filepath.Dir(drop(proxyUnits[1]))} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", f, err)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("the administrator's drop-in: %v", err)
	}
	if got, err := ReadProxy(state); err != nil || got.On() {
		t.Fatalf("after the removal: %v, %v", got.On(), err)
	}
	if err := WriteProxy(state, root, api.ProxySettings{Host: "http://x", Port: 1}); err == nil {
		t.Error("settings that Check refuses were stored")
	}
}

func TestRedactAnAddressWithAPassword(t *testing.T) {
	t.Parallel()
	in := `{"MESSAGE":"proxyconnect tcp: http://box:p%20w@10.0.0.5:3128: refused, see https://example.com/a@b"}`
	if got := string(RedactJournalLine([]byte(in))); strings.Contains(got, "p%20w") || !strings.Contains(got, "@10.0.0.5:3128") || !strings.Contains(got, "https://example.com/a@b") {
		t.Fatalf("%s", got)
	}
}
