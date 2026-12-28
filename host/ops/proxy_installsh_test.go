package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// install.sh tries the way out before it changes anything and names what is wrong with the proxy; without a proxy it only says so.
func TestInstallSh_NamesTheProxysTrouble(t *testing.T) {
	const denied = "curl: (56) CONNECT tunnel failed, response 407"
	for _, tc := range []struct{ name, proxy, user, ca, code, message, head, want string }{
		{"no user name", "p:1", "", "", "56", denied, `Proxy-Authenticate: Basic realm="x"`, "asks for a user name and password: add --proxy-user"},
		{"wrong password", "p:1", "u", "", "56", denied, `Proxy-Authenticate: Basic realm="x"`, "did not accept the user name and password"},
		{"NTLM", "p:1", "u", "", "56", denied, "Proxy-Authenticate: Negotiate\nProxy-Authenticate: NTLM", "accepts only NTLM Negotiate sign-in"},
		{"blocked", "p:1", "", "", "56", "curl: (56) CONNECT tunnel failed, response 403", "", "does not let this box reach that site"},
		{"site down", "p:1", "", "", "56", "curl: (56) CONNECT tunnel failed, response 503", "", "The proxy could not reach that site"},
		{"no name", "p:1", "", "", "5", "curl: (5) Could not resolve proxy: p", "", "could not be resolved"},
		{"closed port", "p:1", "", "", "7", "curl: (7) Failed to connect", "", "p:1 does not answer"},
		{"not a proxy", "p:1", "", "", "56", "curl: (56) Proxy CONNECT aborted", "", "not as an HTTP proxy"},
		{"opens connections", "p:1", "", "", "60", "curl: (60) SSL certificate problem", "", "--proxy-ca FILE"},
		{"another authority", "p:1", "", "/ca.pem", "60", "curl: (60) SSL certificate problem", "", "/ca.pem did not sign"},
		{"no proxy", "", "", "", "6", "curl: (6) Could not resolve host: github.com", "", "WARNING: https://github.com does not answer this machine. If this network reaches the Internet only through a proxy, run again with --proxy HOST:PORT."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, tmp := t.TempDir(), t.TempDir()
			fakeProgram(t, dir, "curl", "exit 0\n")
			fakeProgram(t, dir, "apt-config", "exit 0\n")
			if err := os.WriteFile(filepath.Join(tmp, "in.head"), []byte("HTTP/1.1 407 X\n"+tc.head+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			url := ""
			if tc.proxy != "" {
				url = "http://" + tc.proxy
			}
			out, err := runInstallShFns(t, dir, []string{"TMP=" + tmp, "PROXY=" + tc.proxy, "PROXY_URL=" + url, "PROXY_USER=" + tc.user, "PROXY_CA=" + tc.ca, "proxy_proved=", "MSG=" + tc.message, "CODE=" + tc.code},
				[]string{"proxy_hint", "check_proxy"}, `die() { echo "ERROR: $*"; exit 1; }
web() { cp "$TMP/in.head" "$TMP/proxy.head"; echo "$MSG" >&2; return "$CODE"; }
check_proxy
`)
			if stops := err != nil; stops != (tc.proxy != "") || !strings.Contains(out, tc.want) {
				t.Errorf("stops %v: %s\nwant %q", stops, out, tc.want)
			}
		})
	}
}

// apt reports a mirror it cannot reach in its own words: the hint is the proxy's trouble, or the missing proxy.
func TestInstallSh_AptsWordsLeadToTheProxy(t *testing.T) {
	for _, tc := range []struct{ said, url, ca, want string }{
		{"E: Failed to fetch http://a/InRelease  407  Proxy Authentication Required [IP: 10.0.0.1 1]", "http://p:1", "", "asks for a user name"},
		{"E: Failed to fetch http://a/InRelease  403  Forbidden [IP: 10.0.0.1 1]", "http://p:1", "", "ask its administrator to allow it"},
		{"W: Failed to fetch http://a/InRelease  Temporary failure resolving 'a'", "", "", "run again with --proxy HOST:PORT"},
		{"E: Failed to fetch https://a/InRelease  Certificate verification failed", "http://p:1", "/ca.pem", "update-ca-certificates"},
		{"E: dpkg was interrupted", "", "", ""},
	} {
		dir, tmp := t.TempDir(), t.TempDir()
		fakeProgram(t, dir, "apt-config", "exit 0\n")
		if err := os.WriteFile(filepath.Join(tmp, "apt.err"), []byte(tc.said+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := runInstallShFns(t, dir, []string{"PROXY=p:1", "PROXY_USER=", "PROXY_URL=" + tc.url, "PROXY_CA=" + tc.ca, "F=" + filepath.Join(tmp, "apt.err")}, []string{"proxy_hint", "apt_hint"}, `apt_hint "$F"`)
		if err != nil || !strings.Contains(out, tc.want) || tc.want == "" && out != "" {
			t.Errorf("%s: %q, %v; want %q", tc.said, out, err, tc.want)
		}
	}
}

// A box that has a proxy uses it when install.sh runs again without --proxy; vedette-host keeps what it has.
func TestInstallSh_UsesTheProxyTheBoxHas(t *testing.T) {
	state := t.TempDir()
	if err := ops.WriteProxy(state, t.TempDir(), api.ProxySettings{Host: "10.0.0.5", Port: 3128, Username: `ACME\svc`, Password: "a@b c"}); err != nil { //nolint:gosec // G101: test data
		t.Fatal(err)
	}
	const show = `read_proxy; store_proxy; echo "$PROXY|$PROXY_URL|$PROXY_USER"`
	fns := []string{"kept_proxy", "read_proxy", "store_proxy"}
	env := func(dir string) []string {
		return []string{"HOST_STATE=" + dir, "PROXY=", "PROXY_URL=", "PROXY_USER=", "PROXY_CA=", "PROXY_PASSWORD_FILE=", "proxy_kept=", "HOST_BIN=false"}
	}
	out, err := runInstallShFns(t, t.TempDir(), env(state), fns, show)
	if err != nil || !strings.Contains(out, "using the proxy this box has, 10.0.0.5:3128,") || !strings.HasSuffix(out, "\n10.0.0.5:3128|http://ACME%5Csvc:a%40b%20c@10.0.0.5:3128|kept\n") {
		t.Errorf("%v: %s", err, out)
	}
	if out, err := runInstallShFns(t, t.TempDir(), env(t.TempDir()), fns, show); err != nil || out != "||\n" {
		t.Errorf("no proxy: %v: %s", err, out)
	}
}
