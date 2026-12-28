package api

import (
	"net/url"
	"strings"
	"testing"
)

const testCA = `-----BEGIN CERTIFICATE-----
MIIBfTCCASOgAwIBAgIUQ1CEoG0EmGqQ0Wjz0n4mSx1yN1owCgYIKoZIzj0EAwIw
`

func TestProxySettingsCheck(t *testing.T) {
	t.Parallel()
	ok := ProxySettings{Host: "proxy.example.com", Port: 3128}
	for name, p := range map[string]ProxySettings{
		"none": {}, "name": ok, "address": {Host: "10.0.0.5", Port: 8080}, "ipv6": {Host: "fd00::5", Port: 8080}, "one label": {Host: "proxy", Port: 1},
		"sign-in":              {Host: "proxy", Port: 3128, Username: `ACME\svc-box`, Password: `p@:/?#[]%"' é`}, //nolint:gosec // G101: test data
		"sign-in, no password": {Host: "proxy", Port: 3128, Username: "box"},
		"bypass":               {Host: "proxy", Port: 3128, Bypass: []string{"corp.example", "10.0.0.0/8", "192.168.1.9", "fd00::/8"}},
	} {
		if f, why := p.Check(); f != "" {
			t.Errorf("%s refused: %s %s", name, f, why)
		}
	}
	for name, tc := range map[string]struct {
		p     ProxySettings
		field string
	}{
		"scheme":              {ProxySettings{Host: "http://proxy", Port: 3128}, "host"},
		"port in the host":    {ProxySettings{Host: "proxy:3128", Port: 3128}, "host"},
		"half an address":     {ProxySettings{Host: "10.0.5", Port: 3128}, "host"},
		"zone":                {ProxySettings{Host: "fe80::1%eth0", Port: 3128}, "host"},
		"line break":          {ProxySettings{Host: "proxy\nx", Port: 3128}, "host"},
		"no host":             {ProxySettings{Port: 3128}, "host"},
		"port 0":              {ProxySettings{Host: "proxy"}, "port"},
		"port 65536":          {ProxySettings{Host: "proxy", Port: 65536}, "port"},
		"colon in the user":   {ProxySettings{Host: "proxy", Port: 1, Username: "a:b"}, "username"},
		"password alone":      {ProxySettings{Host: "proxy", Port: 1, Password: "x"}, "username"},
		"break in a password": {ProxySettings{Host: "proxy", Port: 1, Username: "u", Password: "a\r\nX: y"}, "password"},
		"bypass with a port":  {ProxySettings{Host: "proxy", Port: 1, Bypass: []string{"a.example:443"}}, "bypass"},
		"bypass with a comma": {ProxySettings{Host: "proxy", Port: 1, Bypass: []string{"a.example,b.example"}}, "bypass"},
		"no certificate":      {ProxySettings{Host: "proxy", Port: 1, CAPEM: "hello"}, "ca_pem"},
		"cut certificate":     {ProxySettings{Host: "proxy", Port: 1, CAPEM: testCA}, "ca_pem"},
		"private key":         {ProxySettings{Host: "proxy", Port: 1, CAPEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}, "ca_pem"},
	} {
		if f, why := tc.p.Check(); f != tc.field || why == "" {
			t.Errorf("%s: field %q (%s), want %q", name, f, why, tc.field)
		}
	}
}

// Other programs read the address from an environment file: every character of the password must survive, and none may end the value.
func TestProxyURLKeepsThePassword(t *testing.T) {
	t.Parallel()
	p := ProxySettings{Host: "10.0.0.5", Port: 3128, Username: `ACME\svc`, Password: `a:b@c/d?e#f%g h"$'\é`} //nolint:gosec // G101: test data
	u, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	if u.Host != "10.0.0.5:3128" || u.User.Username() != p.Username || pw != p.Password {
		t.Fatalf("read back %q %q %q", u.Host, u.User.Username(), pw)
	}
	if strings.ContainsAny(p.URL(), " \"'\\\n") {
		t.Fatalf("a character that ends the value: %q", p.URL())
	}
	if v6 := (ProxySettings{Host: "fd00::5", Port: 8080}).URL(); v6 != "http://[fd00::5]:8080" {
		t.Fatalf("IPv6: %q", v6)
	}
	if (ProxySettings{}).URL() != "" {
		t.Fatal("no proxy has an address")
	}
}
