package api

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The box's way to the Internet through a proxy (spec 6.20). The host keeps it, in a file only root reads, because the programs the host
// starts need it (podman, apt) and because it belongs to the machine and its network, not to core's data: a restored backup never brings
// another network's proxy. Core reads it with GET /v1/state/proxy for its own connections and changes it with proxy.set.

// CmdProxySet is proxy.set.
const CmdProxySet = "proxy.set"

// Limits of ProxySettings.
const (
	MaxProxyBypass = 50
	MaxProxyCA     = 64 << 10
	maxProxyCerts  = 20
)

// ProxySettings is the proxy; the zero value is none. It is the body of GET /v1/state/proxy, password included: the socket answers core
// and root only.
type ProxySettings struct {
	Host     string `json:"host"`     // a name or an address, without a scheme; "": no proxy
	Port     int    `json:"port"`     // 1 to 65535
	Username string `json:"username"` // "": the proxy asks for no sign-in
	Password string `json:"password"`
	// Bypass are the hosts reached without the proxy: a name (its sub-names too), an address or a CIDR.
	Bypass []string `json:"bypass"`
	// CAPEM is the company's certificate authority, for a proxy that opens encrypted connections.
	CAPEM     string    `json:"ca_pem"`
	ChangedAt time.Time `json:"changed_at,omitzero"`
	ChangedBy string    `json:"changed_by,omitempty"` // the actor of the command; "install.sh"
}

// ProxySetArgs are the args of proxy.set.
type ProxySetArgs struct {
	ProxySettings
	// PasswordSalt is random: the audit line keeps a digest of the args, and without it a short password could be guessed from the digest.
	// Its name holds "password", so the line itself never shows it.
	PasswordSalt string `json:"password_salt"`
}

// ProxySetResult is the result of proxy.set.
type ProxySetResult struct {
	On bool `json:"on"`
}

// On reports whether a proxy is set.
func (p ProxySettings) On() bool { return p.Host != "" }

var (
	proxyNameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}|[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	digitsRE    = regexp.MustCompile(`^[0-9.]+$`)
)

func proxyName(s string) bool {
	return len(s) <= 253 && proxyNameRE.MatchString(s) && !strings.HasSuffix(s, "-") && !digitsRE.MatchString(s)
}

// Check says which field is wrong and why, "" when the settings can be used.
func (p ProxySettings) Check() (field, why string) {
	if !p.On() {
		if p.Port != 0 || p.Username != "" || p.Password != "" || len(p.Bypass) > 0 || p.CAPEM != "" {
			return "host", "Enter the proxy's name or IP address."
		}
		return "", ""
	}
	if ip, err := netip.ParseAddr(p.Host); err != nil && !proxyName(p.Host) || err == nil && ip.Zone() != "" {
		return "host", "Enter only the proxy's name or IP address, without http:// and without the port."
	}
	if p.Port < 1 || p.Port > 65535 {
		return "port", "The port is a number from 1 to 65535 (often 3128 or 8080)."
	}
	if len(p.Username) > 128 || strings.ContainsFunc(p.Username, unicode.IsControl) || strings.Contains(p.Username, ":") {
		return "username", "The user name has at most 128 characters and no colon."
	}
	if len(p.Password) > 256 || strings.ContainsFunc(p.Password, unicode.IsControl) {
		return "password", "The password has at most 256 characters, without line breaks."
	}
	if p.Password != "" && p.Username == "" {
		return "username", "Enter the user name that belongs to the password."
	}
	if len(p.Bypass) > MaxProxyBypass {
		return "bypass", "At most " + strconv.Itoa(MaxProxyBypass) + " addresses are reached without the proxy."
	}
	for _, b := range p.Bypass {
		_, aerr := netip.ParseAddr(b)
		_, perr := netip.ParsePrefix(b)
		if aerr != nil && perr != nil && !proxyName(b) {
			return "bypass", "Enter names, IP addresses or networks such as 10.0.0.0/8, one per line, without http:// and without a port."
		}
	}
	if p.CAPEM != "" && !certsOnly(p.CAPEM) {
		return "ca_pem", "Paste the certificate as text that starts with -----BEGIN CERTIFICATE-----, without a private key."
	}
	return "", ""
}

// certsOnly: PEM text that holds certificates and nothing else (a private key pasted with them is refused, never stored).
func certsOnly(s string) bool {
	if len(s) > MaxProxyCA {
		return false
	}
	rest, n := []byte(s), 0
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return n > 0 && !strings.Contains(string(rest), "-----BEGIN")
		}
		if n++; b.Type != "CERTIFICATE" || n > maxProxyCerts {
			return false
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return false
		}
	}
}

// URL is the proxy as other programs take it, the user name and password percent-encoded. It holds the password.
func (p ProxySettings) URL() string {
	if !p.On() {
		return ""
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(p.Host, strconv.Itoa(p.Port))}
	if p.Username != "" {
		u.User = url.UserPassword(p.Username, p.Password)
	}
	return u.String()
}

// NoProxy is the no_proxy list of other programs: this machine, names that never exist on the Internet, and Bypass.
func (p ProxySettings) NoProxy() string {
	return strings.Join(slices.Concat([]string{"localhost", "127.0.0.1", "::1", ".local", ".lan", ".internal", ".home.arpa"}, p.Bypass), ",")
}
