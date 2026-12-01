package domainfence

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// The token file of a public IP a person typed in: the file ProofPath served on the IP itself, http or https, whose whole content is
// the token (the ACME HTTP-01 model).

const (
	// ProofPath is where the token file of a typed IP is served.
	ProofPath = "/.well-known/vedette-verify.txt"
	// ProofMaxBody bounds what is read of the file: a token is 16 digits.
	ProofMaxBody = 512
	// ProofTimeout bounds one request of the file.
	ProofTimeout   = 5 * time.Second
	proofRedirects = 3
)

// TokenInFile says whether the body of a proof file is the token (alone, or as vedette-verify=<token>).
func TokenInFile(body []byte, token string) bool {
	if len(body) > ProofMaxBody || token == "" {
		return false
	}
	v := strings.TrimSpace(string(body))
	return v == token || v == "vedette-verify="+token
}

// HTTPFetcher reads the token file: it dials the IP whatever the URL says, uses no proxy, takes no certificate as proof and follows a
// redirect only to the same IP.
type HTTPFetcher struct{}

// Fetch reads the file at rawURL from ip.
func (HTTPFetcher) Fetch(ctx context.Context, rawURL string, ip netip.Addr) ([]byte, error) {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("address %q: %w", addr, err)
			}
			d := net.Dialer{Timeout: ProofTimeout}
			return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port)) // the IP, never what a name or a redirect says
		},
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // the token in the file is the proof, not the certificate of a bare IP
		TLSHandshakeTimeout:   ProofTimeout,
		ResponseHeaderTimeout: ProofTimeout,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport: tr,
		Timeout:   ProofTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > proofRedirects {
				return errors.New("too many redirects")
			}
			if req.URL.Hostname() != ip.String() {
				return errors.New("redirected to another host")
			}
			if p := req.URL.Port(); (req.URL.Scheme != "http" && req.URL.Scheme != "https") || (p != "" && p != "80" && p != "443" && p != via[0].URL.Port()) {
				return errors.New("redirected to another port") // like ACME: only the web ports
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ProofMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer: %w", err)
	}
	return body, nil
}
