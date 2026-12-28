package channel

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/knt048/vedette/core/outproxy"
)

// Without a proxy the messaging services are reached as before: also one that answers over HTTP/2.
func TestOutboundClientWithoutAProxySpeaksHTTP2(t *testing.T) {
	t.Parallel()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) })) //nolint:gosec // G705: a test server
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	c := OutboundClient(outproxy.New(nil))
	c.Transport = c.Transport.(*outproxy.Transport).With(func(h *http.Transport) { //nolint:forcetypeassert // OutboundClient's own
		if h.TLSClientConfig == nil {
			h.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		h.TLSClientConfig.RootCAs = pool
	})
	resp, err := c.Get(s.URL) //nolint:noctx // a local test server
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "HTTP/2.0" {
		t.Fatalf("%q, %v", b, err)
	}
}
