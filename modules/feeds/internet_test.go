package feeds

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/store"
)

// One cause for the box in place of the same error on every source, and gone with the first pull that works.
func TestInternetDownNamesOneCause(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fail := func(id, msg string, at time.Duration) {
		healthSQL(t, e.db, `UPDATE feeds_source SET enabled = 1, status = 'error', failures = 1, last_success = NULL, last_fetch = ?, error = ? WHERE id = ?`,
			store.FormatTS(envStart.Add(at)), msg, id)
	}
	down := func() *InternetDown {
		t.Helper()
		r, err := e.svc.Readiness(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return r.Internet
	}
	const refused = "The proxy did not accept the user name and password."
	fail(kevFeedID, refused, 0)
	if d := down(); d != nil {
		t.Fatalf("one site: %+v", d)
	}
	fail("nvd-kev", "The source answered HTTP 503.", time.Minute)
	if d := down(); d != nil {
		t.Fatalf("a source that answered: %+v", d)
	}
	for _, tc := range []struct{ msg, cause string }{
		{"Could not resolve services.nvd.nist.gov. Check the address.", refused}, // the proxy's own word says more
		{refused, refused},
	} {
		fail("nvd-kev", tc.msg, time.Minute)
		if d := down(); d == nil || d.Cause != tc.cause || !d.Since.Equal(envStart) || !slices.Contains(d.Feeds, kevFeedID) || !slices.Contains(d.Feeds, "nvd-kev") {
			t.Fatalf("%s: %+v", tc.msg, d)
		}
	}
	fail(kevFeedID, "Could not resolve www.cisa.gov. Check the address.", 0)
	fail("nvd-kev", "Could not resolve services.nvd.nist.gov. Check the address.", time.Minute)
	if d := down(); d == nil || d.Cause != causeNames {
		t.Fatalf("DNS: %+v", d)
	}
	fail("nvd-kev", "The source did not answer in time.", time.Minute)
	if d := down(); d == nil || d.Cause != causeSilent {
		t.Fatalf("silence: %+v", d)
	}
	// a proxy that keeps two sites out and lets others through: the box is not cut off
	const kept = "The proxy does not let this box reach %s (HTTP 403)."
	fail(kevFeedID, fmt.Sprintf(kept, "www.cisa.gov"), 0)
	fail("nvd-kev", fmt.Sprintf(kept, "services.nvd.nist.gov"), time.Minute)
	if d := down(); d == nil {
		t.Fatal("nothing at all gets through, and nothing is said")
	}
	healthSQL(t, e.db, `UPDATE feeds_source SET enabled = 1, status = 'ok', last_success = ? WHERE id = 'ipsum'`, store.FormatTS(envStart.Add(-time.Hour)))
	if d := down(); d != nil {
		t.Fatalf("two blocked sites are a lost connection: %+v", d)
	}
	// the way out changed: the waiting sources are asked for now, whatever their back-off
	e.svc.TryAgain(t.Context())
	for id, want := range map[string]bool{kevFeedID: true, "nvd-kev": true, "ipsum": false} {
		if _, ok := e.svc.requestFor(id); ok != want {
			t.Errorf("%s asked for %v, want %v", id, ok, want)
		}
	}
	healthSQL(t, e.db, `UPDATE feeds_source SET enabled = 1, status = 'ok', last_success = ? WHERE id = 'ipsum'`, store.FormatTS(envStart.Add(time.Hour)))
	if d := down(); d != nil {
		t.Fatalf("something came through: %+v", d)
	}
}

// A pull goes through the proxy, says the proxy's reason when it stops it, and a feed inside the network is still pulled directly under
// the address rules.
func TestPullsThroughTheProxy(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	asked := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if r, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				asked <- r.Host
				_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n")
			}
			_ = c.Close()
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	via, err := outproxy.NewForTest(outproxy.Config{Host: ap.Addr().String(), Port: ap.Port()}, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil // every typed name is inside
	})
	if err != nil {
		t.Fatal(err)
	}
	f := Fetcher{Client: NewClient(5*time.Second, via), Version: "test"}
	_, err = f.Fetch(t.Context(), Request{URL: "https://www.cisa.gov/kev.json"})
	if got := userError(err, "https://www.cisa.gov/kev.json"); got != "The proxy asks for a user name and password." || !noConnection(got) || answered(err) {
		t.Fatalf("%q (%v)", got, err)
	}
	if h := <-asked; h != "www.cisa.gov:443" {
		t.Fatalf("asked for %q", h)
	}
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer inside.Close()
	f.dialOverride = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(inside.URL, "http://"))
	}
	if r, err := f.Fetch(t.Context(), Request{URL: "http://10.9.9.9/feed.json"}); err != nil || string(r.Body) != "ok" {
		t.Fatalf("a feed inside the network: %v", err)
	}
	// the metadata service is refused, never handed to the proxy
	if _, err := f.Fetch(t.Context(), Request{URL: "https://169.254.169.254/latest"}); err == nil {
		t.Fatal("the metadata address was reached")
	}
	if len(asked) != 0 {
		t.Fatalf("the proxy was asked for %q", <-asked)
	}
}
