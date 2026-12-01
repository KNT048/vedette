package domainfence

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestHTTPFetcher_RedirectsStayOnTheAddressAndAWebPort(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/other-host":
			http.Redirect(w, r, "http://other.example.test/x", http.StatusFound)
		case "/other-port":
			http.Redirect(w, r, "http://127.0.0.1:22/x", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = w.Write([]byte("abcdef0123456789"))
		default:
			_, _ = w.Write([]byte(strings.Repeat("a", 5000)))
		}
	}))
	t.Cleanup(srv.Close)
	ip := netip.MustParseAddr("127.0.0.1")
	for path, want := range map[string]string{"/other-host": "another host", "/other-port": "another port"} {
		if _, err := (HTTPFetcher{}).Fetch(t.Context(), srv.URL+path, ip); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if b, err := (HTTPFetcher{}).Fetch(t.Context(), srv.URL+"/same", ip); err != nil || !TokenInFile(b, "abcdef0123456789") {
		t.Errorf("same address: %q %v", b, err)
	}
	if b, err := (HTTPFetcher{}).Fetch(t.Context(), srv.URL+"/big", ip); err != nil || len(b) > ProofMaxBody+1 {
		t.Errorf("cap: %d %v", len(b), err)
	}
}
