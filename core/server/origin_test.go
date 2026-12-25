package server_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
)

type refusals struct{ got []string }

func (r *refusals) Refused(ctx context.Context, user, op string) {
	o, _ := audit.OriginFrom(ctx)
	r.got = append(r.got, user+" "+op+" "+string(o.Via)+" "+o.IP.String())
}

func TestARefusedWriteIsRecordedWithItsOrigin(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	users := servertest.StandardUsers()
	viewer := users["viewer"]
	viewer.SessionID, viewer.SSO = "ses-1", true
	users["viewer"] = viewer
	rec := &refusals{}
	sn := &seen{}
	h, err := server.New(server.Config{
		API:  composite{Fallback: server.Fallback{Log: log}, feedsHandler: feedsHandler{sn}, coreHandler: coreHandler{sn}},
		Auth: &servertest.Auth{Users: users}, Modules: servertest.NewGate(), Log: log, Refused: rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, user string) int {
		r := httptest.NewRequestWithContext(t.Context(), method, server.Prefix+path, nil)
		r.RemoteAddr = "[::ffff:192.0.2.7]:4000"
		if user != "" {
			r.AddCookie(&http.Cookie{Name: servertest.CookieName, Value: user}) //nolint:gosec // a request cookie: the browser sends only name and value
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		method, path, user string
		code               int
	}{
		{http.MethodPost, "/core/data/purge", "viewer", http.StatusForbidden}, // role
		{http.MethodPost, "/core/data/purge", "admin", http.StatusForbidden},  // no CSRF header
		{http.MethodPost, "/core/data/purge", "", http.StatusUnauthorized},
		{http.MethodGet, "/core/audit", "viewer", http.StatusForbidden}, // a read is not recorded
	} {
		if code := do(c.method, c.path, c.user); code != c.code {
			t.Fatalf("%s %s as %q = %d, want %d", c.method, c.path, c.user, code, c.code)
		}
	}
	want := []string{
		"director@acme.example core_post_core_data_purge sso " + netip.MustParseAddr("192.0.2.7").String(),
		"admin@acme.example core_post_core_data_purge web 192.0.2.7",
	}
	if !slices.Equal(rec.got, want) {
		t.Fatalf("recorded %q, want %q", rec.got, want)
	}
}
