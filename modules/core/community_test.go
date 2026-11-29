package core_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/core"
)

// fakeShare is findings' side: readings to share, and the feed it was given.
type fakeShare struct {
	mu      sync.Mutex
	items   []communityfeed.Item
	newest  time.Time
	since   []time.Time
	version string
	feed    []communityfeed.FeedItem
	applied int
}

func (f *fakeShare) SharedReadings(_ context.Context, since time.Time, _ int) ([]communityfeed.Item, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.since = append(f.since, since)
	if !f.newest.After(since) {
		return nil, time.Time{}, nil
	}
	return f.items, f.newest, nil
}

func (f *fakeShare) SetCommunityFeed(_ context.Context, version string, items []communityfeed.FeedItem) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version, f.feed = version, items
	return len(items)
}

func (f *fakeShare) ApplyCommunity(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied++
	return 0, nil
}

func shareItem() communityfeed.Item { return core.CommunityExample().Items[0] }

// relay is a test relay at https://relay.example.com (the test certificate's name), whatever address the name has.
type relay struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	status int
}

func newRelay(t *testing.T) *relay {
	r := &relay{status: http.StatusAccepted}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		if req.URL.Path != "/v1/submit" || req.Header.Get("Content-Type") != "application/json" {
			http.NotFound(w, req)
			return
		}
		r.bodies = append(r.bodies, b)
		w.WriteHeader(r.status)
		_, _ = w.Write([]byte(`{"accepted":1,"rejected":[]}`))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *relay) client() *http.Client {
	addr := r.srv.Listener.Addr().String()
	tr := r.srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: tr.TLSClientConfig.RootCAs, ServerName: "example.com"}
	return &http.Client{Transport: tr}
}

type communityEnv struct {
	db    *store.DB
	src   *fakeShare
	m     *core.Community
	now   time.Time
	relay *relay
	feed  *releaseServer
}

func newCommunityEnv(t *testing.T, privacy string) *communityEnv {
	t.Helper()
	e := &communityEnv{db: migrated(t), src: &fakeShare{items: []communityfeed.Item{shareItem()}, newest: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)},
		now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), relay: newRelay(t), feed: newReleaseServer(t)}
	if privacy != "" {
		putPrivacy(t, e.db, privacy)
	}
	m, err := core.NewCommunity(core.CommunityConfig{DB: e.db, Audit: audit.New(nil), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return e.now },
		Version: "0.1.12", Source: e.src, RelayClient: e.relay.client(), FeedClient: e.feed.Client(), FeedBase: e.feed.URL, Trust: e.feed.rel.Keys})
	if err != nil {
		t.Fatal(err)
	}
	e.m = m
	return e
}

func putPrivacy(t *testing.T, db *store.DB, value string) {
	t.Helper()
	err := db.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('core_privacy', ?, '2026-11-29T00:00:00.000Z',
			'admin@example.com') ON CONFLICT (key) DO UPDATE SET value = excluded.value`, value)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

const relayOn = `{"community_relay":"https://example.com"}`

// No relay set (the shipped default): nothing is sent, whatever the switch says.
func TestCommunity_NoRelayNothingIsSent(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"", `{"community_share":true}`, `{"community_share":false,"community_relay":"https://example.com"}`} {
		e := newCommunityEnv(t, p)
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(e.relay.bodies) != 0 || len(e.src.since) != 0 {
			t.Errorf("privacy %s: %d submissions", p, len(e.relay.bodies))
		}
	}
}

// One submission a day at most, with a random contributor id that rotates monthly; one audit row with its counts.
func TestCommunity_OneSubmissionADayWithAMonthlyContributor(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	if err := e.m.Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(e.relay.bodies) != 1 {
		t.Fatalf("%d submissions, want 1", len(e.relay.bodies))
	}
	var sub communityfeed.Submission
	if err := json.Unmarshal(e.relay.bodies[0], &sub); err != nil || sub.Schema != communityfeed.Schema || !communityfeed.ValidContributor(sub.Contributor) || len(sub.Items) != 1 {
		t.Fatalf("submission %s: %v", e.relay.bodies[0], err)
	}
	first := sub.Contributor
	if n := count(t, e.db, `SELECT count(*) FROM core_audit WHERE action = 'privacy.community_submit' AND detail = 'sent: 1 items, 1 accepted, 0 rejected'`); n != 1 {
		t.Errorf("%d audit rows", n)
	}
	e.src.newest = e.src.newest.Add(time.Hour) // a new reading
	e.now = e.now.Add(23 * time.Hour)
	_ = e.m.Share(t.Context())
	if len(e.relay.bodies) != 1 {
		t.Fatal("a second submission within a day")
	}
	e.now = e.now.Add(2 * time.Hour) // 2026-11-30
	_ = e.m.Share(t.Context())
	e.now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	e.src.newest = e.src.newest.Add(time.Hour)
	_ = e.m.Share(t.Context())
	if len(e.relay.bodies) != 3 {
		t.Fatalf("%d submissions, want 3", len(e.relay.bodies))
	}
	var s2, s3 communityfeed.Submission
	_ = json.Unmarshal(e.relay.bodies[1], &s2)
	_ = json.Unmarshal(e.relay.bodies[2], &s3)
	if s2.Contributor != first || s3.Contributor == first {
		t.Errorf("contributors %s %s %s: want the same in November and a new one in December", first, s2.Contributor, s3.Contributor)
	}
}

// A network error, 5xx or 429 sends the same items the next day; a 400 drops them.
func TestCommunity_RetryOnServerErrorsDropOnRefusal(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	e.relay.status = http.StatusTooManyRequests
	_ = e.m.Share(t.Context())
	e.now = e.now.Add(25 * time.Hour)
	e.relay.status = http.StatusBadRequest
	_ = e.m.Share(t.Context())
	e.now = e.now.Add(25 * time.Hour)
	_ = e.m.Share(t.Context())
	if len(e.relay.bodies) != 2 {
		t.Fatalf("%d submissions, want the retried one and no third", len(e.relay.bodies))
	}
	if string(e.relay.bodies[0]) != string(e.relay.bodies[1]) {
		t.Error("the retry sent other items")
	}
	if !e.src.since[len(e.src.since)-1].Equal(e.src.newest) {
		t.Error("the refused items are looked at again")
	}
}

// The relay address: https on a public name only.
func TestCommunity_RelayURL(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"https://relay.example.org/":     "https://relay.example.org",
		"https://relay.example.org/x/":   "https://relay.example.org/x",
		"":                               "",
		"http://relay.example.org":       "-",
		"https://10.0.0.1":               "-",
		"https://relay.local":            "-",
		"https://relay.example.org:8443": "-",
		"https://u:p@relay.example.org":  "-",
		"https://relay.example.org/?a=b": "-",
	} {
		got, ok := core.RelayURL(raw)
		if want == "-" && ok || want != "-" && got != want {
			t.Errorf("RelayURL(%q) = %q, %v", raw, got, ok)
		}
	}
}

func signedFeed(t *testing.T, e *communityEnv, version string, items []communityfeed.FeedItem) {
	t.Helper()
	b, err := json.Marshal(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: version, Items: items})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := communityfeed.FeedStatement(version, b)
	if err != nil {
		t.Fatal(err)
	}
	e.feed.put("/research.json", b)
	e.feed.put("/research.json.minisig", e.feed.rel.Sign(stmt))
}

// The feed is read only when its signature verifies over the statement; a feed older than the one applied is refused; none published
// is no failure.
func TestCommunity_TheFeedIsSignedAndNeverRolledBack(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	if err := e.m.Feed(t.Context()); err != nil || e.src.version != "" {
		t.Fatalf("no feed published: %v %q", err, e.src.version)
	}
	item := communityfeed.FeedItem{Item: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.11.29.2", []communityfeed.FeedItem{item})
	if err := e.m.Feed(t.Context()); err != nil || e.src.version != "2026.11.29.2" || len(e.src.feed) != 1 || e.src.applied != 1 {
		t.Fatalf("signed feed: %v %q %d", err, e.src.version, len(e.src.feed))
	}
	// tampered: the bytes changed after signing
	b, _ := json.Marshal(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.30.1", Items: []communityfeed.FeedItem{item, item}})
	e.feed.put("/research.json", b)
	if err := e.m.Feed(t.Context()); err == nil || e.src.version != "2026.11.29.2" {
		t.Fatalf("a feed whose signature does not verify was used: %v", err)
	}
	signedFeed(t, e, "2026.11.28.1", nil)
	if err := e.m.Feed(t.Context()); err == nil || !strings.Contains(err.Error(), "older") || e.src.version != "2026.11.29.2" {
		t.Fatalf("an older feed was used: %v", err)
	}
	// turned off: findings holds no feed
	putPrivacy(t, e.db, `{"community_feed":false}`)
	if err := e.m.Feed(t.Context()); err != nil || e.src.version != "" || e.src.feed != nil {
		t.Fatalf("receiving off: %v %q", err, e.src.version)
	}
}

// The default client refuses every address that is not public on port 443 (the relay is typed by an administrator).
func TestCommunity_TheRelayClientReachesOnlyPublicAddresses(t *testing.T) {
	t.Parallel()
	if err := core.ExportRelayDial("tcp", "10.0.0.5:443"); err == nil {
		t.Error("a private address was allowed")
	}
	if err := core.ExportRelayDial("tcp", "127.0.0.1:443"); err == nil {
		t.Error("loopback was allowed")
	}
	for _, a := range []string{"100.64.0.1:443", "192.0.0.8:443", "198.18.0.1:443", "240.0.0.1:443", "[64:ff9b::a40:101]:443"} {
		if err := core.ExportRelayDial("tcp", a); err == nil {
			t.Errorf("%s was allowed", a)
		}
	}
	if err := core.ExportRelayDial("tcp", "93.184.215.14:8443"); err == nil {
		t.Error("a port other than 443 was allowed")
	}
	if err := core.ExportRelayDial("tcp", "93.184.215.14:443"); err != nil {
		t.Errorf("a public address was refused: %v", err)
	}
}

// Privacy: an administrator sets the relay (https on a public name only), turns sharing and receiving off; one audit row each, and GET
// shows the shared research with its example.
func TestCommunity_PrivacyPatchSetsTheRelayAndTheSwitches(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	g := admin.get("/core/privacy")
	c, _ := g.JSON["community"].(map[string]any)
	if c["relay_url"] != "" || c["share"] != true || c["feed"] != true || c["last_submission"] != nil || c["example"] == nil {
		t.Fatalf("default community = %s", g.Raw)
	}
	for _, bad := range []string{"http://relay.example.org", "https://10.0.0.5", "https://relay.local", "https://relay.example.org?k=v"} {
		wantStatus(t, admin.patch("/core/privacy", map[string]any{"community_relay_url": bad}), 400, core.CodeRelayURL)
	}
	r := admin.patch("/core/privacy", map[string]any{"community_relay_url": "https://Relay.Example.org/", "community_share": false, "community_feed": false})
	wantOK(t, r, 200)
	c, _ = r.JSON["community"].(map[string]any)
	if c["relay_url"] != "https://relay.example.org" || c["share"] != false || c["feed"] != false {
		t.Fatalf("after PATCH = %s", r.Raw)
	}
	for _, a := range []string{"privacy.community_relay", "privacy.community_share", "privacy.community_feed"} {
		if n := w.env.Count(t, "SELECT count(*) FROM core_audit WHERE action = '"+a+"'"); n != 1 {
			t.Errorf("%d %s rows", n, a)
		}
	}
}
