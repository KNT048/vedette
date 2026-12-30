package core_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/core"
)

// fakeShare is findings' side: readings to share (in order, each marked by its time and its index as the key; with no times of their
// own, every one at newest), at most limit a call after the start, and the feed it was given.
type fakeShare struct {
	mu      sync.Mutex
	items   []communityfeed.Claim
	itemAt  []time.Time // each item's asked time; nil: every item at newest
	reading []int       // each item's reading, whose index is its mark's key (a reading's claims share its mark); nil: one reading each
	newest  time.Time
	since   []communityfeed.Mark
	version string
	feed    []communityfeed.FeedClaim
	applied int
	// the identifications' side
	ids       []communityfeed.Identity
	idSince   []communityfeed.Mark
	idVersion string
	idFeed    []communityfeed.FeedIdentity
	// the placed program names
	nameVersion   string
	names         []namemap.Entry
	stuck         []communityfeed.StuckName
	stuckNotReady bool
	// what a new feed would close: closing of standing (CommunityClosing, IdentityClosing)
	closing, idClosing   []string
	standing, idStanding int
}

// after is the entries of n marked after since, at most limit, with their marks and the mark of the last (since when none).
func after(n int, at []time.Time, reading []int, all time.Time, since communityfeed.Mark, limit int) (idx []int, marks []communityfeed.Mark,
	last communityfeed.Mark) {
	last = since
	for i := 0; i < n && len(idx) < limit; i++ {
		r := i
		if reading != nil {
			r = reading[i]
		}
		m := communityfeed.Mark{At: all, Key: fmt.Sprintf("%06d", r)}
		if at != nil {
			m.At = at[i]
		}
		if m.After(since) {
			idx, marks, last = append(idx, i), append(marks, m), m
		}
	}
	return idx, marks, last
}

func (f *fakeShare) SharedReadings(_ context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Claim, []communityfeed.Mark, communityfeed.Mark, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.since = append(f.since, since)
	idx, marks, last := after(len(f.items), f.itemAt, f.reading, f.newest, since, limit)
	var items []communityfeed.Claim
	for _, i := range idx {
		items = append(items, f.items[i])
	}
	return items, marks, last, nil
}

func (f *fakeShare) SetCommunityFeed(_ context.Context, version string, items []communityfeed.FeedClaim) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.version, f.feed = version, items
	return len(items)
}

func (f *fakeShare) SharedIdentities(_ context.Context, since communityfeed.Mark, limit int) ([]communityfeed.Identity, []communityfeed.Mark, communityfeed.Mark, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idSince = append(f.idSince, since)
	idx, marks, last := after(len(f.ids), nil, nil, f.newest, since, limit)
	var items []communityfeed.Identity
	for _, i := range idx {
		items = append(items, f.ids[i])
	}
	return items, marks, last, nil
}

func (f *fakeShare) SetIdentityFeed(_ context.Context, version string, items []communityfeed.FeedIdentity) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idVersion, f.idFeed = version, items
	return len(items)
}

func (f *fakeShare) SetNameMap(_ context.Context, version string, entries []namemap.Entry) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nameVersion, f.names = version, entries
	return len(entries)
}

func (f *fakeShare) NamesClosing(context.Context, []namemap.Entry) ([]string, int, error) {
	return nil, 0, nil
}

func (f *fakeShare) StuckNames(context.Context) ([]communityfeed.StuckName, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stuckNotReady {
		return nil, false, nil
	}
	return f.stuck, true, nil
}

func (f *fakeShare) CommunityClosing(context.Context, []communityfeed.FeedClaim) ([]string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closing, f.standing, nil
}

func (f *fakeShare) IdentityClosing(context.Context, []communityfeed.FeedIdentity) ([]string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.idVersion == "" { // as findings: nothing stands on a feed it was not handed since the start
		return nil, 0, nil
	}
	return f.idClosing, f.idStanding, nil
}

func (f *fakeShare) ApplyCommunity(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied++
	return 0, nil
}

func shareItem() communityfeed.Claim { return core.CommunityExample().Claims[0] }

// relay is a test relay at https://relay.example.com (the test certificate's name), whatever address the name has.
type relay struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	hosts  []string // the Host of each submission: which address the box sent to
	status int
	// identity: the relay has the identity route (else it answers 404 there, as a relay of an older release does)
	identity bool
	idBodies [][]byte
	// the sealed lists of program names
	nameBodies [][]byte
}

func newRelay(t *testing.T) *relay {
	r := &relay{status: http.StatusAccepted}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		if req.URL.Path == "/v1/submit-names" {
			r.nameBodies = append(r.nameBodies, b)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":1,"rejected":[]}`))
			return
		}
		if req.URL.Path == "/v1/submit-identity" && r.identity && req.Header.Get("Content-Type") == "application/json" {
			r.idBodies = append(r.idBodies, b)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":1,"rejected":[]}`))
			return
		}
		if req.URL.Path != "/v1/submit" || req.Header.Get("Content-Type") != "application/json" {
			http.NotFound(w, req)
			return
		}
		r.bodies = append(r.bodies, b)
		r.hosts = append(r.hosts, req.Host)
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
	e := &communityEnv{db: migrated(t), src: &fakeShare{items: []communityfeed.Claim{shareItem()}, newest: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)},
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

// No relay address (none set, none built in: the test release): nothing is sent, whatever the switch says.
func TestCommunity_NoRelayNothingIsSent(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"", `{"community_share":true}`, `{"community_share":false,"community_relay":"https://example.com"}`} {
		e := newCommunityEnv(t, p)
		e.m.ExportSetBuiltInRelay("") // a release with no relay built in
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(e.relay.bodies) != 0 || len(e.src.since) != 0 {
			t.Errorf("privacy %s: %d submissions", p, len(e.relay.bodies))
		}
	}
}

// Where sharing sends: the address an administrator set, else the one built into the release; nothing without either or with the
// switch off. A box set up before a release with a built-in address (no privacy row, or only its switch) follows its own switch.
func TestCommunity_TheRelayIsTheAdministratorsElseTheBuiltInOne(t *testing.T) {
	t.Parallel()
	const builtIn = "https://relay.example.net"
	for _, c := range []struct {
		name, privacy, builtIn, want string // want: the Host sent to, "" nothing sent
	}{
		{"upgraded box, sharing on by default", "", builtIn, "relay.example.net"},
		{"sharing on", `{"community_share":true}`, builtIn, "relay.example.net"},
		{"sharing off stays off", `{"community_share":false}`, builtIn, ""},
		{"no built-in address", "", "", ""},
		{"no built-in address, sharing on", `{"community_share":true}`, "", ""},
		{"the administrator's address wins", `{"community_relay":"https://relay.example.org"}`, builtIn, "relay.example.org"},
		{"the administrator's address without a built-in one", `{"community_relay":"https://relay.example.org"}`, "", "relay.example.org"},
		{"off with the administrator's address", `{"community_share":false,"community_relay":"https://relay.example.org"}`, builtIn, ""},
		{"a stored address that is not valid never falls back", `{"community_relay":"http://relay.example.org"}`, builtIn, ""},
	} {
		e := newCommunityEnv(t, c.privacy)
		e.m.ExportSetBuiltInRelay(c.builtIn)
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		switch {
		case c.want == "" && len(e.relay.hosts) != 0:
			t.Errorf("%s: sent to %v, want nothing sent", c.name, e.relay.hosts)
		case c.want != "" && (len(e.relay.hosts) != 1 || e.relay.hosts[0] != c.want):
			t.Errorf("%s: sent to %v, want %s", c.name, e.relay.hosts, c.want)
		}
	}
}

// A build made from source never sends to the relay built into the release, not even on a copy of a box's database with sharing on;
// an address an administrator set still works. A release and a test-channel build send.
func TestCommunity_AnUnreleasedBuildNeverSendsToTheBuiltInRelay(t *testing.T) {
	t.Parallel()
	builtIn := strings.TrimPrefix(core.DefaultRelayURL, "https://")
	for _, c := range []struct{ version, privacy, want string }{ // want: the Host sent to, "" nothing sent
		{"0.0.0-dev", "", ""},
		{"0.0.0-dev", `{"community_share":true}`, ""},
		{"0.0.0-dev", relayOn, "example.com"},
		{"1.2.4", "", builtIn},
		{"0.0.1-test.n1", "", builtIn},
	} {
		e := newCommunityEnv(t, c.privacy)
		m, err := core.NewCommunity(core.CommunityConfig{DB: e.db, Audit: audit.New(nil), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return e.now },
			Version: c.version, Source: e.src, RelayClient: e.relay.client(), FeedClient: e.feed.Client(), FeedBase: e.feed.URL, Trust: e.feed.rel.Keys})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Share(t.Context()); err != nil {
			t.Fatalf("%s %s: %v", c.version, c.privacy, err)
		}
		if got := strings.Join(e.relay.hosts, " "); got != c.want {
			t.Errorf("%s %s: sent to %q, want %q", c.version, c.privacy, got, c.want)
		}
	}
}

// The built-in address is in RelayURL's canonical form, as the share run and the Privacy page read it.
func TestCommunity_TheBuiltInRelayIsCanonical(t *testing.T) {
	t.Parallel()
	if got, ok := core.RelayURL(core.DefaultRelayURL); !ok || got != core.DefaultRelayURL {
		t.Fatalf("RelayURL(DefaultRelayURL %q) = %q, %v", core.DefaultRelayURL, got, ok)
	}
}

// One submission a day at most, of the researched items only, with a random contributor id that rotates monthly; one audit row with its
// counts.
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
	if err := json.Unmarshal(e.relay.bodies[0], &sub); err != nil || sub.Schema != communityfeed.Schema || !communityfeed.ValidContributor(sub.Contributor) || len(sub.Claims) != 1 {
		t.Fatalf("submission %s: %v", e.relay.bodies[0], err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(e.relay.bodies[0], &keys); err != nil || len(keys) != 4 || keys["claims"] == nil {
		t.Fatalf("the submission carries more than its schema, contributor, version and claims: %s", e.relay.bodies[0])
	}
	first := sub.Contributor
	if n := count(t, e.db, `SELECT count(*) FROM core_audit WHERE action = 'privacy.community_submit' AND detail = 'sent: 1 claims, 1 accepted, 0 rejected'`); n != 1 {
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
	if !e.src.since[len(e.src.since)-1].At.Equal(e.src.newest) {
		t.Error("the refused items are looked at again")
	}
}

// The example shown before anything is sent is what a real submission carries: every item in it is well formed, so it is sent as shown.
func TestCommunity_TheExampleIsAValidSubmission(t *testing.T) {
	t.Parallel()
	ex := core.CommunityExample()
	if len(ex.Claims) == 0 {
		t.Fatal("the example has no item")
	}
	_, sent, dropped, err := communityfeed.Encode(ex.Contributor, ex.BoxVersion, ex.Claims)
	if err != nil || dropped != 0 || len(sent) != len(ex.Claims) {
		t.Fatalf("the example does not encode as shown: %v, %d dropped", err, dropped)
	}
}

// A backlog larger than one body goes over the next days: the items cut for the body's size are sent the next day, from the asked time
// of the last item sent, and the older ones go first.
func TestCommunity_ItemsCutForSizeGoTheNextDay(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	big := shareItem()
	base := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	e.src.items, e.src.itemAt = make([]communityfeed.Claim, communityfeed.MaxClaims), make([]time.Time, communityfeed.MaxClaims)
	for i := range e.src.items {
		big.URL = fmt.Sprintf("https://bugzilla.redhat.com/show_bug.cgi?id=%d&x=%s", i, strings.Repeat("a", 1500))
		big.CVE = fmt.Sprintf("CVE-2026-%05d", i) // one fact each: a submission carries each fact once
		e.src.items[i], e.src.itemAt[i] = big, base.Add(time.Duration(i)*time.Minute)
	}
	seen := map[string]bool{}
	for day := 0; day < 10 && len(seen) < len(e.src.items); day++ {
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		var sub communityfeed.Submission
		if err := json.Unmarshal(e.relay.bodies[len(e.relay.bodies)-1], &sub); err != nil || len(sub.Claims) == 0 || len(sub.Claims) == communityfeed.MaxClaims {
			t.Fatalf("day %d: %d items, %v", day, len(sub.Claims), err)
		}
		for _, it := range sub.Claims {
			if seen[it.URL] {
				t.Fatalf("day %d: an item sent again", day)
			}
			seen[it.URL] = true
		}
		e.now = e.now.Add(25 * time.Hour)
	}
	if len(seen) != len(e.src.items) {
		t.Errorf("%d of %d items sent", len(seen), len(e.src.items))
	}
}

// 600 large items, seven of them at each asked time: every one goes once over the next days, none passed over by the body's size or
// sent twice (the start moves right after the last item sent, by time and then key).
func TestCommunity_ItemsOfOneTimeAllGoOnce(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	base := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	e.src.items, e.src.itemAt = make([]communityfeed.Claim, 600), make([]time.Time, 600)
	for i := range e.src.items {
		it := shareItem()
		it.URL = fmt.Sprintf("https://bugzilla.redhat.com/show_bug.cgi?id=%d&x=%s", i, strings.Repeat("a", 1500))
		it.CVE = fmt.Sprintf("CVE-2026-%05d", i)
		e.src.items[i], e.src.itemAt[i] = it, base.Add(time.Duration(i/7)*time.Minute) // seven items share each time
	}
	items := map[string]int{}
	for day := 0; day < 20 && len(items) < 600; day++ {
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		var sub communityfeed.Submission
		if err := json.Unmarshal(e.relay.bodies[len(e.relay.bodies)-1], &sub); err != nil {
			t.Fatal(err)
		}
		for _, it := range sub.Claims {
			items[it.URL]++
		}
		e.now = e.now.Add(25 * time.Hour)
	}
	if len(items) != 600 {
		t.Fatalf("%d items of 600 were sent", len(items))
	}
	for k, n := range items {
		if n != 1 {
			t.Errorf("item %s sent %d times", k[:50], n)
		}
	}
}

// A reading gives several claims under its one mark (the product's ranges of every train beside its own): a body cut in the middle of
// a reading's claims sends that reading again whole the next day, so none of its claims is passed over.
func TestCommunity_AReadingCutForSizeGoesWholeTheNextDay(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	const readings, perReading = 150, 4
	n := readings * perReading
	e.src.items, e.src.reading = make([]communityfeed.Claim, n), make([]int, n)
	for i := range e.src.items {
		it := shareItem()
		it.URL = fmt.Sprintf("https://bugzilla.redhat.com/show_bug.cgi?id=%d&x=%s", i, strings.Repeat("a", 1500))
		it.CVE = fmt.Sprintf("CVE-2026-%05d", i)
		e.src.items[i], e.src.reading[i] = it, i/perReading
	}
	sent := map[string]int{}
	for day := 0; day < 20 && len(sent) < n; day++ {
		if err := e.m.Share(t.Context()); err != nil {
			t.Fatal(err)
		}
		var sub communityfeed.Submission
		if err := json.Unmarshal(e.relay.bodies[len(e.relay.bodies)-1], &sub); err != nil {
			t.Fatal(err)
		}
		for _, it := range sub.Claims {
			sent[it.URL]++
		}
		e.now = e.now.Add(25 * time.Hour)
	}
	if len(sent) != n {
		t.Fatalf("%d claims of %d were sent: a reading cut in the middle lost the rest of its claims", len(sent), n)
	}
	for k, c := range sent {
		if c > 2 {
			t.Errorf("claim %s sent %d times", k[:50], c)
		}
	}
}

// Sharing (the research's question for the product's claims) is on with the switch and a relay address, off with either missing.
func TestCommunity_SharingNeedsTheSwitchAndARelay(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		privacy string
		want    bool
	}{
		{relayOn, true},
		{`{"community_share":false,"community_relay":"https://example.com"}`, false},
		{`{"community_relay":"http://10.0.0.1"}`, false},
	} {
		db := migrated(t)
		putPrivacy(t, db, c.privacy)
		if got := core.CommunitySharing(t.Context(), db); got != c.want {
			t.Errorf("%s: sharing %v, want %v", c.privacy, got, c.want)
		}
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

func signedFeed(t *testing.T, e *communityEnv, version string, items []communityfeed.FeedClaim) {
	t.Helper()
	b, err := json.Marshal(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: version, Claims: items})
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
	item := communityfeed.FeedClaim{Claim: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.11.29.2", []communityfeed.FeedClaim{item})
	if err := e.m.Feed(t.Context()); err != nil || e.src.version != "2026.11.29.2" || len(e.src.feed) != 1 || e.src.applied != 1 {
		t.Fatalf("signed feed: %v %q %d", err, e.src.version, len(e.src.feed))
	}
	// tampered: the bytes changed after signing
	b, _ := json.Marshal(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.11.30.1", Claims: []communityfeed.FeedClaim{item, item}})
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

// The identity example shown before anything is sent is what a real identity submission carries: its item is well formed and has
// exactly the fields of the wire schema (the web's copy, communityExample.ts, is held to the same list by its own test).
func TestCommunity_TheIdentityExampleIsAValidSubmission(t *testing.T) {
	t.Parallel()
	ex := core.CommunityIdentityExample()
	body, sent, dropped, err := communityfeed.EncodeIdentities(ex.Contributor, ex.BoxVersion, ex.Items)
	if err != nil || dropped != 0 || len(sent) != len(ex.Items) || len(ex.Items) != 1 {
		t.Fatalf("the example does not encode as shown: %v, %d dropped", err, dropped)
	}
	var sub struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(sub.Items[0]))
	if want := []string{"cve", "key_version", "kind", "made", "maps_to", "model", "name", "publisher"}; !slices.Equal(keys, want) {
		t.Errorf("item fields %v, want %v", keys, want)
	}
}

// Privacy shows the identifications' own last submission and identity feed beside the research's, and their example, and the last list
// of program names.
func TestCommunity_PrivacyShowsTheIdentityHalf(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	c, _ := admin.get("/core/privacy").JSON["community"].(map[string]any)
	if c["last_identity_submission"] != nil || c["identity_feed"] != nil || c["example_identity"] == nil || c["last_names_submission"] != nil {
		t.Fatalf("default community = %v", c)
	}
	if err := w.env.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('core_community', ?,
			'2026-12-18T00:00:00.000Z', 'system') ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
			`{"identity_last":{"at":"2026-12-18T09:00:00Z","status":"not_taken","items":3,"accepted":0,"rejected":0,"message":"The relay takes no identifications yet."},`+
				`"identity_feed":{"at":"2026-12-18T10:00:00Z","version":"2026.12.18","items":40,"matched":4},`+
				`"stuck_last":{"at":"2026-12-18T11:00:00Z","status":"sent","items":14,"accepted":1,"rejected":0}}`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	g := admin.get("/core/privacy")
	c, _ = g.JSON["community"].(map[string]any)
	sub, _ := c["last_identity_submission"].(map[string]any)
	feed, _ := c["identity_feed"].(map[string]any)
	if sub["status"] != "not_taken" || sub["items"] != float64(3) || sub["message"] != "The relay takes no identifications yet." ||
		feed["version"] != "2026.12.18" || feed["items"] != float64(40) || feed["matched"] != float64(4) || feed["error"] != nil ||
		c["last_submission"] != nil || c["last_feed"] != nil {
		t.Errorf("community = %s", g.Raw)
	}
	if names, _ := c["last_names_submission"].(map[string]any); names["status"] != "sent" || names["items"] != float64(14) || names["message"] != nil {
		t.Errorf("names = %v", names)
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
	if c["relay_url"] != core.DefaultRelayURL || c["relay_default"] != true || c["relay_builtin"] != core.DefaultRelayURL || c["share"] != true ||
		c["feed"] != true || c["last_submission"] != nil || c["example"] == nil {
		t.Fatalf("default community = %s", g.Raw)
	}
	if m := admin.get("/core/setup/modules"); m.JSON["community_relay"] != core.DefaultRelayURL {
		t.Errorf("setup modules = %s, want the built-in relay address", m.Raw)
	}
	for _, bad := range []string{"http://relay.example.org", "https://10.0.0.5", "https://relay.local", "https://relay.example.org?k=v"} {
		wantStatus(t, admin.patch("/core/privacy", map[string]any{"community_relay_url": bad}), 400, core.CodeRelayURL)
	}
	r := admin.patch("/core/privacy", map[string]any{"community_relay_url": "https://Relay.Example.org/", "community_share": false, "community_feed": false})
	wantOK(t, r, 200)
	c, _ = r.JSON["community"].(map[string]any)
	if c["relay_url"] != "https://relay.example.org" || c["relay_default"] != false || c["share"] != false || c["feed"] != false {
		t.Fatalf("after PATCH = %s", r.Raw)
	}
	for _, a := range []string{"privacy.community_relay", "privacy.community_share", "privacy.community_feed"} {
		if n := w.env.Count(t, "SELECT count(*) FROM core_audit WHERE action = '"+a+"'"); n != 1 {
			t.Errorf("%d %s rows", n, a)
		}
	}
}
