package core_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/internal/release"
	"github.com/knt048/vedette/internal/release/releasetest"
	"github.com/knt048/vedette/modules/core"
)

// A feed signed with the feed key (the feed repository's daily workflow) is applied like one signed with the release keys; a key the
// box does not trust is refused.
func TestCommunity_TheFeedKeySignsTheFeed(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	feedKey, stranger := releasetest.NewMinisign(t), releasetest.NewMinisign(t)
	fk, err := release.ParseMinisignPublicKey(feedKey.PubLine())
	if err != nil {
		t.Fatal(err)
	}
	trust := func() (release.Trust, error) {
		tr, err := e.feed.rel.Keys()
		tr.Feed = []release.MinisignKey{fk}
		return tr, err
	}
	m, err := core.NewCommunity(core.CommunityConfig{DB: e.db, Audit: audit.New(nil), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return e.now },
		Version: "0.1.12", Source: e.src, RelayClient: e.relay.client(), FeedClient: e.feed.Client(), FeedBase: e.feed.URL, Trust: trust})
	if err != nil {
		t.Fatal(err)
	}
	put := func(version string, s *releasetest.Minisign) {
		b, _ := json.Marshal(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: version, Claims: []communityfeed.FeedClaim{{Claim: shareItem(), Contributors: 2}}})
		stmt, err := communityfeed.FeedStatement(version, b)
		if err != nil {
			t.Fatal(err)
		}
		e.feed.put("/research.json", b)
		e.feed.put("/research.json.minisig", s.Sign(stmt))
	}
	put("2026.12.19.1", stranger)
	if err := m.Feed(t.Context()); err == nil || e.src.version != "" {
		t.Fatalf("a feed signed with an unknown key was used: %v %q", err, e.src.version)
	}
	put("2026.12.19.1", feedKey)
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.19.1" {
		t.Fatalf("a feed signed with the feed key was refused: %v %q", err, e.src.version)
	}
}

// A release that would close an abnormal share of the open findings at once is held: the applied feed stays, the Privacy record and
// the administrators' notice say why; a release that closes a few applies.
func TestCommunity_AReleaseThatClosesTooMuchIsHeld(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	var notices []string
	m, err := core.NewCommunity(core.CommunityConfig{DB: e.db, Audit: audit.New(nil), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return e.now },
		Version: "0.1.12", Source: e.src, RelayClient: e.relay.client(), FeedClient: e.feed.Client(), FeedBase: e.feed.URL, Trust: e.feed.rel.Keys,
		Alert: func(_ context.Context, id, title, text string) error { notices = append(notices, text); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	item := communityfeed.FeedClaim{Claim: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.12.18.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.18.1" {
		t.Fatalf("first feed: %v %q", err, e.src.version)
	}
	// the next release would take away what 9 of 10 CVEs' open findings stand on
	e.src.closing, e.src.standing = cves(9), 10
	signedFeed(t, e, "2026.12.19.1", nil)
	err = m.Feed(t.Context())
	if err == nil || !strings.Contains(err.Error(), "would close open findings of 9 CVEs") || e.src.version != "2026.12.18.1" || len(e.src.feed) != 1 {
		t.Fatalf("an abnormal release was applied: %v %q %d", err, e.src.version, len(e.src.feed))
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "2026.12.19.1") {
		t.Fatalf("notices: %q", notices)
	}
	// a normal correction (2 of 10) applies
	e.src.closing = cves(2)
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.19.1" {
		t.Fatalf("a normal release was held: %v %q", err, e.src.version)
	}
}

// The identity feed is held the same way, apart from the research feed.
func TestCommunity_AnIdentityReleaseThatClosesTooMuchIsHeld(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	item := communityfeed.FeedIdentity{Identity: identityItem(), Contributors: 1, First: "2026-11-20"}
	signedIdentityFeed(t, e, "2026.12.18.1", []communityfeed.FeedIdentity{item}, communityfeed.IdentityStatement)
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "2026.12.18.1" {
		t.Fatalf("first identity feed: %v %q", err, e.src.idVersion)
	}
	e.src.idClosing, e.src.idStanding = cves(30), 400
	signedIdentityFeed(t, e, "2026.12.19.1", nil, communityfeed.IdentityStatement)
	_ = e.m.Feed(t.Context())
	if e.src.idVersion != "2026.12.18.1" || len(e.src.idFeed) != 1 {
		t.Fatalf("an abnormal identity release was applied: %q %d", e.src.idVersion, len(e.src.idFeed))
	}
}

// cves are n CVE ids.
func cves(n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("CVE-2026-%05d", 10000+i))
	}
	return out
}

// guardedCommunity is a Community over e that records the administrators' notices.
func guardedCommunity(t *testing.T, e *communityEnv, notices *[]string) *core.Community {
	t.Helper()
	m, err := core.NewCommunity(core.CommunityConfig{DB: e.db, Audit: audit.New(nil), Log: slog.New(slog.DiscardHandler), Clock: func() time.Time { return e.now },
		Version: "0.1.12", Source: e.src, RelayClient: e.relay.client(), FeedClient: e.feed.Client(), FeedBase: e.feed.URL, Trust: e.feed.rel.Keys,
		Alert: func(_ context.Context, _, _, text string) error { *notices = append(*notices, text); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A release with the version applied but other content is held whatever it closes: the version is no shortcut past the hold.
func TestCommunity_TheSameVersionWithOtherContentIsHeld(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	var notices []string
	m := guardedCommunity(t, e, &notices)
	item := communityfeed.FeedClaim{Claim: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.12.18.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err != nil || len(e.src.feed) != 1 {
		t.Fatalf("first feed: %v %d", err, len(e.src.feed))
	}
	// re-signed under the same version with every claim gone; the box would count only 1 CVE closing
	e.src.closing, e.src.standing = cves(1), 10
	signedFeed(t, e, "2026.12.18.1", nil)
	err := m.Feed(t.Context())
	if err == nil || !strings.Contains(err.Error(), "the version already applied but other content") || len(e.src.feed) != 1 {
		t.Fatalf("a same-version release with other content was applied: %v %d", err, len(e.src.feed))
	}
	if len(notices) != 1 {
		t.Fatalf("notices: %q", notices)
	}
	// the applied content again: no hold, nothing to judge
	signedFeed(t, e, "2026.12.18.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err != nil || len(e.src.feed) != 1 {
		t.Fatalf("the applied content: %v", err)
	}
}

// Closes cut into small daily releases add up over a week: the second day's two closes, with the first day's, are held.
func TestCommunity_ClosesSplitAcrossDaysAreHeld(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	var notices []string
	m := guardedCommunity(t, e, &notices)
	item := communityfeed.FeedClaim{Claim: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.12.17.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err != nil {
		t.Fatal(err)
	}
	all := cves(4)
	e.now = e.now.Add(24 * time.Hour)
	e.src.closing, e.src.standing = all[:2], 10
	signedFeed(t, e, "2026.12.18.1", []communityfeed.FeedClaim{item, item})
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.18.1" {
		t.Fatalf("day 1 (2 of 10): %v %q", err, e.src.version)
	}
	e.now = e.now.Add(24 * time.Hour)
	e.src.closing, e.src.standing = all[2:], 8
	signedFeed(t, e, "2026.12.19.1", nil)
	err := m.Feed(t.Context())
	if err == nil || !strings.Contains(err.Error(), "would close open findings of 4 CVEs") || e.src.version != "2026.12.18.1" {
		t.Fatalf("the split change was applied: %v %q", err, e.src.version)
	}
}

// After a restart the identity feed applied before is handed to findings again before a new release is judged: a release that
// would close many identifications is held right after a start too.
func TestCommunity_AnIdentityReleaseIsHeldAfterARestart(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	item := communityfeed.FeedIdentity{Identity: identityItem(), Contributors: 1, First: "2026-11-20"}
	signedIdentityFeed(t, e, "2026.12.18.1", []communityfeed.FeedIdentity{item}, communityfeed.IdentityStatement)
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "2026.12.18.1" {
		t.Fatalf("first identity feed: %v %q", err, e.src.idVersion)
	}
	// restart: a new findings (nothing in memory) and a new Community over the same database
	e.src = &fakeShare{items: e.src.items, newest: e.src.newest, idClosing: cves(30), idStanding: 400}
	var notices []string
	m := guardedCommunity(t, e, &notices)
	signedIdentityFeed(t, e, "2026.12.19.1", nil, communityfeed.IdentityStatement)
	_ = m.Feed(t.Context())
	if e.src.idVersion != "2026.12.18.1" || len(e.src.idFeed) != 1 || len(notices) != 1 {
		t.Fatalf("after a restart an abnormal identity release was applied: %q %d, notices %q", e.src.idVersion, len(e.src.idFeed), notices)
	}
}

// Switching receiving off and on again under Privacy accepts a held release at once: the next feed run applies it, even when the
// switch was on again seconds later, before any feed run saw it off. The acceptance is used once.
func TestCommunity_TheSwitchAcceptsAHeldReleaseAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	admin := w.setupAdmin()
	e := &communityEnv{db: w.env.DB, src: &fakeShare{items: []communityfeed.Claim{shareItem()}, newest: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)},
		now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), relay: newRelay(t), feed: newReleaseServer(t)}
	var notices []string
	m := guardedCommunity(t, e, &notices)
	item := communityfeed.FeedClaim{Claim: shareItem(), Contributors: 2}
	signedFeed(t, e, "2026.12.18.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.18.1" {
		t.Fatalf("first feed: %v %q", err, e.src.version)
	}
	e.src.closing, e.src.standing = cves(9), 10
	signedFeed(t, e, "2026.12.19.1", nil)
	if err := m.Feed(t.Context()); err == nil || !strings.Contains(err.Error(), "off and on again under Settings → Privacy") || e.src.version != "2026.12.18.1" {
		t.Fatalf("not held, or the notice does not say how to take it: %v %q", err, e.src.version)
	}
	wantOK(t, admin.patch("/core/privacy", map[string]any{"community_feed": false}), 200)
	wantOK(t, admin.patch("/core/privacy", map[string]any{"community_feed": true}), 200)
	if err := m.Feed(t.Context()); err != nil || e.src.version != "2026.12.19.1" {
		t.Fatalf("the accepted release was not applied: %v %q", err, e.src.version)
	}
	// used once: the next abnormal release is held again
	signedFeed(t, e, "2026.12.20.1", []communityfeed.FeedClaim{item})
	if err := m.Feed(t.Context()); err == nil || e.src.version != "2026.12.19.1" {
		t.Fatalf("the acceptance was used twice: %v %q", err, e.src.version)
	}
}
