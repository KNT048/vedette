package core_test

import (
	"context"
	"encoding/json"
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
	e.src.closing, e.src.standing = 9, 10
	signedFeed(t, e, "2026.12.19.1", nil)
	err = m.Feed(t.Context())
	if err == nil || !strings.Contains(err.Error(), "would close open findings of 9 CVEs") || e.src.version != "2026.12.18.1" || len(e.src.feed) != 1 {
		t.Fatalf("an abnormal release was applied: %v %q %d", err, e.src.version, len(e.src.feed))
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "2026.12.19.1") {
		t.Fatalf("notices: %q", notices)
	}
	// a normal correction (2 of 10) applies
	e.src.closing = 2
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
	e.src.idClosing, e.src.idStanding = 30, 400
	signedIdentityFeed(t, e, "2026.12.19.1", nil, communityfeed.IdentityStatement)
	_ = e.m.Feed(t.Context())
	if e.src.idVersion != "2026.12.18.1" || len(e.src.idFeed) != 1 {
		t.Fatalf("an abnormal identity release was applied: %q %d", e.src.idVersion, len(e.src.idFeed))
	}
}
