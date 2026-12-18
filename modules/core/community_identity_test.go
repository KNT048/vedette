package core_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/knt048/vedette/core/communityfeed"
)

func identityItem() communityfeed.Identity {
	return communityfeed.Identity{Kind: communityfeed.KindSoftware, KeyVersion: communityfeed.IdentityKeyVersion, Publisher: "adobe",
		Name: "adobe flash player", MapsTo: communityfeed.IdentityKey{Kind: communityfeed.KeyCPE, Vendor: "adobe", Product: "flash_player"},
		CVE: "CVE-2018-4878", Model: "claude-haiku", Made: "2026-11-20"}
}

// Identifications go to the relay's own route under their own daily timer and mark: sent once, never again; research is unaffected.
func TestCommunity_IdentificationsGoToTheirOwnRouteOnce(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	e.relay.identity = true
	e.src.ids = []communityfeed.Identity{identityItem()}
	if err := e.m.Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(e.relay.idBodies) != 1 || len(e.relay.bodies) != 1 {
		t.Fatalf("%d identity and %d research submissions, want 1 and 1", len(e.relay.idBodies), len(e.relay.bodies))
	}
	var sub communityfeed.IdentitySubmission
	if err := json.Unmarshal(e.relay.idBodies[0], &sub); err != nil || sub.Schema != communityfeed.IdentitySchema || len(sub.Items) != 1 {
		t.Fatalf("identity body %s: %v", e.relay.idBodies[0], err)
	}
	e.now = e.now.Add(25 * time.Hour)
	if err := e.m.Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(e.relay.idBodies) != 1 {
		t.Errorf("an identification was sent twice: %d submissions", len(e.relay.idBodies))
	}
}

// A relay without the identity route (an administrator's relay of an older release) answers 404: said only on the identity side,
// offered again the next day, and the research's outcome is the research's own.
func TestCommunity_ARelayWithoutTheIdentityRouteLeavesResearchAlone(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, relayOn)
	e.src.ids = []communityfeed.Identity{identityItem()}
	if err := e.m.Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Last         struct{ Status string } `json:"last"`
		IdentityLast struct{ Status string } `json:"identity_last"`
		IdentityMark struct{ Key string }    `json:"identity_mark"`
	}
	readSetting(t, e, &st)
	if st.Last.Status != "sent" || st.IdentityLast.Status != "not_taken" || st.IdentityMark.Key != "" {
		t.Fatalf("state %+v: want research sent, identities not taken and still to send", st)
	}
	e.relay.identity = true
	e.now = e.now.Add(25 * time.Hour)
	if err := e.m.Share(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(e.relay.idBodies) != 1 {
		t.Errorf("the identifications were not offered again: %d", len(e.relay.idBodies))
	}
}

func signedIdentityFeed(t *testing.T, e *communityEnv, version string, items []communityfeed.FeedIdentity, header func(string, []byte) ([]byte, error)) {
	t.Helper()
	b, err := json.Marshal(communityfeed.IdentityFeed{Schema: communityfeed.IdentityFeedSchema, Version: version, Items: items})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := header(version, b)
	if err != nil {
		t.Fatal(err)
	}
	e.feed.put("/identity.json", b)
	e.feed.put("/identity.json.minisig", e.feed.rel.Sign(stmt))
}

// The identity feed is used only when signed over its own statement (a signature made over the research statement of the same bytes
// does not pass), never rolled back, and dropped when receiving is off; its failure never stops the research feed.
func TestCommunity_TheIdentityFeedIsSignedOnItsOwn(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	item := communityfeed.FeedIdentity{Identity: identityItem(), Contributors: 1, First: "2026-11-20"}
	signedIdentityFeed(t, e, "2026.11.29.1", []communityfeed.FeedIdentity{item}, communityfeed.FeedStatement)
	signedFeed(t, e, "2026.11.29.2", []communityfeed.FeedClaim{{Claim: shareItem(), Contributors: 2}})
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "" || e.src.version != "2026.11.29.2" {
		t.Fatalf("a feed signed over another statement was used, or research stopped: %v %q %q", err, e.src.idVersion, e.src.version)
	}
	signedIdentityFeed(t, e, "2026.11.29.1", []communityfeed.FeedIdentity{item}, communityfeed.IdentityStatement)
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "2026.11.29.1" || len(e.src.idFeed) != 1 {
		t.Fatalf("signed identity feed: %v %q %d", err, e.src.idVersion, len(e.src.idFeed))
	}
	signedIdentityFeed(t, e, "2026.11.28.1", nil, communityfeed.IdentityStatement)
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "2026.11.29.1" {
		t.Fatalf("an older identity feed was used: %v %q", err, e.src.idVersion)
	}
	putPrivacy(t, e.db, `{"community_feed":false}`)
	if err := e.m.Feed(t.Context()); err != nil || e.src.idVersion != "" || e.src.idFeed != nil {
		t.Fatalf("receiving off: %v %q", err, e.src.idVersion)
	}
}

// readSetting decodes the feed's stored state.
func readSetting(t *testing.T, e *communityEnv, v any) {
	t.Helper()
	var raw string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT value FROM core_setting WHERE key = 'core_community'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		t.Fatal(err)
	}
}
