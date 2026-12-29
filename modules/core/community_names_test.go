package core_test

import (
	"encoding/json"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/namemap"
)

func signedNames(t *testing.T, e *communityEnv, version string, header func(string, []byte) ([]byte, error)) {
	t.Helper()
	b, err := json.Marshal(namemap.Map{Schema: namemap.Schema, Version: version, KeyVersion: communityfeed.IdentityKeyVersion,
		Names: []namemap.Entry{{Hash: namemap.Hash("acme", "tunnel"), Kind: "cpe", Vendor: "acme", Product: "tunnel", Fit: namemap.FitExact, Model: "claude-haiku"}}})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := header(version, b)
	if err != nil {
		t.Fatal(err)
	}
	e.feed.put("/names.json", b)
	e.feed.put("/names.json.minisig", e.feed.rel.Sign(stmt))
}

// The placed program names are used only when signed over their own statement, never rolled back, kept for the next start, and
// dropped when receiving is off.
func TestCommunity_ThePlacedNamesAreSignedOnTheirOwn(t *testing.T) {
	t.Parallel()
	e := newCommunityEnv(t, "")
	signedNames(t, e, "2026.11.29.1", communityfeed.IdentityStatement)
	_ = e.m.Feed(t.Context())
	if e.src.nameVersion != "" {
		t.Fatal("a file signed over another statement was used")
	}
	signedNames(t, e, "2026.11.29.1", namemap.Statement)
	_ = e.m.Feed(t.Context())
	if e.src.nameVersion != "2026.11.29.1" || len(e.src.names) != 1 {
		t.Fatalf("signed names: %q %d", e.src.nameVersion, len(e.src.names))
	}
	signedNames(t, e, "2026.11.28.1", namemap.Statement)
	_ = e.m.Feed(t.Context())
	if e.src.nameVersion != "2026.11.29.1" {
		t.Fatalf("an older file was used: %q", e.src.nameVersion)
	}
	putPrivacy(t, e.db, `{"community_feed":false}`)
	_ = e.m.Feed(t.Context())
	if e.src.nameVersion != "" || e.src.names != nil {
		t.Fatalf("receiving off: %q", e.src.nameVersion)
	}
}
