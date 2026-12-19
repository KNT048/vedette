package release_test

import (
	"errors"
	"testing"

	"github.com/knt048/vedette/internal/release"
	"github.com/knt048/vedette/internal/release/releasetest"
)

// The feed key signs the project's feed files only: VerifyFeedContent takes it beside the release keys, and nothing that checks a
// release (index, manifest, mitigation packs: VerifyContent) ever does.
func TestVerifyFeedContent(t *testing.T) {
	active, backup, feed, other := releasetest.NewMinisign(t), releasetest.NewMinisign(t), releasetest.NewMinisign(t), releasetest.NewMinisign(t)
	cs := releasetest.NewCosign(t)
	trust, err := release.NewTrust(active.PubLine(), backup.PubLine(), cs.PubPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	fk, err := release.ParseMinisignPublicKey(feed.PubLine())
	if err != nil {
		t.Fatal(err)
	}
	trust.Feed = []release.MinisignKey{fk}
	msg := []byte("vedette research feed v2\nversion 2026.12.19.1\n")
	for name, sig := range map[string][]byte{"active": active.Sign(msg), "backup": backup.Sign(msg), "feed": feed.Sign(msg)} {
		if err := release.VerifyFeedContent(msg, sig, trust); err != nil {
			t.Errorf("%s key: %v", name, err)
		}
	}
	if err := release.VerifyFeedContent(msg, other.Sign(msg), trust); !errors.Is(err, release.ErrBadSignature) {
		t.Errorf("other key: err = %v, want a bad signature", err)
	}
	if err := release.VerifyFeedContent(append([]byte{}, append(msg, 'x')...), feed.Sign(msg), trust); !errors.Is(err, release.ErrBadSignature) {
		t.Errorf("changed text: err = %v, want a bad signature", err)
	}
	// the feed key never passes for a release document
	if err := release.VerifyContent(msg, feed.Sign(msg), trust); !errors.Is(err, release.ErrBadSignature) {
		t.Errorf("VerifyContent took the feed key: %v", err)
	}
	// only feed keys, no release keys: still a check (the feed tool verifies what it signed with the public half alone)
	if err := release.VerifyFeedContent(msg, feed.Sign(msg), release.Trust{Feed: []release.MinisignKey{fk}}); err != nil {
		t.Errorf("feed key alone: %v", err)
	}
	if err := release.VerifyFeedContent(msg, feed.Sign(msg), release.Trust{}); !errors.Is(err, release.ErrNoTrustKeys) {
		t.Errorf("no keys: %v", err)
	}
	// a feed key that is a release key is refused by the trust check
	bad := trust
	bad.Feed = []release.MinisignKey{bad.Active}
	if err := release.VerifyFeedContent(msg, active.Sign(msg), bad); !errors.Is(err, release.ErrNoTrustKeys) {
		t.Errorf("feed key = active key: %v", err)
	}
}

// The production build embeds the feed key, apart from the release keys.
func TestEmbeddedFeedKey(t *testing.T) {
	keys := release.EmbeddedFeedKeys()
	if len(keys) == 0 {
		t.Skip("a test-key build embeds no feed key")
	}
	a, b, _ := release.EmbeddedMinisignKeys()
	for _, k := range keys {
		if k == a || k == b {
			t.Fatalf("the feed key %s is a release key", k)
		}
		if _, err := release.ParseMinisignPublicKey(k); err != nil {
			t.Fatalf("feed key %s: %v", k, err)
		}
	}
}
