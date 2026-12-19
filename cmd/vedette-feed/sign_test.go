package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/internal/release/releasetest"
)

// signTestKey is a throwaway key pair as minisign writes it without a password (minisign -G -W: algorithm "Ed", no KDF, checksum
// "B2", salt and limits unused, then the key id, the secret key and the BLAKE2b-256 checksum of "Ed", the id and the secret key),
// made at test time so no secret key file is kept in the repository; public is the "RWQ..." line minisign prints for it.
func signTestKey(t *testing.T) (secret, public string) {
	t.Helper()
	m := releasetest.NewMinisign(t)
	sum := blake2b.Sum256(append(append([]byte("Ed"), m.ID[:]...), m.Priv...))
	b := append([]byte("Ed\x00\x00B2"), make([]byte, 32+16)...)
	b = append(append(append(b, m.ID[:]...), m.Priv...), sum[:]...)
	return "untrusted comment: minisign encrypted secret key\n" + base64.StdEncoding.EncodeToString(b) + "\n", m.PubLine()
}

// sign reads a key minisign made, signs each feed file that has no signature over the statement a box rebuilds, and verify accepts
// the result with the public half only; a file carried with its own signature is left as it is.
func TestSignAndVerify(t *testing.T) {
	secret, pub := signTestKey(t)
	k, err := parseSecretKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if k.publicLine() != pub {
		t.Fatalf("public half %s, minisign printed %s", k.publicLine(), pub)
	}
	dir := t.TempDir()
	feed, _ := json.MarshalIndent(communityfeed.Feed{Schema: communityfeed.FeedSchema, Version: "2026.12.19.1", Claims: []communityfeed.FeedClaim{}}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "research.json"), append(feed, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// identity.json carried forward, signed by the release key before
	rel := releasetest.NewMinisign(t)
	id, _ := json.Marshal(communityfeed.IdentityFeed{Schema: communityfeed.IdentityFeedSchema, Version: "2026.12.18.1", Items: []communityfeed.FeedIdentity{}})
	stmt, _ := communityfeed.IdentityStatement("2026.12.18.1", id)
	carried := rel.Sign(stmt)
	_ = os.WriteFile(filepath.Join(dir, "identity.json"), id, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "identity.json.minisig"), carried, 0o600)

	env := func(v string) func(string) string {
		return func(n string) string {
			if n == signingKeyEnv {
				return v
			}
			return ""
		}
	}
	var out bytes.Buffer
	if err := runSign([]string{"--dir", dir, "--pubkey", pub}, &out, &out, env(secret)); err != nil {
		t.Fatalf("sign: %v %s", err, out.String())
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "identity.json.minisig")); !bytes.Equal(got, carried) { //nolint:gosec // a file this test made in its own temporary directory
		t.Error("a carried signature was replaced")
	}
	sig, _ := os.ReadFile(filepath.Join(dir, "research.json.minisig")) //nolint:gosec // a file this test made in its own temporary directory
	if !strings.Contains(string(sig), "trusted comment: file:research.json version:2026.12.19.1\n") {
		t.Errorf("signature: %s", sig)
	}
	out.Reset()
	if err := runVerify([]string{"--dir", dir, "--pubkey", pub, "--pubkey", rel.PubLine()}, &out, &out); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.Contains(out.String(), "research.json 2026.12.19.1 ") || !strings.Contains(out.String(), "identity.json 2026.12.18.1 ") {
		t.Errorf("verify printed %q", out.String())
	}
	// a box that trusts only the release key refuses the feed key's signature
	if err := runVerify([]string{"--dir", dir, "--pubkey", rel.PubLine()}, &out, &out); err == nil {
		t.Error("verify accepted a key it was not given")
	}
	// a changed byte fails
	_ = os.WriteFile(filepath.Join(dir, "research.json"), append(feed, ' ', '\n'), 0o600)
	if err := runVerify([]string{"--dir", dir, "--pubkey", pub, "--pubkey", rel.PubLine()}, &out, &out); err == nil {
		t.Error("verify accepted a changed file")
	}
	// the secret must be the pair of --pubkey, and is required
	if err := runSign([]string{"--dir", dir, "--pubkey", rel.PubLine()}, &out, &out, env(secret)); err == nil {
		t.Error("signed with a key that is not the pair of --pubkey")
	}
	if err := runSign([]string{"--dir", dir, "--pubkey", pub}, &out, &out, env("")); err == nil {
		t.Error("signed with no key")
	}
}
