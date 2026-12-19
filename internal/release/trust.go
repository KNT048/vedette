package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
)

// Trust is the set of keys a verification trusts. In production it comes from Embedded; tests (and
// the host's test seam) build it from the keys under testdata.
type Trust struct {
	Active, Backup MinisignKey        // the signing key and the offline recovery key
	Cosign         []*ecdsa.PublicKey // one key, or two during a rotation (update-manifest.md §5.2)
	TestOnly       bool               // set by a build with the releasetestkeys tag; callers should refuse it in production
	// Retired are minisign keys that no longer sign. They are used only by VerifyStoredIndex, to
	// re-verify the index the box stored while the keys were active (so a key rotation does not make
	// the box forget its sequence floor and revocations); they never accept a new index or manifest
	// (update-manifest.md §5.2).
	Retired []MinisignKey
	// Feed are the keys that sign the project's feed files and nothing else: VerifyFeedContent takes them beside Active and
	// Backup; no check of an index, a manifest or a mitigation pack reads them.
	Feed []MinisignKey
	// MinSequence is the lowest index sequence a box with nothing stored accepts: the release job
	// raises it at build time (MinSequenceText) so a fresh install cannot be fed an old index.
	MinSequence uint64
}

func (t Trust) validate() error {
	if len(t.Active.Key) != 32 || len(t.Backup.Key) != 32 {
		return errors.New("a minisign key is missing")
	}
	if t.Active.ID == t.Backup.ID || bytes.Equal(t.Active.Key, t.Backup.Key) {
		return errors.New("the two minisign keys are the same key")
	}
	for _, k := range t.Retired {
		if len(k.Key) != 32 || k.ID == t.Active.ID || k.ID == t.Backup.ID {
			return errors.New("a retired minisign key is malformed or is a current key")
		}
	}
	if err := t.validFeed(); err != nil {
		return err
	}
	if len(t.Cosign) == 0 || len(t.Cosign) > 2 {
		return errors.New("need one or two cosign keys")
	}
	for _, k := range t.Cosign {
		if k == nil || k.Curve != elliptic.P256() {
			return errors.New("cosign key is not ECDSA P-256")
		}
	}
	return nil
}

// validFeed checks the feed keys: well formed, and none of them a release key (current or retired), so a signature of the feed
// key can never pass for one of a release key's documents and the other way round.
func (t Trust) validFeed() error {
	for _, k := range t.Feed {
		if len(k.Key) != 32 {
			return errors.New("a feed key is malformed")
		}
		for _, r := range append([]MinisignKey{t.Active, t.Backup}, t.Retired...) {
			if k.ID == r.ID || bytes.Equal(k.Key, r.Key) {
				return errors.New("a feed key is also a release key")
			}
		}
	}
	return nil
}

// NewTrust builds a Trust from the printed forms of the keys.
func NewTrust(minisignActive, minisignBackup string, cosignPEM ...string) (Trust, error) {
	var t Trust
	var err error
	if t.Active, err = ParseMinisignPublicKey(minisignActive); err != nil {
		return Trust{}, err
	}
	if t.Backup, err = ParseMinisignPublicKey(minisignBackup); err != nil {
		return Trust{}, err
	}
	for _, p := range cosignPEM {
		k, err := ParseCosignPublicKey(p)
		if err != nil {
			return Trust{}, err
		}
		t.Cosign = append(t.Cosign, k)
	}
	return t, t.validate()
}

func parseTrust(active, backup, cosign string) (Trust, error) {
	if active == "" || backup == "" || cosign == "" {
		return Trust{}, errors.New("a key constant is empty")
	}
	return NewTrust(active, backup, cosign)
}

// ParseCosignPublicKey reads a PEM "PUBLIC KEY" block holding an ECDSA P-256 key (what cosign
// generate-key-pair writes to cosign.pub).
func ParseCosignPublicKey(p string) (*ecdsa.PublicKey, error) {
	if len(p) > 1024 {
		return nil, errors.New("cosign public key: too long")
	}
	blk, rest := pem.Decode([]byte(p))
	if blk == nil || blk.Type != "PUBLIC KEY" || len(bytesTrim(rest)) != 0 {
		return nil, errors.New("cosign public key: not a single PEM PUBLIC KEY block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("cosign public key: not PKIX")
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("cosign public key: not ECDSA P-256")
	}
	return ek, nil
}

func bytesTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == ' ' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// CosignKeyID names a cosign key in index.json revocations: lower-case hex SHA-256 of its
// PKIX (DER) encoding.
func CosignKeyID(k *ecdsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}
