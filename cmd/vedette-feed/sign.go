package main

// sign and verify: the feed files of a release are signed by the feed repository's daily workflow with the feed key, and checked as a
// box checks them.
//
//	vedette-feed sign --dir DIR --pubkey KEY
//	vedette-feed verify --dir DIR --pubkey KEY [--pubkey KEY ...] [--drop-bad-pack]
//
// sign signs every feed file in DIR that has no signature next to it (a file carried forward from the previous release keeps the
// signature it was published with) over the statement a box rebuilds for it (each file's own header: communityfeed, openjdkfacts,
// bulletinfacts, advisoryfacts, cvereadings), as minisign does (prehashed "ED", trusted comment "file:<name> version:<version>"), then verifies
// every signature in DIR with --pubkey. The secret key is the text of an unencrypted minisign secret key file (minisign -G -W), read
// from VEDETTE_FEED_SIGNING_KEY only, never written to disk, printed or logged; its public half must be --pubkey, so a wrong secret
// never publishes. verify checks every feed file in DIR against the keys given (a release's keys and the feed key: what a box
// trusts) and prints each file's version and SHA-256. The CVE pack's manifest (cvepack.go) is signed and checked the same way over its
// own statement, with the hashes of its two parts: sign wants both beside a new manifest, verify checks them when they are there.
// --drop-bad-pack is for the files of the release before, never for what a run publishes: a pack that is not signed, is damaged or is of
// a later format is removed from DIR with a warning, as if that release had none, so it cannot hold back the other feed files.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/blake2b"

	"github.com/knt048/vedette/core/advisoryfacts"
	"github.com/knt048/vedette/core/bulletinfacts"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/openjdkfacts"
	relkeys "github.com/knt048/vedette/internal/release"
)

// signingKeyEnv is the environment variable that holds the feed key's secret half.
const signingKeyEnv = "VEDETTE_FEED_SIGNING_KEY"

// feedFile is a file a release carries and a box verifies, with the statement a box rebuilds for it.
type feedFile struct {
	name      string
	statement func(data []byte) ([]byte, error)
}

// feedFiles are these and the files a paid step makes with a ledger beside them (ledgeredFiles).
var feedFiles = withLedgered([]feedFile{
	{communityfeed.FeedFile, func(d []byte) ([]byte, error) { return communityfeed.FeedStatement(headVersion(d), d) }},
	{communityfeed.IdentityFeedFile, func(d []byte) ([]byte, error) { return communityfeed.IdentityStatement(headVersion(d), d) }},
	{openjdkfacts.File, func(d []byte) ([]byte, error) { return openjdkfacts.Statement(openjdkfacts.VersionOf(d), d) }},
	{bulletinfacts.File, func(d []byte) ([]byte, error) { return bulletinfacts.Statement(bulletinfacts.VersionOf(d), d) }},
	{bulletinfacts.ChannelsFile, func(d []byte) ([]byte, error) { return bulletinfacts.ChannelStatement(bulletinfacts.VersionOf(d), d) }},
	{advisoryfacts.File, func(d []byte) ([]byte, error) { return advisoryfacts.Statement(advisoryfacts.VersionOf(d), d) }},
})

func withLedgered(files []feedFile) []feedFile {
	for _, l := range ledgeredFiles {
		files = append(files, feedFile{l.file, l.statement})
	}
	return files
}

// headVersion is the version field of a feed file ("" when it has none).
func headVersion(data []byte) string {
	var h struct {
		Version string `json:"version"`
	}
	_ = json.Unmarshal(data, &h)
	return h.Version
}

// secretKey is an unencrypted minisign secret key.
type secretKey struct {
	id   [8]byte
	priv ed25519.PrivateKey
}

// parseSecretKey reads the text of a minisign secret key file made with -W (no password): "Ed", no KDF, "B2", the key id, the 64-byte
// Ed25519 secret key and a BLAKE2b-256 checksum (zero in the files minisign 0.12 writes). An encrypted key is refused: the workflow's secret store protects it.
func parseSecretKey(text string) (secretKey, error) {
	var k secretKey
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(text, "\r", "")), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "untrusted comment:") {
		return k, errors.New("the signing key is not a minisign secret key file")
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(b) != 158 {
		return k, errors.New("the signing key is not a minisign secret key file")
	}
	if string(b[0:2]) != "Ed" || string(b[4:6]) != "B2" {
		return k, errors.New("the signing key is not an Ed25519 minisign key")
	}
	if b[2] != 0 || b[3] != 0 {
		return k, errors.New("the signing key is encrypted: store it without a password (minisign -C -W) in the workflow's secret")
	}
	sk := b[54:]
	copy(k.id[:], sk[0:8])
	k.priv = ed25519.PrivateKey(append([]byte(nil), sk[8:72]...))
	// minisign 0.12 leaves the checksum of an unencrypted key zero; the key's own public half must match its seed either way
	if sum := blake2b.Sum256(append(append([]byte("Ed"), sk[0:8]...), sk[8:72]...)); !bytes.Equal(sk[72:104], make([]byte, 32)) && !bytes.Equal(sum[:], sk[72:104]) {
		return k, errors.New("the signing key's checksum does not match: the key file is damaged")
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(k.priv.Seed()).Public().(ed25519.PublicKey), k.priv[32:]) {
		return k, errors.New("the signing key's halves do not match: the key file is damaged")
	}
	return k, nil
}

// publicLine is the key's public half as minisign prints it ("RWQ...").
func (k secretKey) publicLine() string {
	return base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), k.id[:]...), k.priv.Public().(ed25519.PublicKey)...))
}

// sign is a .minisig of msg: prehashed ("ED"), with the trusted comment tc.
func (k secretKey) sign(msg []byte, tc string) []byte {
	h := blake2b.Sum512(msg)
	sig := ed25519.Sign(k.priv, h[:])
	global := ed25519.Sign(k.priv, append(append([]byte{}, sig...), tc...))
	return []byte("untrusted comment: signature from the Vedette feed key\n" +
		base64.StdEncoding.EncodeToString(append(append([]byte("ED"), k.id[:]...), sig...)) + "\ntrusted comment: " + tc + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n")
}

// verifyLedger says the ledger beside l's signed file, when the directory has one, is the one the file names.
func verifyLedger(dir string, l signedLedgered, signed []byte) error {
	data, err := os.ReadFile(filepath.Join(dir, l.ledger)) //nolint:gosec // G304: a file of the directory the command was given
	if errors.Is(err, iofs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, want, err := l.read(signed)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != want {
		return fmt.Errorf("%s is not the ledger %s names", l.ledger, l.file)
	}
	return nil
}

// keysFlag collects --pubkey.
type keysFlag []string

func (f *keysFlag) String() string     { return strings.Join(*f, ",") }
func (f *keysFlag) Set(v string) error { *f = append(*f, v); return nil }

// feedTrust is a Trust that holds the given public keys as feed keys (VerifyFeedContent takes them alone).
func feedTrust(lines []string) (relkeys.Trust, error) {
	var t relkeys.Trust
	for _, l := range lines {
		k, err := relkeys.ParseMinisignPublicKey(l)
		if err != nil {
			return t, fmt.Errorf("--pubkey %q: %w", l, err)
		}
		t.Feed = append(t.Feed, k)
	}
	if len(t.Feed) == 0 {
		return t, errors.New("no --pubkey")
	}
	return t, nil
}

func runSign(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the directory of the release's files")
	var pub keysFlag
	fs.Var(&pub, "pubkey", "the feed key's public half (RWQ...): the secret key must be its pair")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *dir == "" || len(pub) != 1 {
		return errUsage
	}
	key, err := parseSecretKey(getenv(signingKeyEnv))
	if err != nil {
		return fmt.Errorf("sign: %s: %w", signingKeyEnv, err)
	}
	if key.publicLine() != pub[0] {
		return errors.New("sign: the signing key is not the pair of --pubkey: nothing was signed")
	}
	trust, err := feedTrust(pub)
	if err != nil {
		return err
	}
	signed := 0
	for _, f := range feedFiles {
		p := filepath.Join(*dir, f.name)
		data, err := os.ReadFile(p) //nolint:gosec // G304: a file of the directory the command was given
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := os.Stat(p + ".minisig"); err == nil {
			continue // carried forward with the signature it was published with
		}
		stmt, err := f.statement(data)
		if err != nil {
			return fmt.Errorf("sign: %s: %w", f.name, err)
		}
		sig := key.sign(stmt, "file:"+f.name+" version:"+headVersion(data))
		if err := relkeys.VerifyFeedContent(stmt, sig, trust); err != nil {
			return fmt.Errorf("sign: %s: the new signature does not verify: %w", f.name, err)
		}
		if err := writeFile(p+".minisig", sig); err != nil {
			return err
		}
		signed++
	}
	n, err := signPack(*dir, key, trust)
	if err != nil {
		return fmt.Errorf("sign: the CVE pack: %w", err)
	}
	signed += n
	_, _ = fmt.Fprintf(stdout, "vedette-feed: sign: %d files signed\n", signed)
	return nil
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "the directory of the release's files")
	var pub keysFlag
	dropPack := fs.Bool("drop-bad-pack", false, "remove a CVE pack that does not verify from --dir with a warning instead of failing (the release before, not the one to publish)")
	fs.Var(&pub, "pubkey", "a public key a box trusts for the feed (repeat: the release keys and the feed key)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *dir == "" || len(pub) == 0 {
		return errUsage
	}
	trust, err := feedTrust(pub)
	if err != nil {
		return err
	}
	n := 0
	for _, f := range feedFiles {
		p := filepath.Join(*dir, f.name)
		data, err := os.ReadFile(p) //nolint:gosec // G304: a file of the directory the command was given
		if errors.Is(err, iofs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(p + ".minisig") //nolint:gosec // G304: its signature next to it
		if err != nil {
			return fmt.Errorf("verify: %s has no signature", f.name)
		}
		stmt, err := f.statement(data)
		if err != nil {
			return fmt.Errorf("verify: %s: %w", f.name, err)
		}
		if err := relkeys.VerifyFeedContent(stmt, sig, trust); err != nil {
			return fmt.Errorf("verify: %s: %w", f.name, err)
		}
		for _, l := range ledgeredFiles {
			if f.name != l.file {
				continue
			}
			if err := verifyLedger(*dir, l, data); err != nil {
				return fmt.Errorf("verify: %w", err)
			}
		}
		sum := sha256.Sum256(data)
		_, _ = fmt.Fprintf(stdout, "%s %s %s\n", f.name, headVersion(data), hex.EncodeToString(sum[:]))
		n++
	}
	packs, err := verifyPack(*dir, trust, stdout)
	dropped := err != nil && *dropPack
	switch {
	case dropped:
		_, _ = fmt.Fprintf(stdout, "::warning::the published CVE pack does not verify (%s): it is taken as no pack\n", oneLine(err.Error(), 200))
		if err := dropBadPack(*dir); err != nil {
			return fmt.Errorf("verify: the CVE pack: %w", err)
		}
	case err != nil:
		return fmt.Errorf("verify: the CVE pack: %w", err)
	}
	if n+packs == 0 && !dropped {
		return fmt.Errorf("verify: no feed file in %s", *dir)
	}
	return nil
}
