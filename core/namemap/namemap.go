// Package namemap is the file of program names the project's daily feed run placed (names.json): for a program's cleaned publisher
// and name that no box's own code ties to a product of the public CVE data, which product it is. The names come from a public package
// index and from the names boxes could not place; the file holds only a salted hash of each, so no name can be read from it. A name
// that can be guessed can be looked up in it: the hash keeps the list from being read, not from being tested.
//
// cmd/vedette-feed names writes the file, a release signs Statement over its bytes, and a box reads it with the same Parse, so a file
// the run writes always reads on a box of the same release.
//
// What an entry says: the program of this name is (FitExact), or is only a part of the family of (FitFamily), this product. A box
// lets such a choice open findings only, never decide "not affected", and a person's "Not this product" wins over it.
package namemap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/knt048/vedette/core/communityfeed"
)

const (
	// File is the name of the file and of its release asset; its signature is File + ".minisig".
	File = "names.json"
	// LedgerFile is the release asset beside it: every answer the file was made from, so that no name is asked twice. A box never
	// downloads it; File names its SHA-256.
	LedgerFile = "names-ledger.jsonl.xz"
	// Schema names the format of the file.
	Schema = "vedette.names.v1"
	// StatementHeader is the first line of the statement a release key signs over the file; no other signed document begins with it.
	StatementHeader = "vedette program names v1"

	// hashSalt starts every hashed name, so a hash made here is no hash of the same words anywhere else.
	hashSalt = "vedette program name v1\x00"

	// MaxBytes bounds the bytes of a file a box reads.
	MaxBytes = 16 << 20
	// MaxEntries bounds the entries of a file.
	MaxEntries = 100_000

	// FitExact is the fit of a name that is the product itself.
	FitExact = "exact"
	// FitFamily is the fit of a name that is one of the product's family.
	FitFamily = "family"
)

// ErrInvalid is the error of a file that does not read: every error of Parse and Statement wraps it.
var ErrInvalid = errors.New("namemap: not a valid file")

// Map is the whole file.
type Map struct {
	Schema  string `json:"schema"`
	Version string `json:"version"` // YYYY.MM.DD.N: a newer file has a newer version
	// KeyVersion is the version of the name cleaning that made the hashed words (communityfeed.IdentityKeyVersion): a box only reads a
	// file made by the cleaning it runs itself.
	KeyVersion int    `json:"key_version"`
	Notice     string `json:"notice"`
	// Ledger is the SHA-256 (hex) of the ledger released with the file, "" for none.
	Ledger string  `json:"ledger,omitempty"`
	Names  []Entry `json:"names"` // by hash, each hash once
}

// Entry is one placed name.
type Entry struct {
	Hash string `json:"h"` // Hash of the name
	// Kind, Vendor and Product are the product's key as the public CVE data names it (communityfeed.IdentityKey).
	Kind    string `json:"k"`
	Vendor  string `json:"v"`
	Product string `json:"p"`
	Fit     string `json:"fit"` // FitExact or FitFamily
	Model   string `json:"m"`   // the model's family, as the feed run names it
}

// Key is the product the entry names.
func (e Entry) Key() communityfeed.IdentityKey {
	return communityfeed.IdentityKey{Kind: e.Kind, Vendor: e.Vendor, Product: e.Product}
}

// Words are a cleaned publisher or name (findings' IdentityKey) as one word of letters and digits: the registry, a package index and a
// person write the same program with other spaces and marks ("7-Zip", "7zip"; "Notepad++", whose cleaned words are "notepad
// notepad++").
func Words(cleaned string) string {
	var b strings.Builder
	prev := ""
	for _, w := range strings.Fields(strings.ToLower(cleaned)) {
		if prev != "" && w != prev && strings.Trim(w, "+#") == prev {
			continue // the word with its marks, beside the word without
		}
		prev = w
		for _, r := range w {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// Hash is the hash a name is published under: the salted SHA-256 (hex) of the Words of its cleaned publisher and name; "" when the
// name has no word.
func Hash(publisher, name string) string {
	n := Words(name)
	if n == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(hashSalt + Words(publisher) + "\x00" + n))
	return hex.EncodeToString(sum[:])
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	hashRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	modelRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Check says the entry has its form: a hash, a product key as the identity feed writes one, a fit and a model family.
func (e Entry) Check() error {
	switch {
	case !hashRE.MatchString(e.Hash):
		return invalid("hash")
	case !e.Key().Valid():
		return invalid("product key")
	case e.Fit != FitExact && e.Fit != FitFamily:
		return invalid("fit")
	case !modelRE.MatchString(e.Model):
		return invalid("model")
	}
	return nil
}

// Statement is the text a release key signs for one file: the header, the file's version, then the SHA-256 of its bytes and its name.
func Statement(version string, data []byte) ([]byte, error) {
	if !versionRE.MatchString(version) {
		return nil, invalid("version")
	}
	sum := sha256.Sum256(data)
	return []byte(StatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + File + "\n"), nil
}

// Parse reads a file. A file that is too large, is not one JSON value, has another schema, or has no version or no list is refused. An
// entry that does not have its form (Entry.Check), stands out of order or twice is left out and counted in left, never the others
// with it; a field this release does not know is skipped: a box keeps reading the files of later releases of the feed run.
func Parse(data []byte) (m Map, left int, err error) {
	if len(data) > MaxBytes {
		return Map{}, 0, invalid("larger than %d bytes", MaxBytes)
	}
	var raw struct {
		Map
		Names []json.RawMessage `json:"names"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Map{}, 0, invalid("not readable JSON")
	}
	m = raw.Map
	switch {
	case m.Schema != Schema:
		return Map{}, 0, invalid("schema")
	case !versionRE.MatchString(m.Version):
		return Map{}, 0, invalid("version")
	case raw.Names == nil:
		return Map{}, 0, invalid("no names list")
	case len(raw.Names) > MaxEntries:
		return Map{}, 0, invalid("more than %d names", MaxEntries)
	}
	m.Names = make([]Entry, 0, len(raw.Names))
	last := ""
	for _, r := range raw.Names {
		var e Entry
		if json.Unmarshal(r, &e) != nil || e.Check() != nil || e.Hash <= last {
			left++
			continue
		}
		last = e.Hash
		m.Names = append(m.Names, e)
	}
	if m.Ledger != "" && !hashRE.MatchString(m.Ledger) {
		return Map{}, 0, invalid("ledger")
	}
	return m, left, nil
}
