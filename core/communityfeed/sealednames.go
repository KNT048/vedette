package communityfeed

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Program names a box cannot place, sent to the project's daily feed run so it places them once for everyone. A name only a box
// knows may say something about who runs it, so it never stands anywhere in clear: the box seals its list for the public key of the
// feed run (nacl box, an anonymous sender), pads it to one of a few sizes, and sends nothing else: no contributor id, no box version,
// no device and no installed version. The relay and the public branch it writes to hold ciphertext only; the run opens it with a
// secret only its workflow has, and publishes each name it placed as a salted hash (core/namemap).

const (
	// NamesSchema names the format of the list, inside the sealed bytes.
	NamesSchema = "vedette.names.submission.v1"
	// SealedNamesSchema names the format of the body of POST <relay>/v1/submit-names.
	SealedNamesSchema = "vedette.names.sealed.v1"

	// NamesPublicKey is the feed run's public key (base64 of 32 bytes), made with `vedette-feed names-key`; its private half is the
	// workflow's secret NAMES_PRIVATE_KEY. A box seals for the key its release was built with, so replacing the pair leaves the lists
	// of older releases unreadable. "": a box sends no name.
	NamesPublicKey = "s6LPmBy7XbuF0FR3a1tGYnUGw0lShuwbMr+jR2qdSRA="

	// MaxStuckNames bounds the names of one list.
	MaxStuckNames = 200
)

// Why a box cannot place or compare a program.
const (
	// StuckNoProduct: nothing ties the name to a product of the public CVE data.
	StuckNoProduct = "no_product"
	// StuckVersion: the product is known, but the installed version cannot be compared with its affected versions.
	StuckVersion = "version_not_comparable"
)

// namesSizes are the sizes a list is padded to before it is sealed.
var namesSizes = []int{8 << 10, 32 << 10, 128 << 10}

// The forms of a version a box names instead of the version: a closed list (VersionShape).
const (
	ShapeNone       = "no_digits"
	ShapeNumber     = "number"
	ShapeDotted     = "dotted"
	ShapeLetter     = "dotted_letter"
	ShapeSuffix     = "dotted_suffix"
	ShapeDate       = "date"
	ShapeYear       = "year_release"
	ShapeBrackets   = "brackets"
	ShapeWords      = "words_and_numbers"
	ShapeOtherMarks = "other"
)

var (
	shapes = []string{ShapeNone, ShapeNumber, ShapeDotted, ShapeLetter, ShapeSuffix, ShapeDate, ShapeYear, ShapeBrackets, ShapeWords, ShapeOtherMarks}

	shapeDateRE   = regexp.MustCompile(`^(?:19|20)\d\d[-./]?(?:0[1-9]|1[0-2])[-./]?(?:0[1-9]|[12]\d|3[01])$`)
	shapeYearRE   = regexp.MustCompile(`^(?:(?:19|20)\d\d\s?[A-Za-z]{1,3}\d*|[A-Z]?(?:19|20)\d\d[a-z])$`)
	shapeNumberRE = regexp.MustCompile(`^\d+$`)
	shapeDottedRE = regexp.MustCompile(`^\d+(?:\.\d+)+$`)
	shapeLetterRE = regexp.MustCompile(`^\d+(?:\.\d+)*[a-z]{1,2}\d*$`)
	shapeSuffixRE = regexp.MustCompile(`^\d+(?:\.\d+)+[-_+~][0-9A-Za-z.+_~-]+$`)
)

// VersionShape is the form of version v: one of the closed list, holding nothing of v itself.
func VersionShape(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case !strings.ContainsAny(v, "0123456789"):
		return ShapeNone
	case shapeDateRE.MatchString(v):
		return ShapeDate
	case shapeNumberRE.MatchString(v):
		return ShapeNumber
	case shapeDottedRE.MatchString(v):
		return ShapeDotted
	case shapeYearRE.MatchString(v):
		return ShapeYear
	case shapeLetterRE.MatchString(v):
		return ShapeLetter
	case shapeSuffixRE.MatchString(v):
		return ShapeSuffix
	case strings.ContainsAny(v, "()[]"):
		return ShapeBrackets
	case strings.ContainsRune(v, ' '):
		return ShapeWords
	}
	return ShapeOtherMarks
}

// StuckName is one program as it leaves the box: its cleaned publisher and name (findings' IdentityKey: lower-case words, without
// version, architecture or language), why it is stuck, one CVE it is stuck on when there is one, and for a version that cannot be
// compared its form. In that case the product is known, so Publisher and Name are the product's public name, never the program's.
type StuckName struct {
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	Why       string `json:"why"`
	CVE       string `json:"cve,omitempty"`
	Shape     string `json:"shape,omitempty"`
}

// reNameLeak are the words no sent name may hold: a long run of digits (a serial, a phone or account number) or a long hexadecimal
// word (an id, a key).
var reNameLeak = regexp.MustCompile(`[0-9]{7,}|^[0-9a-f]{12,}$`)

// Validate checks an item's shape: words only, bounded, a closed reason and form.
func (n StuckName) Validate() error {
	for _, s := range []string{n.Publisher, n.Name} {
		if len(s) > maxIdentityText || s != strings.Join(strings.Fields(s), " ") {
			return invalid("name text")
		}
		for _, w := range strings.Fields(s) {
			if !identityWordRE.MatchString(w) || reNameLeak.MatchString(w) {
				return invalid("name word")
			}
		}
	}
	if n.Name == "" || len(strings.Fields(n.Publisher+" "+n.Name)) > 16 {
		return invalid("name length")
	}
	switch {
	case n.Why == StuckNoProduct && n.Shape == "":
	case n.Why == StuckVersion && slices.Contains(shapes, n.Shape):
	default:
		return invalid("reason or form")
	}
	if n.CVE != "" && !cveRE.MatchString(n.CVE) {
		return invalid("cve")
	}
	return nil
}

type namesList struct {
	Schema     string      `json:"schema"`
	KeyVersion int         `json:"key_version"`
	Items      []StuckName `json:"items"`
}

// SealedNames is the body of POST <relay>/v1/submit-names.
type SealedNames struct {
	Schema string `json:"schema"`
	Data   string `json:"data"` // base64 of the sealed list
}

// NewNamesKey makes a key pair for the feed run: both halves in base64.
func NewNamesKey() (public, private string, err error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(pub[:]), base64.StdEncoding.EncodeToString(priv[:]), nil
}

func namesKey(s string) (*[32]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, invalid("names key")
	}
	return (*[32]byte)(b), nil
}

// NamesPublicHalf is the public half of the feed run's private key, written as NamesPublicKey is.
func NamesPublicHalf(private string) (string, error) {
	priv, err := namesKey(private)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", invalid("names key")
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// SealNames builds the body of one submission of items for the public key: the valid items (the others are dropped), at most
// MaxStuckNames, in an order that says nothing of the box's, padded and sealed. It returns the items it holds. Nothing to send:
// no body.
func SealNames(public string, items []StuckName, random io.Reader) (body []byte, sent []StuckName, err error) {
	key, err := namesKey(public)
	if err != nil {
		return nil, nil, err
	}
	if random == nil {
		random = rand.Reader
	}
	for _, it := range items {
		if it.Validate() == nil && len(sent) < MaxStuckNames {
			sent = append(sent, it)
		}
	}
	if len(sent) == 0 {
		return nil, nil, nil
	}
	ordered := slices.Clone(sent)
	slices.SortFunc(ordered, func(a, b StuckName) int { return strings.Compare(a.Publisher+"\x00"+a.Name, b.Publisher+"\x00"+b.Name) })
	plain, err := json.Marshal(namesList{Schema: NamesSchema, KeyVersion: IdentityKeyVersion, Items: ordered})
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(namesSizes, func(n int) bool { return len(plain)+4 <= n })
	if i < 0 {
		return nil, nil, invalid("the list is too large")
	}
	padded := make([]byte, namesSizes[i])
	binary.BigEndian.PutUint32(padded, uint32(len(plain))) //nolint:gosec // bounded by namesSizes
	copy(padded[4:], plain)
	sealed, err := box.SealAnonymous(nil, padded, key, random)
	if err != nil {
		return nil, nil, err
	}
	body, err = json.Marshal(SealedNames{Schema: SealedNamesSchema, Data: base64.StdEncoding.EncodeToString(sealed)})
	return body, sent, err
}

// OpenNames opens one submission with the run's private key: the items that pass Validate, made by the cleaning this release runs.
func OpenNames(private string, body []byte) ([]StuckName, error) {
	priv, err := namesKey(private)
	if err != nil {
		return nil, err
	}
	pubBytes, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, invalid("names key")
	}
	if len(body) > MaxBody {
		return nil, invalid("submission too large")
	}
	var s SealedNames
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || s.Schema != SealedNamesSchema {
		return nil, invalid("not a sealed list of names")
	}
	sealed, err := base64.StdEncoding.DecodeString(s.Data)
	if err != nil {
		return nil, invalid("sealed data")
	}
	padded, ok := box.OpenAnonymous(nil, sealed, (*[32]byte)(pubBytes), priv)
	if !ok || len(padded) < 4 {
		return nil, invalid("the list does not open with this key")
	}
	n := int(binary.BigEndian.Uint32(padded))
	if n < 0 || n > len(padded)-4 {
		return nil, invalid("list length")
	}
	var l namesList
	if json.Unmarshal(padded[4:4+n], &l) != nil || l.Schema != NamesSchema || len(l.Items) > MaxStuckNames {
		return nil, invalid("list")
	}
	if l.KeyVersion != IdentityKeyVersion {
		return nil, invalid("identity key version")
	}
	return slices.DeleteFunc(l.Items, func(it StuckName) bool { return it.Validate() != nil }), nil
}
