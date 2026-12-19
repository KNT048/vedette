// Package advisoryfacts is the facts file read from device makers' machine-readable security advisories (CSAF 2.0) and their security
// bulletins (advisories.json): per exploited CVE and product, the versions the maker states affected, with the advisory that states it.
// The project's aggregator (cmd/vedette-feed) writes it from the advisories its fetch step saves (or a person saves by hand where a
// maker's terms allow no automated reading), a release signs Statement over its bytes with the release key, and a box reads it as a
// line source (modules/feeds). The aggregator and the box read it with the same Parse, so a file the aggregator writes always reads
// on a box of the same release.
//
// Only facts are kept: CVE ids, the product as the maker names it, release numbers, dates and the advisory's address. No text of an
// advisory is ever copied into the file.
//
// What one fact states: the maker names the versions of Product from Introduced (inclusive; "" for every earlier one) up to Fixed
// (exclusive) or LastAffected (inclusive) as affected by CVE, on the page at URL. An exact affected version is Introduced and
// LastAffected both that version. That is all: a version outside every fact is not stated anything about (the maker may not list
// every version it supports, or may list a product under another name), so a reader never reads a fact as "not affected".
//
// Product is the maker and the product as the advisory names them, in core/productid.Key's form: the maker as its brand
// (productid.MakerBrand: "hp" for "Hewlett Packard Enterprise"), the product as the advisory writes it without the maker's name in
// front ("hp|integrated lights-out 4"). It is not a catalogue key: a box reads a fact for every software line whose maker is the
// fact's (productid.SameMaker) and whose name shares a name key with the fact's product (productid.NameKeys).
package advisoryfacts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

const (
	// File is the name of the facts file and of its release asset; its signature is File + ".minisig".
	File = "advisories.json"
	// Schema names the format of the file.
	Schema = "vedette.advisories.v1"
	// StatementHeader is the first line of the statement the release key signs over the file: no other document the key signs (the
	// research feed, the index, the manifest, the mitigation packs, the OpenJDK and bulletin facts) begins with it.
	StatementHeader = "vedette advisory facts v1"

	// MaxBytes bounds the bytes of a facts file a box reads.
	MaxBytes = 8 << 20
	// MaxFacts bounds the facts in the file.
	MaxFacts = 40_000
	// MaxURL bounds the length of a fact's page address.
	MaxURL = 400
	// MaxProduct bounds the length of a fact's product, the box's line statements' bound (feeds_line_cve.product).
	MaxProduct = 60
)

// ErrInvalid is the error of a file that does not read: every error of Parse and Statement wraps it.
var ErrInvalid = errors.New("advisoryfacts: not a valid facts file")

// Facts is the whole file.
type Facts struct {
	Schema  string `json:"schema"`
	Version string `json:"version"` // YYYY.MM.DD.N: a newer file has a newer version (NewerVersion)
	Facts   []Fact `json:"facts"`   // in Less order, each once
}

// Fact is what one advisory states of one CVE and product: see the package comment.
type Fact struct {
	Source       string `json:"source"`  // the source's id in content/catalog/advisory-sources.json ("siemens-csaf")
	URL          string `json:"url"`     // the advisory that states it (https)
	Date         string `json:"date"`    // the advisory's date, YYYY-MM-DD
	CVE          string `json:"cve"`     // CVE-YYYY-N
	Product      string `json:"product"` // "brand|product" (package comment)
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	// SourceRE is a source id.
	SourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	// CVERE is a CVE id.
	CVERE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	// ReleaseRE is a release as a fact keeps it: a digit first, then digits, letters, dots, dashes, plus signs and underscores, no space.
	ReleaseRE = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]{0,39}$`)
	// productRE is "brand|product": a brand of letters and digits only (productid.MakerBrand), a product of up to 100 characters
	// without a bar, starting and ending with no space.
	productRE = regexp.MustCompile(`^[a-z0-9]{1,40}\|[^|\s](?:[^|]{0,98}[^|\s])?$`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Statement is the text the release key signs for one facts file: the header, the file's version, then the SHA-256 of the file's
// bytes and its name (the research feed's format, with its own header).
func Statement(version string, data []byte) ([]byte, error) {
	if !versionRE.MatchString(version) {
		return nil, invalid("version")
	}
	sum := sha256.Sum256(data)
	return []byte(StatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + File + "\n"), nil
}

// VersionOf is the version a file states, read before its signature is checked (to build the statement the signature is over); ""
// when the file has none that reads.
func VersionOf(data []byte) string {
	if len(data) > MaxBytes {
		return ""
	}
	var head struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &head) != nil || !versionRE.MatchString(head.Version) {
		return ""
	}
	return head.Version
}

// Parse reads a facts file whole or not at all: its size, its schema and version, no field it does not know at any level, no data
// after it, the cap, and every fact's fields (Fact.Check), the facts in Less order and each once. Any fault refuses the file: it is
// the aggregator's own output, which reads back through this function before it is written, so a fault is damage or a newer format.
func Parse(data []byte) (Facts, error) {
	if len(data) > MaxBytes {
		return Facts{}, invalid("larger than %d bytes", MaxBytes)
	}
	var f Facts
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Facts{}, invalid("%v", err)
	}
	if dec.More() {
		return Facts{}, invalid("trailing data")
	}
	if f.Schema != Schema {
		return Facts{}, invalid("schema %q", clip(f.Schema))
	}
	if !versionRE.MatchString(f.Version) {
		return Facts{}, invalid("version %q", clip(f.Version))
	}
	if f.Facts == nil {
		return Facts{}, invalid("no facts list")
	}
	if len(f.Facts) > MaxFacts {
		return Facts{}, invalid("more than %d facts", MaxFacts)
	}
	for i, x := range f.Facts {
		if err := x.Check(); err != nil {
			return Facts{}, fmt.Errorf("fact %d: %w", i+1, err)
		}
		if i > 0 && !Less(f.Facts[i-1], x) {
			return Facts{}, invalid("fact %d (%s, %s) is not after the one before it, or repeats it", i+1, x.CVE, clip(x.Product))
		}
	}
	return f, nil
}

// Check says the fact's fields have their form: a source id, an https address, a date, a CVE id, a product in "brand|product" form,
// releases that read as ReleaseRE, at least one bound, never both Fixed and LastAffected, and Introduced not Fixed.
func (x Fact) Check() error {
	switch {
	case !SourceRE.MatchString(x.Source):
		return invalid("source %q", clip(x.Source))
	case !PageURL(x.URL):
		return invalid("url %q", clip(x.URL))
	case !validDay(x.Date):
		return invalid("date %q", clip(x.Date))
	case !CVERE.MatchString(x.CVE):
		return invalid("CVE %q", clip(x.CVE))
	case len(x.Product) > MaxProduct || !productRE.MatchString(x.Product) || x.Product != productid.NormalizeKey(x.Product):
		return invalid("product %q", clip(x.Product))
	case x.Introduced == "" && x.Fixed == "" && x.LastAffected == "":
		return invalid("no version bound")
	case x.Fixed != "" && x.LastAffected != "":
		return invalid("both fixed and last_affected")
	}
	for _, r := range []string{x.Introduced, x.Fixed, x.LastAffected} {
		if r != "" && !ReleaseRE.MatchString(r) {
			return invalid("release %q", clip(r))
		}
	}
	if x.Introduced != "" && x.Introduced == x.Fixed {
		return invalid("introduced %q is the fix", clip(x.Introduced))
	}
	return nil
}

// PageURL says s is an https address with a host, no user, no fragment, no space or control character, at most MaxURL bytes.
func PageURL(s string) bool {
	if len(s) > MaxURL || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#")
}

func validDay(s string) bool {
	d, err := time.Parse(time.DateOnly, s)
	return err == nil && d.Format(time.DateOnly) == s
}

// Less is the order of the file: product, CVE (year, then number), introduced, fixed, last affected, source, address.
func Less(a, b Fact) bool { return Compare(a, b) < 0 }

// Compare orders two facts as Less does: -1, 0 or 1.
func Compare(a, b Fact) int {
	if c := strings.Compare(a.Product, b.Product); c != 0 {
		return c
	}
	if c := compareCVE(a.CVE, b.CVE); c != 0 {
		return c
	}
	for _, p := range [][2]string{{a.Introduced, b.Introduced}, {a.Fixed, b.Fixed}, {a.LastAffected, b.LastAffected}, {a.Source, b.Source}, {a.URL, b.URL}} {
		if c := strings.Compare(p[0], p[1]); c != 0 {
			return c
		}
	}
	return 0
}

func compareCVE(a, b string) int {
	ya, na := cveParts(a)
	yb, nb := cveParts(b)
	switch {
	case ya != yb:
		return cmpInt(ya, yb)
	case na != nb:
		return cmpInt(na, nb)
	}
	return strings.Compare(a, b)
}

func cveParts(id string) (year, num int) {
	f := strings.SplitN(id, "-", 3)
	if len(f) != 3 {
		return 0, 0
	}
	year, _ = strconv.Atoi(f[1])
	num, _ = strconv.Atoi(f[2])
	return year, num
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Encode writes f as the file: indented, a final newline; it must read back whole through Parse, so nothing a box would refuse is
// ever written.
func Encode(f Facts) ([]byte, error) {
	if f.Facts == nil {
		f.Facts = []Fact{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := Parse(b); err != nil {
		return nil, fmt.Errorf("the facts do not read back: %w", err)
	}
	return b, nil
}

// NewerVersion says whether version a is newer than b (YYYY.MM.DD.N compared as numbers; "" is older than any).
func NewerVersion(a, b string) bool {
	if b == "" {
		return a != ""
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, errX := strconv.Atoi(pa[i])
		y, errY := strconv.Atoi(pb[i])
		if errX != nil || errY != nil {
			return pa[i] > pb[i]
		}
		if x != y {
			return x > y
		}
	}
	return len(pa) > len(pb)
}

// ProductKey is a fact's product for a maker and a product as an advisory names them: the maker's brand (productid.MakerBrand), and
// the product's words without the maker's name in front, a part in brackets ("(iLO 4)": another name of the same product) or the
// space around them, lower case, cut at a word to MaxProduct. false when either is empty or the result does not have the fact's form.
func ProductKey(maker, product string) (string, bool) {
	brand := productid.MakerBrand(maker)
	words := strings.Fields(strings.ReplaceAll(dropBrackets(product), "|", " "))
	spellings := append(productid.MakerSpellings(maker), productid.Norm(maker), productid.NormVendor(maker))
	for k := len(words) - 1; k >= 1; k-- { // the longest run of first words that spells the maker ("Hewlett Packard Enterprise")
		if n := productid.Norm(strings.Join(words[:k], " ")); n != "" && slices.Contains(spellings, n) {
			words = words[k:]
			break
		}
	}
	name := strings.ToLower(strings.Join(words, " "))
	if slices.Contains(spellings, productid.Norm(name)) { // the maker's name alone names no product
		return "", false
	}
	for len(brand)+1+len(name) > MaxProduct { // a long name is cut at a word: a name key of its first words still names the product
		i := strings.LastIndexByte(name, ' ')
		if i <= 0 {
			return "", false
		}
		name = name[:i]
	}
	k := brand + "|" + name
	if brand == "" || name == "" || !productRE.MatchString(k) {
		return "", false
	}
	return k, true
}

// dropBrackets is s without its parts in round brackets.
func dropBrackets(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
