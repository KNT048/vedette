// Package bulletinfacts is the facts file read from device makers' security bulletins (bulletins.json): per CVE and product, the
// release that fixes it as a bulletin, a security notice or a release's changelog states it, with the page that states it. The
// project's aggregator (cmd/vedette-feed) writes it from bulletin pages saved by its fetch step and read by the project's reader, a
// release signs Statement over its bytes with the release key, and a box reads it as a line source (modules/feeds). The aggregator
// and the box read it with the same Parse, so a file the aggregator writes always reads on a box of the same release.
//
// Only facts are kept: CVE ids, catalogue product keys, release numbers, dates and the page's address. No text of a bulletin is ever
// copied into the file.
//
// What one fact states: the vendor names Fixed as a release of Product that fixes CVE, on the page at URL (and, when From is given,
// the page names From as the first affected release). That is all. A fact does not say that only Fixed's release line is affected,
// nor that a line with no fact of its own is not: RouterOS 7.25's changelog includes CVE-2026-31431 (in CISA's KEV catalogue) and no
// page of the 7.24 line names it, which tells nothing about 7.24. Facts of one CVE and product add up (a stable and a long-term fix
// are two facts). What a release a fact does not cover means, an older line without a fix of its own above all, is the box's
// decision, not the file's. Parse checks the form of releases only (From is not Fixed): a reader of the file must itself leave out a
// fact whose Fixed does not read as a release of its product (Release), and must not use a From that does not read or is not
// before Fixed (versionscheme.Compare). A release line is the product's version scheme's (core/versionscheme, the catalogue's "scheme"); a
// product without a scheme numbers its releases with dots, and its line is the first two numbers ("7.25" of 7.25.3). Release reads a
// release that way.
package bulletinfacts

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
	"github.com/knt048/vedette/core/versionscheme"
)

const (
	// File is the name of the facts file and of its release asset; its signature is File + ".minisig".
	File = "bulletins.json"
	// Schema names the format of the file.
	Schema = "vedette.bulletins.v1"
	// StatementHeader is the first line of the statement the release key signs over the file: no other document the key signs (the
	// research feed, the index, the manifest, the mitigation packs, the OpenJDK facts) begins with it.
	StatementHeader = "vedette bulletin facts v1"

	// MaxBytes bounds the bytes of a facts file a box reads.
	MaxBytes = 4 << 20
	// MaxFacts bounds the facts in the file.
	MaxFacts = 20_000
	// MaxURL bounds the length of a fact's page address.
	MaxURL = 400
)

// ErrInvalid is the error of a file that does not read: every error of Parse and Statement wraps it.
var ErrInvalid = errors.New("bulletinfacts: not a valid facts file")

// Facts is the whole file.
type Facts struct {
	Schema  string `json:"schema"`
	Version string `json:"version"` // YYYY.MM.DD.N: a newer file has a newer version (NewerVersion)
	Facts   []Fact `json:"facts"`   // in Less order, each once
}

// Fact is what one page states of one CVE and product: see the package comment.
type Fact struct {
	Source  string `json:"source"`  // the source's id in content/catalog/bulletin-sources.json ("mikrotik-notices")
	URL     string `json:"url"`     // the page that states it (https)
	Date    string `json:"date"`    // the page's date, YYYY-MM-DD
	CVE     string `json:"cve"`     // CVE-YYYY-N
	Product string `json:"product"` // the catalogue product's key (core/productid.Key: "vendor|product", lower case)
	Fixed   string `json:"fixed"`   // the release that fixes it, as the page writes it ("7.25.1", "7.2.1-69057-11")
	From    string `json:"from,omitempty"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	// SourceRE is a source id.
	SourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	// CVERE is a CVE id.
	CVERE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	// ReleaseRE is a release as a fact keeps it: a digit first, then digits, letters, dots, dashes and underscores, no space.
	ReleaseRE = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,39}$`)
	productRE = regexp.MustCompile(`^[^|\s][^|]{0,99}\|[^|\s][^|]{0,99}$`)
	// dotted is a release of a product without a version scheme: two to four numbers.
	dotted = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?(?:\.([0-9]{1,6}))?$`)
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
// after it, the cap, and every fact's fields (a source id, an https address, a date, a CVE id, a product key in the catalogue's form,
// releases that read as ReleaseRE, From not Fixed), the facts in Less order and each once. Any fault refuses the file: it is the
// aggregator's own output, which reads back through this function before it is written, so a fault is damage or a newer format. A
// product this build's catalogue does not know, or a release its scheme does not read, is not a fault here: the box leaves that fact
// out (Release), so a newer file still reads on an older box.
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
		if err := x.check(); err != nil {
			return Facts{}, fmt.Errorf("fact %d: %w", i+1, err)
		}
		if i > 0 && !Less(f.Facts[i-1], x) {
			return Facts{}, invalid("fact %d (%s, %s) is not after the one before it, or repeats it", i+1, x.CVE, clip(x.Product))
		}
	}
	return f, nil
}

func (x Fact) check() error {
	switch {
	case !SourceRE.MatchString(x.Source):
		return invalid("source %q", clip(x.Source))
	case !pageURL(x.URL):
		return invalid("url %q", clip(x.URL))
	case !validDay(x.Date):
		return invalid("date %q", clip(x.Date))
	case !CVERE.MatchString(x.CVE):
		return invalid("CVE %q", clip(x.CVE))
	case !productRE.MatchString(x.Product) || x.Product != productid.NormalizeKey(x.Product):
		return invalid("product %q", clip(x.Product))
	case !ReleaseRE.MatchString(x.Fixed):
		return invalid("fixed %q", clip(x.Fixed))
	case x.From != "" && (!ReleaseRE.MatchString(x.From) || x.From == x.Fixed):
		return invalid("from %q", clip(x.From))
	}
	return nil
}

// pageURL says s is an https address with a host, no user, no fragment, no space or control character, at most MaxURL bytes.
func pageURL(s string) bool {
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

// Less is the order of the file: product, CVE (CompareCVE), fixed, source, address.
func Less(a, b Fact) bool { return Compare(a, b) < 0 }

// Compare orders two facts as Less does: -1, 0 or 1.
func Compare(a, b Fact) int {
	if c := strings.Compare(a.Product, b.Product); c != 0 {
		return c
	}
	if c := CompareCVE(a.CVE, b.CVE); c != 0 {
		return c
	}
	if c := strings.Compare(a.Fixed, b.Fixed); c != 0 {
		return c
	}
	if c := strings.Compare(a.Source, b.Source); c != 0 {
		return c
	}
	return strings.Compare(a.URL, b.URL)
}

// CompareCVE orders CVE ids by year, then number (CVE-2026-21933 before CVE-2026-114938); ids CVERE reads only.
func CompareCVE(a, b string) int {
	ya, na := cveParts(a)
	yb, nb := cveParts(b)
	if ya != yb {
		return compareInt(ya, yb)
	}
	if na != nb {
		return compareInt(na, nb)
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

func compareInt(a, b int) int {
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

// Release reads text as a release of the catalogue product key: in the product's version scheme, or, for a product without one, as
// two to four dotted numbers whose line is the first two ("7.25" of 7.25.3; 7.25 is that line's first release). A line's start
// ("7.2" of DSM), a pre-release ("7.26beta5") and a product the catalogue does not know do not read.
func Release(key, text string) (versionscheme.Version, bool) {
	p, ok := productid.ByKey(key)
	if !ok {
		return versionscheme.Version{}, false
	}
	if p.Scheme != "" {
		sc, ok := versionscheme.Lookup(p.Scheme)
		if !ok {
			return versionscheme.Version{}, false
		}
		v, ok := sc.Parse(text)
		if !ok || v.LineStart {
			return versionscheme.Version{}, false
		}
		return v, true
	}
	m := dotted.FindStringSubmatch(text)
	if m == nil {
		return versionscheme.Version{}, false
	}
	line := []int{atoi(m[1]), atoi(m[2])}
	var build []int
	for _, s := range m[3:] {
		if s != "" {
			build = append(build, atoi(s))
		}
	}
	name := m[1] + "." + m[2]
	return versionscheme.Version{Line: line, Build: build, Train: name, Label: text, Display: text}, true
}

// SameLine says a and b, read by Release for one product, are releases of one line.
func SameLine(a, b versionscheme.Version) bool {
	return a.Variant == b.Variant && slices.Equal(a.Line, b.Line)
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
