// Package cvereadings is the file of CVE records read by an AI model (cve-readings.json). For a CVE whose affected versions stand
// only in words, the products and version ranges the record's own text states, or the maker's page the record names in their place. The project's daily feed run (cmd/vedette-feed
// readings) writes the file, a release signs Statement over its bytes, and a box reads it beside the record (modules/feeds). The feed run
// and the box read it with the same Parse, so a file the run writes always reads on a box of the same release.
//
// What a reading says: the record's words (or that page's) name these versions of the product as affected. That is all. A version outside every range is
// told nothing, so a reader never takes a reading as "not affected", nor as a part of the record's own list. The affected entries have
// the form of CVE JSON 5's (vendor, product, versions with version, lessThan and lessThanOrEqual, every one of status affected), so a
// box reads them with the reader it reads the record with.
package cvereadings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// File is the name of the file and of its release asset; its signature is File + ".minisig".
	File = "cve-readings.json"
	// LedgerFile is the release asset beside it that holds every answer the readings were made from, so that no record is read twice.
	// A box never downloads it; File names its SHA-256.
	LedgerFile = "cve-readings-ledger.jsonl.xz"
	// Schema names the format of the file.
	Schema = "vedette.cve-readings.v1"
	// StatementHeader is the first line of the statement a release key signs over the file; no other signed document begins with it.
	StatementHeader = "vedette cve readings v1"

	// MaxBytes bounds the bytes of a file a box reads.
	MaxBytes = 16 << 20
	// MaxReadings bounds the readings of a file.
	MaxReadings = 60_000
	// MaxAffected bounds the affected entries of a reading.
	MaxAffected = 24
	// MaxVersions bounds the versions of an entry.
	MaxVersions = 32
	// MaxName bounds the length of a vendor or product.
	MaxName = 120
	// MaxBound bounds the length of a version.
	MaxBound = 40
	// MaxPage bounds the length of a page's address.
	MaxPage = 400
)

// ErrInvalid is the error of a file that does not read: every error of Parse and Statement wraps it.
var ErrInvalid = errors.New("cvereadings: not a valid file")

// Readings is the whole file.
type Readings struct {
	Schema  string `json:"schema"`
	Version string `json:"version"` // YYYY.MM.DD.N: a newer file has a newer version (NewerVersion)
	Notice  string `json:"notice"`  // the terms of the records the readings were made from, and that a model made them
	// Ledger is the SHA-256 (hex) of the ledger released with the file, "" for none.
	Ledger   string    `json:"ledger,omitempty"`
	Readings []Reading `json:"readings"` // by CVE (year, then number), each CVE once
}

// Reading is what the text of one CVE record states: see the package comment.
type Reading struct {
	CVE   string `json:"cve"`
	Model string `json:"model"` // the model's family, as the feed run names it
	Day   string `json:"day"`   // the day it was read, YYYY-MM-DD
	// Page is the maker's page the versions were read from, the one the record names in their place; "" when the record's own text
	// states them.
	Page     string     `json:"page,omitempty"`
	Affected []Affected `json:"affected"`
}

// Affected is an affected entry in the form of CVE JSON 5.
type Affected struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	// Systems are the operating systems the record limits the entry to ("the client on Android and ChromeOS"), of the System constants,
	// sorted, each once; none when it names no limit. The same release of the product on another system is not said to be affected: a box
	// opens such an entry only on a device it knows to run one of them.
	Systems  []string  `json:"systems,omitempty"`
	Versions []Version `json:"versions"`
}

// The operating systems of Affected.Systems. SystemOther is one a box tells no device apart by (ChromeOS, FreeBSD, AIX, Solaris).
const (
	SystemAndroid = "android"
	SystemIOS     = "ios"
	SystemLinux   = "linux"
	SystemMacOS   = "macos"
	SystemOther   = "other"
	SystemWindows = "windows"
)

var systems = []string{SystemAndroid, SystemIOS, SystemLinux, SystemMacOS, SystemOther, SystemWindows}

// Version is one affected release (Version alone) or a range from Version ("0": from the first release) up to LessThan (excluded) or
// LessThanOrEqual (included).
type Version struct {
	Version         string `json:"version"`
	LessThan        string `json:"lessThan,omitempty"`
	LessThanOrEqual string `json:"lessThanOrEqual,omitempty"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	// CVERE is a CVE id.
	CVERE    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	modelRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)

	boundRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~()-]*$`)
	hashRE  = regexp.MustCompile(`^(?:[0-9a-f]{7,40}|[0-9A-F]{7,40})$`)
	stampRE = regexp.MustCompile(`[0-9]{9,}`)
	// packageRE is the marks of a distribution's or a container's package build: ".el9_4", ".fc41", "-1ubuntu2", "+deb12u1", ".amzn2",
	// ".module+el8", "-3.redhat_00001".
	packageRE = regexp.MustCompile(`(?i)(?:[._+-](?:el|fc|hum|amzn|rhel|sles|suse|ubuntu|deb|mga|cm|azl|oe)[0-9]|[0-9]ubuntu[0-9]|[._+-](?:module|redhat|ubuntu|debian)(?:[._+-]|$))`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Statement is the text a release key signs for one file: the header, the file's version, then the SHA-256 of its bytes and its name.
func Statement(version string, data []byte) ([]byte, error) {
	if !versionRE.MatchString(version) {
		return nil, invalid("version")
	}
	sum := sha256.Sum256(data)
	return []byte(StatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + File + "\n"), nil
}

// VersionOf is the version a file states, read before its signature is checked (to build the statement the signature is over); "" when
// the file has none that reads.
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

// Parse reads a file. A file that is too large, is not one JSON value, has another schema, or has no version or no list is refused. A
// reading that does not have its form (Reading.Check), or stands out of order or twice, is left out and counted in left, never the
// others with it: a box keeps reading the files of later releases of the feed run, which may state things it does not know.
func Parse(data []byte) (f Readings, left int, err error) {
	if len(data) > MaxBytes {
		return Readings{}, 0, invalid("larger than %d bytes", MaxBytes)
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return Readings{}, 0, invalid("%v", err)
	}
	switch {
	case f.Schema != Schema:
		return Readings{}, 0, invalid("schema %q", clip(f.Schema))
	case !versionRE.MatchString(f.Version):
		return Readings{}, 0, invalid("version %q", clip(f.Version))
	case f.Ledger != "" && !sha256RE.MatchString(f.Ledger):
		return Readings{}, 0, invalid("ledger %q", clip(f.Ledger))
	case f.Readings == nil:
		return Readings{}, 0, invalid("no readings list")
	case len(f.Readings) > MaxReadings:
		return Readings{}, 0, invalid("more than %d readings", MaxReadings)
	}
	kept, last := f.Readings[:0:0], ""
	for _, r := range f.Readings {
		if r.Check() != nil || last != "" && CompareCVE(last, r.CVE) >= 0 {
			left++
			continue
		}
		last = r.CVE
		kept = append(kept, r)
	}
	f.Readings = kept
	return f, left, nil
}

// Check says the reading has its form: a CVE id, a model family, a day, and at least one entry, each with a name and versions that read.
func (r Reading) Check() error {
	switch {
	case !CVERE.MatchString(r.CVE):
		return invalid("CVE %q", clip(r.CVE))
	case !modelRE.MatchString(r.Model):
		return invalid("model %q", clip(r.Model))
	case !validDay(r.Day):
		return invalid("day %q", clip(r.Day))
	case r.Page != "" && !PageURL(r.Page):
		return invalid("page %q", clip(r.Page))
	case len(r.Affected) == 0 || len(r.Affected) > MaxAffected:
		return invalid("%d affected entries", len(r.Affected))
	}
	for _, a := range r.Affected {
		if err := a.Check(); err != nil {
			return err
		}
	}
	return nil
}

// Check says the entry names a vendor and a product, only systems of the list, and at least one version, each in its form.
func (a Affected) Check() error {
	switch {
	case !name(a.Vendor):
		return invalid("vendor %q", clip(a.Vendor))
	case !name(a.Product):
		return invalid("product %q", clip(a.Product))
	case len(a.Versions) == 0 || len(a.Versions) > MaxVersions:
		return invalid("%d versions", len(a.Versions))
	}
	for i, s := range a.Systems { // one this release does not know would widen the entry to every system if it were skipped
		if !slices.Contains(systems, s) || i > 0 && a.Systems[i-1] >= s {
			return invalid("system %q", clip(s))
		}
	}
	for _, v := range a.Versions {
		if err := v.Check(); err != nil {
			return err
		}
	}
	return nil
}

// Check says the version is one release or a range with an end, every bound a release (Bound), "0" only as the start of a range.
func (v Version) Check() error {
	end := v.LessThan + v.LessThanOrEqual
	switch {
	case v.LessThan != "" && v.LessThanOrEqual != "":
		return invalid("both lessThan and lessThanOrEqual")
	case end == "" && v.Version == "0", v.Version != "0" && !Bound(v.Version):
		return invalid("version %q", clip(v.Version))
	case end != "" && (end == "0" || !Bound(end)):
		return invalid("end %q", clip(end))
	case v.LessThan != "" && v.LessThan == v.Version:
		return invalid("the range from %q is empty", clip(end))
	}
	return nil
}

// Bound says s can be a release a device reports: up to MaxBound letters, digits, dots, dashes, underscores, plus signs, tildes and
// brackets, with a digit, and none of the forms a record writes in a version's place: a source revision's hash, a time stamp, a
// distribution's package build. Such a value compares as a number and would call a fixed release affected.
func Bound(s string) bool {
	return len(s) <= MaxBound && boundRE.MatchString(s) && strings.ContainsAny(s, "0123456789") && !Revision(s) && !stampRE.MatchString(s) && !packageRE.MatchString(s)
}

// Revision says s reads as the hash of a source revision: 7 to 40 hexadecimal digits, some of them letters and some numbers, with
// nothing else.
func Revision(s string) bool {
	return hashRE.MatchString(s) && strings.ContainsAny(s, "abcdefABCDEF") && strings.ContainsAny(s, "0123456789")
}

func name(s string) bool {
	if s == "" || len(s) > MaxName || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	word := false
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
		word = word || unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return word
}

// PageURL says s is an https address with a host, no user, no fragment, no space or control character, at most MaxPage bytes.
func PageURL(s string) bool {
	if len(s) > MaxPage || strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 || strings.Contains(s, "#") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func validDay(s string) bool {
	d, err := time.Parse(time.DateOnly, s)
	return err == nil && d.Format(time.DateOnly) == s
}

// CompareCVE orders two CVE ids by year, then number: -1, 0 or 1.
func CompareCVE(a, b string) int {
	pa, pb := strings.SplitN(a, "-", 3), strings.SplitN(b, "-", 3)
	if len(pa) != 3 || len(pb) != 3 {
		return strings.Compare(a, b)
	}
	if c := strings.Compare(pa[1], pb[1]); c != 0 {
		return c
	}
	if c := compareNumber(pa[2], pb[2]); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// compareNumber compares two runs of digits as numbers.
func compareNumber(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return strings.Compare(a, b)
}

// NewerVersion says version a is newer than b; false when either does not read.
func NewerVersion(a, b string) bool {
	if !versionRE.MatchString(a) || !versionRE.MatchString(b) {
		return false
	}
	i, j := strings.LastIndexByte(a, '.'), strings.LastIndexByte(b, '.')
	if a[:i] != b[:j] {
		return a[:i] > b[:j]
	}
	return compareNumber(a[i+1:], b[j+1:]) > 0
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}
