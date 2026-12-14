// Package openjdkfacts is the facts file read from the OpenJDK Vulnerability Group's advisories (openjdk.json): per advisory, its
// date, the newest affected release of every release train the advisory names, and per CVE the trains it affects. The project's
// aggregator (cmd/vedette-feed) writes it from advisory pages a person saved, a release signs Statement over its bytes with the release
// key, and a box reads it as a line source (modules/feeds). The aggregator and the box read it with the same Parse, so a file the
// aggregator writes always reads on a box of the same release.
//
// Only facts are kept: CVE ids, train numbers, release numbers and dates. No text of an advisory (descriptions, components, scores)
// is ever copied into the file.
package openjdkfacts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// File is the name of the facts file and of its release asset; its signature is File + ".minisig".
	File = "openjdk.json"
	// Schema names the format of the file.
	Schema = "vedette.openjdk.v1"
	// StatementHeader is the first line of the statement the release key signs over the file: no other document the key signs (the
	// research feed, the index, the manifest, the mitigation packs) begins with it.
	StatementHeader = "vedette openjdk facts v1"
	// AdvisoryBase is where the OpenJDK Vulnerability Group publishes its advisories: an advisory is AdvisoryBase + its date.
	AdvisoryBase = "https://openjdk.org/groups/vulnerability/advisories/"

	// MaxBytes bounds a facts file a box reads; MaxAdvisories, MaxCVEs and MaxTrains bound what it holds.
	MaxBytes      = 4 << 20 // bytes of the file
	MaxAdvisories = 2000    // advisories in the file
	MaxCVEs       = 100_000 // CVEs over every advisory
	MaxTrains     = 20      // release trains one advisory names
)

// ErrInvalid is the error of a file that does not read: every error of Parse and Statement wraps it.
var ErrInvalid = errors.New("openjdkfacts: not a valid facts file")

// Facts is the whole file.
type Facts struct {
	Schema     string     `json:"schema"`
	Version    string     `json:"version"` // YYYY.MM.DD.N: a newer file has a newer version (NewerVersion)
	Advisories []Advisory `json:"advisories"`
}

// Advisory is what one advisory states: its date (YYYY-MM-DD), the newest affected release of each train it names (train number ->
// release as the advisory writes it: "17.0.21.0.3", "8u512"), and its CVEs. A train the advisory names that a CVE's Affected does not
// list is not affected by that CVE; a train it does not name is not stated.
type Advisory struct {
	Date   string            `json:"date"`
	Trains map[string]string `json:"trains"`
	CVEs   []CVE             `json:"cves"`
}

// CVE is one CVE of an advisory and the trains (keys of the advisory's Trains, in ascending order) it affects. A CVE is in one
// advisory only: one the advisories list more than once states nothing and is left out by the aggregator.
type CVE struct {
	CVE      string   `json:"cve"`
	Affected []string `json:"affected"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,6}$`)
	trainRE   = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
	// ReleaseRE is a release as an advisory writes it: a feature release and up to five more numbers (JEP 322: "27", "25.0.4.1",
	// "17.0.21.0.3"), or an update of Java 8 or earlier ("8u504", "7u211").
	ReleaseRE = regexp.MustCompile(`^(?:[1-9][0-9]{0,2}(?:\.[0-9]{1,4}){0,5}|[1-9]u[0-9]{1,4})$`)
	// CVERE is a CVE id.
	CVERE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// TrainOf is the release train a release names: its feature release ("17" of "17.0.21.0.3", "8" of "8u504"); "" when release is not
// a release ReleaseRE reads.
func TrainOf(release string) string {
	if !ReleaseRE.MatchString(release) {
		return ""
	}
	if i := strings.IndexAny(release, ".u"); i >= 0 {
		return release[:i]
	}
	return release
}

// Ref is the address of the advisory of a day (YYYY-MM-DD).
func Ref(date string) string { return AdvisoryBase + date }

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
// after it, the caps, valid dates in ascending order, trains and releases that read (each release of its own train), CVE ids that read
// and appear once in the whole file, and affected trains the advisory names, ascending. Any fault refuses the file: it is the
// aggregator's own output, which reads back through this function before it is written, so a fault is damage or a newer format.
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
	if len(f.Advisories) > MaxAdvisories {
		return Facts{}, invalid("more than %d advisories", MaxAdvisories)
	}
	seen := map[string]string{}
	prev, total := "", 0
	for _, a := range f.Advisories {
		if err := a.check(prev); err != nil {
			return Facts{}, err
		}
		prev = a.Date
		total += len(a.CVEs)
		if total > MaxCVEs {
			return Facts{}, invalid("more than %d CVEs", MaxCVEs)
		}
		for _, c := range a.CVEs {
			if d, dup := seen[c.CVE]; dup {
				return Facts{}, invalid("%s is in the advisories of %s and %s", c.CVE, d, a.Date)
			}
			seen[c.CVE] = a.Date
		}
	}
	return f, nil
}

func (a Advisory) check(prev string) error {
	d, err := time.Parse(time.DateOnly, a.Date)
	if err != nil || d.Format(time.DateOnly) != a.Date {
		return invalid("advisory date %q", clip(a.Date))
	}
	if a.Date <= prev {
		return invalid("advisory %s is not after %s", a.Date, prev)
	}
	if len(a.Trains) == 0 || len(a.Trains) > MaxTrains {
		return invalid("advisory %s names %d trains", a.Date, len(a.Trains))
	}
	for t, rel := range a.Trains {
		if !trainRE.MatchString(t) || TrainOf(rel) != t {
			return invalid("advisory %s: train %q, release %q", a.Date, clip(t), clip(rel))
		}
	}
	prevCVE := ""
	for _, c := range a.CVEs {
		if !CVERE.MatchString(c.CVE) {
			return invalid("advisory %s: CVE %q", a.Date, clip(c.CVE))
		}
		if prevCVE != "" && CompareCVE(c.CVE, prevCVE) <= 0 {
			return invalid("advisory %s: %s is not after %s", a.Date, c.CVE, prevCVE)
		}
		prevCVE = c.CVE
		if len(c.Affected) == 0 {
			return invalid("advisory %s: %s affects no train", a.Date, c.CVE)
		}
		for i, t := range c.Affected {
			if _, ok := a.Trains[t]; !ok {
				return invalid("advisory %s: %s affects train %q, which the advisory does not name", a.Date, c.CVE, clip(t))
			}
			if i > 0 && CompareTrain(t, c.Affected[i-1]) <= 0 {
				return invalid("advisory %s: %s: the affected trains are not in ascending order", a.Date, c.CVE)
			}
		}
	}
	return nil
}

// CompareCVE orders CVE ids by year, then number (CVE-2026-21933 before CVE-2026-114938); ids CVERE reads only.
func CompareCVE(a, b string) int {
	ya, na := cveParts(a)
	yb, nb := cveParts(b)
	if ya != yb {
		return compareInt(ya, yb)
	}
	return compareInt(na, nb)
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

// CompareTrain orders train numbers as numbers ("8" before "11").
func CompareTrain(a, b string) int {
	x, _ := strconv.Atoi(a)
	y, _ := strconv.Atoi(b)
	return compareInt(x, y)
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

// SortedTrains is the trains of an advisory in ascending order.
func (a Advisory) SortedTrains() []string {
	out := make([]string, 0, len(a.Trains))
	for t := range a.Trains {
		out = append(out, t)
	}
	slices.SortFunc(out, CompareTrain)
	return out
}

// Encode writes f as the file: indented, a final newline; it must read back whole through Parse, so nothing a box would refuse is
// ever written.
func Encode(f Facts) ([]byte, error) {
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

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
