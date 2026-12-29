package bulletinfacts

// The channel build facts (channel-builds.json): what a maker's page of security updates for a product with update channels states,
// month by month: the lowest fixed build of each release line it lists and the CVEs of the month (Microsoft's security update notes
// for Microsoft 365 Apps and Office). The project's aggregator (cmd/vedette-feed) writes it from the page its fetch step saved, a
// release signs ChannelStatement over its bytes with the release key, and a box reads it as a line source (modules/feeds). Only facts
// are kept: dates, build numbers, CVE ids and the page's address; no text of the page.
//
// It is a file of its own, not part of bulletins.json: its facts mean more than a Fact does (a line the month lists no build for got
// no fix), and a box of an older release, which reads bulletins.json whole or not at all, never sees it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// ChannelsFile is the name of the channel build facts file and of its release asset; its signature is ChannelsFile + ".minisig".
	ChannelsFile = "channel-builds.json"
	// ChannelsSchema names the format of the file.
	ChannelsSchema = "vedette.channel-builds.v1"
	// ChannelsStatementHeader is the first line of the statement the release key signs over the file.
	ChannelsStatementHeader = "vedette channel build facts v1"

	// MaxChannelSources bounds the file's sources.
	MaxChannelSources = 16
	// MaxReleases bounds the dated entries of a source.
	MaxReleases = 1000
	// MaxLines bounds the release lines of an entry.
	MaxLines = 64
	// MaxReleaseCVEs bounds the CVEs of an entry.
	MaxReleaseCVEs = 2000
)

// Channels is the whole file.
type Channels struct {
	Schema  string          `json:"schema"`
	Version string          `json:"version"` // YYYY.MM.DD.N, as Facts.Version
	Sources []ChannelSource `json:"sources"` // by ID, each once
}

// ChannelSource is what one page states of one product.
type ChannelSource struct {
	ID      string `json:"id"`      // the source's id in content/catalog/bulletin-sources.json
	URL     string `json:"url"`     // the page (https)
	Product string `json:"product"` // the catalogue product's key
	// Prefix is what a device's version has before the build ("16.0." of Office's 16.0.20625.20206).
	Prefix string `json:"prefix"`
	// Records are the product names the maker's CVE records write the product's editions under: a record of one of them that ends its
	// affected versions at a build of the page dates a CVE the page left out (Complete).
	Records []string `json:"records,omitempty"`
	// Apart are the words that, inside a product's name as the box stores it, mark an edition of another platform or a hosted service
	// ("for mac", "online", an MSI edition's year): a CVE the page does not list, whose maker's record names only such products, is not in the installs
	// the page speaks for.
	Apart    []string         `json:"apart,omitempty"`
	Releases []ChannelRelease `json:"releases"` // by date, each once
}

// ChannelRelease is one dated entry of the page: the fixed builds and the CVEs it lists.
type ChannelRelease struct {
	Date   string   `json:"date"`   // YYYY-MM-DD
	Builds []string `json:"builds"` // "20625.20202": one per release line (the first number), the lowest the page lists for it
	CVEs   []string `json:"cves"`
}

var (
	buildRE  = regexp.MustCompile(`^([1-9][0-9]{3,4})\.([1-9][0-9]{3,5})$`)
	prefixRE = regexp.MustCompile(`^(?:[0-9]{1,4}\.){1,2}$`)
)

// Build reads a fixed build of the file: its release line and revision.
func Build(s string) (line, rev int, ok bool) {
	m := buildRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	return atoi(m[1]), atoi(m[2]), true
}

// ChannelStatement is the text the release key signs for one channel build facts file (Statement's format, its own header).
func ChannelStatement(version string, data []byte) ([]byte, error) {
	if !versionRE.MatchString(version) {
		return nil, invalid("version")
	}
	sum := sha256.Sum256(data)
	return []byte(ChannelsStatementHeader + "\nversion " + version + "\n" + hex.EncodeToString(sum[:]) + " " + ChannelsFile + "\n"), nil
}

// ParseChannels reads a channel build facts file whole or not at all, as Parse reads the facts file: its size, its schema and
// version, no unknown field, no data after it, the caps and every field.
func ParseChannels(data []byte) (Channels, error) {
	if len(data) > MaxBytes {
		return Channels{}, invalid("larger than %d bytes", MaxBytes)
	}
	var f Channels
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Channels{}, invalid("%v", err)
	}
	switch {
	case dec.More():
		return Channels{}, invalid("trailing data")
	case f.Schema != ChannelsSchema:
		return Channels{}, invalid("schema %q", clip(f.Schema))
	case !versionRE.MatchString(f.Version):
		return Channels{}, invalid("version %q", clip(f.Version))
	case f.Sources == nil || len(f.Sources) > MaxChannelSources:
		return Channels{}, invalid("sources")
	}
	for i, s := range f.Sources {
		if i > 0 && strings.Compare(f.Sources[i-1].ID, s.ID) >= 0 {
			return Channels{}, invalid("source %q out of order", clip(s.ID))
		}
		if err := s.check(); err != nil {
			return Channels{}, err
		}
	}
	return f, nil
}

func (s ChannelSource) check() error {
	switch {
	case !SourceRE.MatchString(s.ID) || !pageURL(s.URL) || !productRE.MatchString(s.Product) || !prefixRE.MatchString(s.Prefix):
		return invalid("source %q: id, url, product or prefix", clip(s.ID))
	case badNames(s.Records) || badNames(s.Apart):
		return invalid("source %q: record names", s.ID)
	case len(s.Releases) > MaxReleases:
		return invalid("source %q: more than %d releases", s.ID, MaxReleases)
	}
	for i, r := range s.Releases {
		if !validDay(r.Date) || i > 0 && s.Releases[i-1].Date >= r.Date {
			return invalid("source %q: release date %q", s.ID, clip(r.Date))
		}
		if len(r.Builds) == 0 || len(r.Builds) > MaxLines || len(r.CVEs) == 0 || len(r.CVEs) > MaxReleaseCVEs {
			return invalid("source %q: release %s: builds or CVEs", s.ID, r.Date)
		}
		lines := map[int]bool{}
		for _, b := range r.Builds {
			line, _, ok := Build(b)
			if !ok || lines[line] {
				return invalid("source %q: release %s: build %q", s.ID, r.Date, clip(b))
			}
			lines[line] = true
		}
		for j, c := range r.CVEs {
			if !CVERE.MatchString(c) || j > 0 && CompareCVE(r.CVEs[j-1], c) >= 0 {
				return invalid("source %q: release %s: CVE %q", s.ID, r.Date, clip(c))
			}
		}
	}
	return nil
}

// EncodeChannels writes f as the file, and only what reads back through ParseChannels.
func EncodeChannels(f Channels) ([]byte, error) {
	if f.Sources == nil {
		f.Sources = []ChannelSource{}
	}
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := ParseChannels(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Span is one range of versions a CVE affects: from From (inclusive; "" for the first) to before Fixed.
type Span struct{ From, Fixed string }

// Affected is, per CVE of the source, the versions its page states affected, of the source's own major version only. A CVE's fixed
// builds are those of every entry that lists it: the earliest first, a later one replacing only the lines it names (an out-of-band
// entry lists few). A version of a line with a fixed build is affected below it. A line none of those entries lists is fixed from
// the build it gets in the first later entry that lists it (a line's updates hold the fixes before them); with no later one it got
// no fix, and is affected up to the next line that has one, which it updates to (up to past the newest listed line when none
// above it has one yet). A version of a line higher than every line the
// page had listed by the newest of those entries is later than the fix.
func (s ChannelSource) Affected() map[string][]Span {
	listings := map[string][]int{} // CVE -> the releases that list it, by date
	for i, r := range s.Releases {
		for _, c := range r.CVEs {
			listings[c] = append(listings[c], i)
		}
	}
	known := map[string][]Span{} // by listings: the CVEs of one entry share their answer
	out := make(map[string][]Span, len(listings))
	for cve, at := range listings {
		key := fmt.Sprint(at)
		sp, ok := known[key]
		if !ok {
			sp = s.spans(at)
			known[key] = sp
		}
		out[cve] = sp
	}
	return out
}

// spans is the affected versions of a CVE the releases at these indexes list.
func (s ChannelSource) spans(at []int) []Span {
	fixed := map[int]int{} // release line -> the revision that fixes it
	for _, i := range at {
		for _, b := range s.Releases[i].Builds {
			if line, rev, ok := Build(b); ok {
				fixed[line] = rev
			}
		}
	}
	last := at[len(at)-1]
	newest := 0 // the highest line the page had listed by then: an out-of-band entry's own lines say nothing of the others
	for _, r := range s.Releases[:last+1] {
		for _, b := range r.Builds {
			if line, _, ok := Build(b); ok {
				newest = max(newest, line)
			}
		}
	}
	for _, r := range s.Releases[last+1:] {
		for _, b := range r.Builds {
			if line, rev, ok := Build(b); ok {
				if _, have := fixed[line]; !have {
					fixed[line] = rev
				}
			}
		}
	}
	var out []Span
	from := s.Prefix + "0" // another major version than the page's is not stated at all
	for _, line := range slices.Sorted(maps.Keys(fixed)) {
		out = append(out, Span{From: from, Fixed: s.Prefix + strconv.Itoa(line) + "." + strconv.Itoa(fixed[line])})
		from = s.Prefix + strconv.Itoa(line+1) + ".0"
		if line >= newest {
			return out
		}
	}
	// no entry has a build of the newest lines yet: they are affected, and only a release after all of them holds the fix
	return append(out, Span{From: from, Fixed: s.Prefix + strconv.Itoa(newest+1) + ".0"})
}

// All is the run of every version of the source's major version: what a statement that names no build is about.
func (s ChannelSource) All() Held {
	parts := strings.Split(strings.TrimSuffix(s.Prefix, "."), ".")
	parts[len(parts)-1] = strconv.Itoa(atoi(parts[len(parts)-1]) + 1)
	return Held{From: s.Prefix + "0", Before: strings.Join(parts, ".")}
}

// Complete returns s with the CVEs its page left out and the maker's own records date: fixed holds, per CVE, a build a record of one
// of s.Records ends the affected versions at (without Prefix). A CVE the page lists keeps what the page says. Another is added to the
// earliest release whose build of that line is at or past the record's: the release that carried the fix. A build of a line the page
// never lists (an MSI edition's) adds nothing.
func (s ChannelSource) Complete(fixed map[string]string) ChannelSource {
	listed := map[string]bool{}
	for _, r := range s.Releases {
		for _, c := range r.CVEs {
			listed[c] = true
		}
	}
	add := map[int][]string{}
	for cve, build := range fixed {
		line, rev, ok := Build(build)
		if !ok || listed[cve] || !CVERE.MatchString(cve) {
			continue
		}
		for i, r := range s.Releases {
			if slices.ContainsFunc(r.Builds, func(b string) bool { l, v, ok := Build(b); return ok && l == line && v >= rev }) {
				add[i] = append(add[i], cve)
				break
			}
		}
	}
	s.Releases = slices.Clone(s.Releases)
	for i, cves := range add {
		s.Releases[i].CVEs = slices.SortedFunc(slices.Values(append(slices.Clone(s.Releases[i].CVEs), cves...)), CompareCVE)
	}
	return s
}

func badNames(names []string) bool {
	return len(names) > MaxLines || slices.ContainsFunc(names, func(n string) bool { return n == "" || len(n) > 100 })
}

// Held is a run of versions that hold a fix: From (inclusive) to before Before ("" for no end).
type Held struct{ From, Before string }

// Floor is what the page says of a CVE published before its first entry. The builds it lists hold every earlier fix of their release
// line, so from the lowest build the page ever lists for a line on, such a CVE is fixed; and every build of a line newer than all of
// the first entry's is later than the fix. Nothing is stated below a line's lowest listed build, nor of a line the page never
// lists under the first entry's newest. day is the first entry's date; "" and no runs for a source with no entry.
func (s ChannelSource) Floor() (day string, held []Held) {
	if len(s.Releases) == 0 {
		return "", nil
	}
	newest := 0
	for _, b := range s.Releases[0].Builds {
		if line, _, ok := Build(b); ok {
			newest = max(newest, line)
		}
	}
	lowest := map[int]int{}
	for _, r := range s.Releases {
		for _, b := range r.Builds {
			if line, rev, ok := Build(b); ok && (lowest[line] == 0 || rev < lowest[line]) {
				lowest[line] = rev
			}
		}
	}
	version := func(line, rev int) string { return s.Prefix + strconv.Itoa(line) + "." + strconv.Itoa(rev) }
	for _, line := range slices.Sorted(maps.Keys(lowest)) {
		if line <= newest {
			held = append(held, Held{From: version(line, lowest[line]), Before: version(line+1, 0)})
		}
	}
	return s.Releases[0].Date, append(held, Held{From: version(newest+1, 0), Before: s.All().Before})
}
