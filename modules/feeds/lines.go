package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/productid"
)

// Line sources. A vendor that states per release line whether a CVE affects the line (Node.js's security working group: "22.x"
// vulnerable, "^22.23.4" patched) is read into feeds_line_cve (the source speaks about the CVE for the product) and feeds_line_status
// (one row per line it lists). How the vendor's data reads, and what a line it does not list means, is data
// (content/catalog/line-sources.json), never code. A source of line support only (endoflife.date) fills feeds_line_support: when a
// line was released and until when its vendor assesses it; it never decides a CVE. Findings reads all three through LineData. From
// the same file it fills feeds_release_line (releaselines.go): the first release day of every line of the products it names by CPE.

const (
	nodeLineFeedID = "nodejs-security-wg" // Node.js security working group, vuln/core/index.json
	eolFeedID      = "endoflife-date"     // endoflife.date API v1, products/full: line support only

	// DecoderNodeLines is the decoder of the Node.js line source (parseNodeLines).
	DecoderNodeLines Decoder = "nodejs-security-wg"
	// DecoderEOL is the decoder of the endoflife.date support source (parseEOL).
	DecoderEOL Decoder = "endoflife-date"

	nodeLineNotice = "MIT, Node.js security working group (nodejs/security-wg). Facts only: CVE ids and the affected and patched release lines."
	eolNotice      = "MIT, endoflife.date. Facts only: release lines, their first release and support dates; never a CVE verdict on its own."
)

// Conventions of line-sources.json: what a listed row states (Listed) and what a line the source does not list means (Absent).
const (
	ListedSemverRange = "semver_range"
	// ListedOSVRanges says the rows are the affected ranges an OSV record states for a package (lines_osv.go): each row is one range
	// (its line is the range's first affected release, "0" from the first release), not a release line of the product.
	ListedOSVRanges = "osv_ranges"
	// ListedFixedRelease says a row states one way that a release line is fixed from a release on (status fixed, explicit): a version
	// of the line at or past it is not affected, one below it is not stated affected (the vendor's list of a release's fixes also holds
	// the CVEs of other components). The source's convention for lines it does not list comes as rows of its own (status unaffected,
	// explicit false), so its absent is unknown (lines_dotnet.go).
	ListedFixedRelease = "fixed_release"
	// ListedRanges says the rows are the affected ranges a maker's advisory states for a product (lines_advisories.go): each row is one
	// range of versions (its line the range's first affected release, "0" from the first release), not a release line of the product,
	// read as an OSV record's ranges are. Only for a raise-only source (absent unknown): a version outside every range is told nothing.
	ListedRanges = "ranges"
	// ListedParts says a statement places the CVE in parts of the product (Microsoft's .NET announcements, lines_announcements.go:
	// the runtime, ASP.NET Core, the Windows Desktop runtime, the SDK, a package an app brings), which NVD and the CVE records file
	// under the product's one name (LineCover.In). Its rows are the affected releases of one part on one release line (partLine), limited
	// to the operating systems the vendor names (Platforms). A line it does not list is not stated.
	ListedParts                 = "parts"
	AbsentUnaffectedIfSupported = "unaffected_if_supported"
	AbsentUnknown               = "unknown"
)

// Ranks of line-sources.json: where a line source stands in findings' source precedence (findings precedence.go).
const (
	RankVendor           = "vendor"            // the product's vendor states it (the default)
	RankReviewedDatabase = "reviewed_database" // a reviewed ecosystem database: GitHub's reviewed advisories, the Go vulnerability database
)

// LineSourceDef is one row of line-sources.json's sources.
type LineSourceDef struct {
	Source   string   `json:"source"`
	Name     string   `json:"name"` // how findings' texts name the source ("The Node.js security team")
	Products []string `json:"products"`
	Listed   string   `json:"listed"`
	Absent   string   `json:"absent"`
	// Builds are the distributions of the product whose releases the source numbers ("Oracle"): a release past the newest affected one
	// of a line is fixed only for them. Empty: every build.
	Builds []string `json:"builds"`
	// OnlyBuilds are the builds the source speaks for at all (the OpenJDK advisories: the builds of OpenJDK's source a vendor numbers in
	// a known way, not Oracle's own, which Oracle's CSAF speaks for): every statement of the source is limited to them
	// (LineCover.OnlyBuilds), a build not named and an unknown one included. Each must be a build the product's catalogue entry names, and Builds a subset. Empty: every build.
	OnlyBuilds []string `json:"only_builds"`
	// CSAF says, per catalogue product id, how the source's CSAF documents name the product (listed last_affected).
	CSAF map[string]CSAFSelector `json:"csaf"`
	// OSV says, per catalogue product id, the OSV packages whose records speak for it ("Go:github.com/caddyserver/caddy/v2": the
	// ecosystem and the package name, listed osv_ranges; one per product). Findings reads a distribution's package by such a source only
	// as its upstream release (judgedUpstream), and the source's proof speaks for the upstream build only.
	OSV map[string][]string `json:"osv"`
	// Rank is where the source stands in the order of authority of findings' source precedence: vendor (the product's vendor states it:
	// the default) or reviewed_database (a reviewed ecosystem database: below the vendor, above NVD).
	Rank string `json:"rank"`
	// ConventionNeedsRanges: the source's convention rows hold only where NVD or the CVE record states ranges of the product for the
	// CVE (none of them covering the version): a CVE no one else has assessed yet is not decided by the convention alone.
	ConventionNeedsRanges bool `json:"convention_needs_ranges"`
	// RaiseOnly: the source's statements can open a finding, never close or downgrade one: findings reads its affected rows (and the
	// fix release they name) and nothing else of it; a fixed, not affected, outside-the-ranges or unlisted-line verdict decides nothing.
	RaiseOnly bool `json:"raise_only"`
	// Line is the source's own rule for a version's release line, read for a product whose catalogue entry has none (no trains:
	// RouterOS, one OS per device): "major" (the first number) or "major.minor" (the first two). A product with trains keeps its own;
	// "" for none: the source's rows are then never read for a product without trains (findings sourceLine). Only a raise-only source
	// may state one: findings' other reads of a line (an NVD row naming the line, the unlisted-line convention) still take the product's
	// own, so a source that closes could otherwise close such a version without them.
	Line string `json:"line"`
	// ByName: the source names products as their makers do, not as catalogue products (the makers' advisories): it lists no products,
	// and findings reads a statement for every software line whose maker is the statement's and whose name shares a name key with its
	// product (productid.SameMaker, productid.NameKeys). Only a raise-only source listing ranges may: a loose name match may open a
	// finding, never close one.
	ByName bool   `json:"by_name"`
	Ref    string `json:"ref"`
}

type lineSourcesFile struct {
	About   string          `json:"_about"`
	Sources []LineSourceDef `json:"sources"`
	Support []struct {
		Source   string            `json:"source"`
		Products map[string]string `json:"products"` // catalogue id -> the product's name at the source
	} `json:"support"`
}

// lineCatalogue is line-sources.json read and checked: the line sources by feed id with their products' keys, the OSV packages of each
// source listing osv_ranges, and the support sources' names of each product.
type lineCatalogue struct {
	sources map[string]LineSourceDef
	keys    map[string][]string                       // source -> the catalogue keys of its products
	osv     map[string]map[string]string              // source -> OSV package ("Go:<module path>") -> catalogue key
	support map[string]map[string]string              // source -> name at the source -> catalogue key
	parts   map[string]map[string]map[string]CSAFPart // source -> catalogue key -> component -> the builds known to ship none of it
}

var lineCat = sync.OnceValues(func() (lineCatalogue, error) { return parseLineSources(catalogdata.LineSources) })

// osvPackageRE is an OSV package line-sources.json names: its ecosystem (Go only for now) and the package's name, a Go module path.
var osvPackageRE = regexp.MustCompile(`^Go:[a-z0-9.-]{1,100}(/[A-Za-z0-9._~-]{1,100}){0,10}$`)

// addOSV records the OSV packages of a source listing osv_ranges, each speaking for one of the source's products only.
func (c *lineCatalogue) addOSV(s LineSourceDef) error {
	if len(s.OSV) == 0 {
		return nil
	}
	m := map[string]string{}
	for id, pkgs := range s.OSV {
		p, ok := productid.ByID(id)
		if !ok || !slices.Contains(s.Products, id) || len(pkgs) == 0 {
			return fmt.Errorf("feeds: line-sources.json: source %q: osv names %q, not one of its products, or no package", s.Source, id)
		}
		if len(pkgs) != 1 { // a module's path names its major versions; two modules of one product would leave the majors between them unstated
			return fmt.Errorf("feeds: line-sources.json: source %q: product %q names %d osv packages, not one", s.Source, id, len(pkgs))
		}
		for _, pkg := range pkgs {
			if !osvPackageRE.MatchString(pkg) || m[pkg] != "" {
				return fmt.Errorf("feeds: line-sources.json: source %q: osv package %q is not an ecosystem and a name, or named twice", s.Source, pkg)
			}
			m[pkg] = p.Key
		}
	}
	for _, id := range s.Products {
		if len(s.OSV[id]) == 0 {
			return fmt.Errorf("feeds: line-sources.json: source %q: product %q has no osv package", s.Source, id)
		}
	}
	c.osv[s.Source] = m
	return nil
}

// parseLineSources reads line-sources.json: every source is a built-in feed with a known convention and catalogue products.
func parseLineSources(b []byte) (lineCatalogue, error) {
	var f lineSourcesFile
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: %w", err)
	}
	c := lineCatalogue{sources: map[string]LineSourceDef{}, keys: map[string][]string{}, osv: map[string]map[string]string{}, support: map[string]map[string]string{},
		parts: map[string]map[string]map[string]CSAFPart{}}
	key := func(id string) (string, error) {
		p, ok := productid.ByID(id)
		if !ok {
			return "", fmt.Errorf("feeds: line-sources.json: %q is not a catalogue product", id)
		}
		return p.Key, nil
	}
	for _, s := range f.Sources {
		src, ok := BuiltinByID(s.Source)
		if !ok || strings.TrimSpace(s.Name) == "" || len(s.Products) == 0 && !s.ByName ||
			s.Listed != ListedSemverRange && s.Listed != ListedLastAffected && s.Listed != ListedOSVRanges && s.Listed != ListedFixedRelease && s.Listed != ListedRanges && s.Listed != ListedParts ||
			s.Absent != AbsentUnaffectedIfSupported && s.Absent != AbsentUnaffectedIfAssessed && s.Absent != AbsentUnknown ||
			s.Rank != "" && s.Rank != RankVendor && s.Rank != RankReviewedDatabase ||
			s.Line != "" && s.Line != string(productid.TrainsMajor) && s.Line != string(productid.TrainsMajorMinor) {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: unknown feed, no product, unknown convention, rank or line rule", s.Source)
		}
		// an OSV record lists the affected ranges of a package: a version it does not list is not stated, so no convention reads it
		if (s.Listed == ListedOSVRanges) != (len(s.OSV) > 0) || s.Listed == ListedOSVRanges && s.Absent != AbsentUnknown {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: osv packages go with listed osv_ranges and absent unknown", s.Source)
		}
		// a fixed release says nothing of a line it does not list: the source states its convention as rows, never by absence
		if s.Listed == ListedFixedRelease && (s.Absent != AbsentUnknown || len(s.CSAF) > 0) || s.ConventionNeedsRanges && s.Listed != ListedFixedRelease {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: listed fixed_release goes with absent unknown and no csaf; convention_needs_ranges with fixed_release only", s.Source)
		}
		// only Oracle's CSAF reads CSAF documents; the builds a source numbers are among those it speaks for
		if len(s.CSAF) > 0 && src.Decoder != DecoderOracleCSAF ||
			len(s.OnlyBuilds) > 0 && slices.ContainsFunc(s.Builds, func(b string) bool { return !slices.Contains(s.OnlyBuilds, b) }) {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: csaf without Oracle's CSAF feed, or builds outside only_builds", s.Source)
		}
		if s.Line != "" && !s.RaiseOnly {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: line rule only for a raise-only source", s.Source)
		}
		// a maker's ranges say nothing of a version outside them; a source named by its makers' names lists no catalogue product and only
		// ever opens a finding
		// Microsoft's update notes (office-updates) state every release a CVE affects: their ranges also close.
		if s.Listed == ListedRanges && (!s.RaiseOnly && src.ID != officeFeedID || s.Absent != AbsentUnknown) || s.ByName && (s.Listed != ListedRanges || len(s.Products) > 0 || len(s.CSAF) > 0 || len(s.Builds) > 0 || len(s.OnlyBuilds) > 0) {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: listed ranges only raise-only with absent unknown; by_name only with listed ranges and no products", s.Source)
		}
		if err := checkListedParts(s, src.Decoder); err != nil {
			return lineCatalogue{}, err
		}
		if err := c.addOSV(s); err != nil {
			return lineCatalogue{}, err
		}
		for _, id := range s.Products {
			k, err := key(id)
			if err != nil {
				return lineCatalogue{}, err
			}
			if sel := s.CSAF[id]; src.Decoder == DecoderOracleCSAF && len(sel.CPE) == 0 && strings.TrimSpace(sel.Branch) == "" {
				return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: product %q has no csaf entry", s.Source, id)
			}
			p, _ := productid.ByID(id)
			for _, b := range append(slices.Clone(s.OnlyBuilds), s.Builds...) {
				if !slices.Contains(p.Builds, b) {
					return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: build %q is not one the catalogue names for %q", s.Source, b, id)
				}
			}
			c.keys[s.Source] = append(c.keys[s.Source], k)
		}
		for id, sel := range s.CSAF {
			if !slices.Contains(s.Products, id) {
				return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: csaf names %q, not one of its products", s.Source, id)
			}
			if len(sel.Own) > 0 && (len(s.Builds) == 0 || strings.TrimSpace(sel.Branch) == "") {
				return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: source %q: product %q has own_components without builds or branch", s.Source, id)
			}
			if err := checkParts(s, id, sel); err != nil {
				return lineCatalogue{}, err
			}
			if len(sel.Parts) > 0 {
				k, _ := key(id)
				if c.parts[s.Source] == nil {
					c.parts[s.Source] = map[string]map[string]CSAFPart{}
				}
				c.parts[s.Source][k] = sel.Parts
			}
			sel.builds = s.Builds
			s.CSAF[id] = sel
		}
		c.sources[s.Source] = s
	}
	for _, s := range f.Support {
		if _, ok := BuiltinByID(s.Source); !ok {
			return lineCatalogue{}, fmt.Errorf("feeds: line-sources.json: support source %q is not a built-in feed", s.Source)
		}
		c.support[s.Source] = map[string]string{}
		for id, name := range s.Products {
			k, err := key(id)
			if err != nil {
				return lineCatalogue{}, err
			}
			c.support[s.Source][name] = k
		}
	}
	return c, nil
}

// checkListedParts holds a source listing parts to what it can state: only the announcements' decoder, no convention, nothing limited
// to builds, and products of the parts data only, its family among them.
func checkListedParts(s LineSourceDef, dec Decoder) error {
	if s.Listed != ListedParts && dec != DecoderAnnouncements {
		return nil
	}
	d, err := dotnetParts()
	if err != nil {
		return err
	}
	family := false
	for _, id := range s.Products {
		p, ok := productid.ByID(id)
		if !ok || p.Key != d.familyKey && !slices.ContainsFunc(slices.Collect(maps.Values(d.parts)), func(x dotnetPartDef) bool { return x.productKey == p.Key }) {
			return fmt.Errorf("feeds: line-sources.json: source %q: product %q is not one the parts data names", s.Source, id)
		}
		family = family || p.Key == d.familyKey
	}
	if s.Listed != ListedParts || dec != DecoderAnnouncements || s.Absent != AbsentUnknown || s.RaiseOnly || s.ByName || !family ||
		len(s.Builds)+len(s.OnlyBuilds)+len(s.CSAF)+len(s.OSV) > 0 {
		return fmt.Errorf("feeds: line-sources.json: source %q: listed parts only for the .NET announcements, absent unknown, the parts' family among the products, and nothing else", s.Source)
	}
	return nil
}

// lineStatement is one CVE a line source speaks about for one product, with its rows.
type lineStatement struct {
	CVE, Product, Ref string
	StatedAt          string // the day of the vendor's document (YYYY-MM-DD); "" when the source gives none (then the day first read)
	// OnlyBuilds are the builds the statement is limited to: the CVE is in a part of the product only they ship (line-sources.json
	// csaf own_components). Empty: every build.
	OnlyBuilds []string
	// Components are those parts, as own_components spells them ("JavaFX"), sorted: with OnlyBuilds only (LineCover.AbsentFrom). For
	// a source listing parts they are the ids of the parts the CVE is in, "" for a name not placed (LineCover.In).
	Components []string
	Rows       []lineRow
}

// lineRow is one release line of a statement (feeds_line_status).
type lineRow struct {
	Line, Status                    string
	Introduced, LastAffected, Fixed string
	Explicit                        bool
	Platforms                       []string
}

// lineSupport is one release line of a product (feeds_line_support).
type lineSupport struct {
	Product, Line                      string
	Released, AssessedUntil, EOL, Last string // YYYY-MM-DD; "" for none
}

var (
	nodeCVERE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	// a comparator of a Node.js semver range: an operator and a version of three numbers, or a whole line ("22.x")
	semverCmpRE  = regexp.MustCompile(`^(\^|>=|<=|<)?v?([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,6})$`)
	semverLineRE = regexp.MustCompile(`^v?([0-9]{1,4})\.(?:x|\*)$`)
	dayRE        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// nodeClause is one "||" part of a Node.js range, read for the release line it is on.
type nodeClause struct{ line, lo, hiIncl, hiExcl string }

// parseNodeClause reads one part of a vulnerable or patched range: "22.x", "^22.23.4", ">=4.0.0 <4.8.4", "8.5.0", "<=6.9.1". Every
// comparator must be on one release line (the major number); anything else is unreadable (ok false), so the entry is not used.
func parseNodeClause(s string) (nodeClause, bool) {
	var c nodeClause
	fields := strings.Fields(strings.NewReplacer(">= ", ">=", "<= ", "<=", "< ", "<", "^ ", "^").Replace(strings.TrimSpace(s)))
	if len(fields) == 0 || len(fields) > 2 {
		return c, false
	}
	if m := semverLineRE.FindStringSubmatch(fields[0]); m != nil && len(fields) == 1 {
		return nodeClause{line: trimZeros(m[1])}, true
	}
	for _, f := range fields {
		m := semverCmpRE.FindStringSubmatch(f)
		if m == nil {
			return c, false
		}
		line, v := trimZeros(m[2]), trimZeros(m[2])+"."+trimZeros(m[3])+"."+trimZeros(m[4])
		if c.line != "" && c.line != line {
			return c, false
		}
		c.line = line
		switch m[1] {
		case "", "^", ">=":
			if c.lo != "" {
				return c, false
			}
			c.lo = v
			if m[1] == "" { // one exact release
				c.hiIncl = v
			}
		case "<=":
			c.hiIncl = v
		case "<":
			c.hiExcl = v
		}
	}
	return c, true
}

func trimZeros(s string) string {
	if t := strings.TrimLeft(s, "0"); t != "" {
		return t
	}
	return "0"
}

// nodeEntry is one entry of Node.js's vuln/core/index.json.
type nodeEntry struct {
	CVE          []string `json:"cve"`
	Vulnerable   string   `json:"vulnerable"`
	Patched      string   `json:"patched"`
	Ref          string   `json:"ref"`
	Environments []string `json:"affectedEnvironments"`
}

// parseNodeLines reads the Node.js security working group's index (vuln/core/index.json) into one statement per CVE for product:
// one affected row per release line its vulnerable range names, from the start the range gives (none: the whole line), up to the
// release its patched range gives for that line (none: no fix yet). An entry limited to some platforms keeps its lines listed with
// the platforms, so they are never read as "not listed". It fails closed: an entry whose ranges do not read, name one line twice,
// or disagree is dropped and counted by reason, never stored in part. A CVE several entries list is read from all of them (a line of a
// later entry missing from the statement would read "not affected"), and dropped whole when one of them is not read or two state one line
// differently.
func parseNodeLines(body []byte, product string) ([]lineStatement, Stats, error) {
	var idx map[string]json.RawMessage
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, Stats{}, fail(ErrBadSample, "The Node.js vulnerability index is not the JSON object Vedette reads.")
	}
	t := newTally()
	byCVE := map[string]lineStatement{}
	unread := map[string]bool{} // CVEs of an entry not read, or that two entries state differently: never stored in part
	keys := slices.Sorted(maps.Keys(idx))
	for i, k := range keys {
		var e nodeEntry
		if err := json.Unmarshal(idx[k], &e); err != nil {
			t.reject(i+1, "entry %s: not an object Vedette reads", k)
			continue
		}
		st, reason := nodeStatement(e)
		if reason != "" {
			for _, cve := range e.CVE {
				unread[cve] = true
			}
			t.reject(i+1, "entry %s: "+reason, k)
			continue
		}
		for _, cve := range e.CVE {
			if !nodeCVERE.MatchString(cve) {
				continue
			}
			s, seen := byCVE[cve]
			if !seen {
				s = st
				s.CVE, s.Product, s.Rows = cve, product, slices.Clone(st.Rows)
				byCVE[cve] = s
				continue
			}
			// the index lists the CVE again (repeated, or another platform or line): every line of every entry counts
			for _, r := range st.Rows {
				j := slices.IndexFunc(s.Rows, func(o lineRow) bool { return o.Line == r.Line })
				switch {
				case j < 0:
					s.Rows = append(s.Rows, r)
				case !sameLineRow(s.Rows[j], r):
					unread[cve] = true
				}
			}
			s.Ref = cmpOrStr(s.Ref, st.Ref)
			byCVE[cve] = s
		}
		t.Accepted++
	}
	out := make([]lineStatement, 0, len(byCVE))
	for _, c := range slices.Sorted(maps.Keys(byCVE)) {
		if !unread[c] {
			out = append(out, byCVE[c])
		}
	}
	return out, t.stats(), nil
}

// nodeStatement is the rows of one entry, or the reason it is not read.
func nodeStatement(e nodeEntry) (lineStatement, string) {
	if len(e.CVE) == 0 {
		return lineStatement{}, "no CVE id"
	}
	fixes := map[string]string{}
	for p := range strings.SplitSeq(e.Patched, "||") {
		if strings.TrimSpace(p) == "" {
			continue
		}
		c, ok := parseNodeClause(p)
		if !ok || c.lo == "" || c.hiIncl != "" || fixes[c.line] != "" {
			return lineStatement{}, "a patched range Vedette does not read"
		}
		fixes[c.line] = c.lo
	}
	var platforms []string
	if !slices.Contains(e.Environments, "all") {
		if len(e.Environments) == 0 {
			return lineStatement{}, "no platform"
		}
		platforms = slices.Sorted(slices.Values(e.Environments))
	}
	var st lineStatement
	seen := map[string]bool{}
	for v := range strings.SplitSeq(e.Vulnerable, "||") {
		c, ok := parseNodeClause(v)
		if !ok || seen[c.line] {
			return lineStatement{}, "a vulnerable range Vedette does not read"
		}
		seen[c.line] = true
		fix := fixes[c.line]
		if c.hiExcl != "" && fix != "" && c.hiExcl != fix {
			return lineStatement{}, "the vulnerable and patched ranges disagree"
		}
		row := lineRow{Line: c.line, Status: "affected", Introduced: c.lo, LastAffected: c.hiIncl, Fixed: cmpOrStr(c.hiExcl, fix), Explicit: true, Platforms: platforms}
		st.Rows = append(st.Rows, row)
	}
	if ref := strings.TrimSpace(e.Ref); strings.HasPrefix(ref, "https://") && len(ref) <= 500 {
		st.Ref = ref
	}
	return st, ""
}

// sameLineRow says two entries state one release line alike.
func sameLineRow(a, b lineRow) bool {
	return a.Line == b.Line && a.Status == b.Status && a.Introduced == b.Introduced && a.LastAffected == b.LastAffected && a.Fixed == b.Fixed &&
		a.Explicit == b.Explicit && slices.Equal(a.Platforms, b.Platforms)
}

func cmpOrStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// eolFile is endoflife.date's API v1 products/full answer, the fields read.
type eolFile struct {
	Result []struct {
		Name string `json:"name"`
		// Identifiers name the product in other schemes: {"type": "cpe", "id": "cpe:2.3:a:mozilla:firefox"} (also "purl", "repology").
		Identifiers []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"identifiers"`
		Releases []struct {
			Name        string  `json:"name"`
			ReleaseDate string  `json:"releaseDate"`
			IsEol       bool    `json:"isEol"`
			EolFrom     *string `json:"eolFrom"`
			// EoesFrom is the end of extended (paid) support, after EolFrom; IsMaintained says someone still maintains the line.
			EoesFrom     *string `json:"eoesFrom"`
			IsMaintained *bool   `json:"isMaintained"`
			Latest       *struct {
				Date string `json:"date"`
			} `json:"latest"`
		} `json:"releases"`
	} `json:"result"`
}

// parseEOL reads endoflife.date's products/full for the catalogue products names maps (the name at endoflife.date -> catalogue key):
// per release line its release day and end of security support (assessed_until and eol: the day the vendor stops assessing the line),
// and the day of its latest release. A line that is past its end with no day given, or has no release day, is not stored: its
// support is unknown. From the same file, releases is the first release day of every release line of every product it names by a
// CPE, with the day its maintenance ended (eolReleaseLines), whatever the catalogue names; the stats count the support lines only.
func parseEOL(body []byte, names map[string]string) (support []lineSupport, releases []releaseLine, st Stats, err error) {
	var f eolFile
	if err := json.Unmarshal(body, &f); err != nil || len(f.Result) == 0 {
		return nil, nil, Stats{}, fail(ErrBadSample, "The endoflife.date answer is not the product list Vedette reads.")
	}
	t := newTally()
	var out []lineSupport
	for _, p := range f.Result {
		key, ok := names[p.Name]
		if !ok {
			continue
		}
		for _, r := range p.Releases {
			ls := lineSupport{Product: key, Line: strings.TrimSpace(r.Name), Released: r.ReleaseDate}
			if r.EolFrom != nil {
				ls.AssessedUntil, ls.EOL = *r.EolFrom, *r.EolFrom
			}
			if r.Latest != nil && isDay(r.Latest.Date) {
				ls.Last = r.Latest.Date
			}
			switch {
			case ls.Line == "" || len(ls.Line) > 40 || !isDay(ls.Released):
				t.reject(0, "%s: a release line with no name or release day", p.Name)
			case ls.EOL != "" && !isDay(ls.EOL), r.IsEol && ls.EOL == "":
				t.reject(0, "%s: a release line past its end with no day", p.Name)
			default:
				t.Accepted++
				out = append(out, ls)
			}
		}
	}
	return out, eolReleaseLines(f), t.stats(), nil
}

// isDay says s is a calendar day written YYYY-MM-DD: a day findings could not read would count as "no end".
func isDay(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return dayRE.MatchString(s) && err == nil
}

// buildLines pulls a line source (Node.js's index) or the support source (endoflife.date). The whole file every time (145 kB and
// 3 MB, once a day): what is stored is what this build reads of the file, never what an older one left.
func (s *Service) buildLines(ctx context.Context, src sourceRow, p pullPlan, dec Decoder) (pullPlan, error) {
	switch dec {
	case DecoderOracleCSAF:
		return s.buildOracleLines(ctx, src, p)
	case DecoderOSVGo:
		return s.buildOSVLines(ctx, src, p)
	case DecoderDotnet:
		return s.buildDotnetLines(ctx, src, p)
	case DecoderAnnouncements:
		return s.buildAnnouncementLines(ctx, src, p)
	case DecoderOpenJDK:
		return s.buildOpenJDKLines(ctx, src, p)
	case DecoderBulletins:
		return s.buildBulletinLines(ctx, src, p)
	case DecoderAdvisories:
		return s.buildAdvisoryLines(ctx, src, p)
	}
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	resp, err := s.get(ctx, Request{URL: src.URL})
	if err != nil {
		return p, err
	}
	p.out = outcome{OK: true, Bytes: len(resp.Body), ETag: resp.ETag, LastModif: resp.LastModified}
	var st Stats
	if dec == DecoderEOL {
		p.support, p.releases, st, err = parseEOL(resp.Body, cat.support[src.ID])
		if err == nil && len(p.support) == 0 {
			err = fail(ErrBadSample, "endoflife.date lists none of the products Vedette reads its support for; the stored support was kept.")
		}
		if err != nil {
			return p, err
		}
		p.hasSupport = true
		p.out.fill(st, len(p.support))
		return p, nil
	}
	for _, key := range cat.keys[src.ID] {
		var sts []lineStatement
		if sts, st, err = parseNodeLines(resp.Body, key); err != nil {
			return p, err
		}
		p.lines = append(p.lines, sts...)
	}
	if err := accepted(st); err != nil {
		return p, err
	}
	p.hasLines = true
	p.out.fill(st, st.Accepted)
	return p, nil
}

// applyLines replaces what a line source states with stmts, every one, whether or not the catalogue holds the CVE: a CVE that
// enters the catalogue later finds its statement, whenever the source was last pulled. A statement that did not change keeps the day
// it was first stated, so an unchanged index changes nothing for findings. changed: the catalogue's CVEs whose rows changed.
func applyLines(ctx context.Context, tx *sql.Tx, now time.Time, sourceID string, stmts []lineStatement) (changed []string, err error) {
	old, days, err := lineSigs(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_line_cve WHERE source_id = ?`, sourceID); err != nil { // its rows go with it
		return nil, fmt.Errorf("feeds: clear line rows: %w", err)
	}
	cat, err := lineCat()
	if err != nil {
		return nil, err
	}
	placed := cat.sources[sourceID].Listed == ListedParts // its parts are what it states; another source's only limit builds
	for _, st := range stmts {
		day := now.UTC().Format(time.DateOnly)
		if d, ok := days[st.Product+"|"+st.CVE]; ok {
			day = d
		}
		if isDay(st.StatedAt) { // the vendor dates its statement
			day = st.StatedAt
		}
		var only, comps any
		if len(st.OnlyBuilds) > 0 {
			b, _ := json.Marshal(st.OnlyBuilds)
			only = string(b)
		}
		// the parts are kept beside the builds they limit the statement to, and as what a source listing parts states
		if len(st.Components) > 0 && (only != nil || placed) {
			b, _ := json.Marshal(st.Components)
			comps = string(b)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_line_cve (source_id, product, cve, stated_at, ref, only_builds, components)
VALUES (?, ?, ?, ?, ?, ?, ?)`, sourceID, st.Product, st.CVE, day, st.Ref, only, comps); err != nil {
			return nil, fmt.Errorf("feeds: write line rows: %w", err)
		}
		for _, r := range st.Rows {
			var plat any
			if len(r.Platforms) > 0 {
				b, _ := json.Marshal(r.Platforms)
				plat = string(b)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_line_status (source_id, product, cve, line, status, introduced, last_affected, fixed,
explicit, platforms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sourceID, st.Product, st.CVE, r.Line, r.Status, r.Introduced, r.LastAffected, r.Fixed,
				boolInt(r.Explicit), plat); err != nil {
				return nil, fmt.Errorf("feeds: write line rows: %w", err)
			}
		}
	}
	now2, _, err := lineSigs(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for id := range now2 {
		if old[id] != now2[id] {
			set[id[strings.Index(id, "|CVE-")+1:]] = true
		}
	}
	for id := range old {
		if _, ok := now2[id]; !ok {
			set[id[strings.Index(id, "|CVE-")+1:]] = true
		}
	}
	return inCatalogue(ctx, tx, slices.Sorted(maps.Keys(set)))
}

// inCatalogue keeps the CVEs of cves the catalogue holds, in their order: a statement of any other CVE changes nothing a match reads.
func inCatalogue(ctx context.Context, tx *sql.Tx, cves []string) ([]string, error) {
	list, err := json.Marshal(cves)
	if err != nil {
		return nil, fmt.Errorf("feeds: changed line rows: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT j.value FROM json_each(?) j WHERE EXISTS (SELECT 1 FROM feeds_cve c WHERE c.cve = j.value) ORDER BY j.value`, string(list))
	if err != nil {
		return nil, fmt.Errorf("feeds: changed line rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("feeds: changed line rows: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// lineSigs is, per product|cve a line source states, its ref, builds, parts and rows as one text, and the day it was stated.
func lineSigs(ctx context.Context, tx *sql.Tx, sourceID string) (sigs, days map[string]string, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.product || '|' || c.cve, c.stated_at, c.ref || '|' || ifnull(c.only_builds, '') || '|' || ifnull(c.components, '') ||
ifnull((SELECT json_group_array(json_array(line, status,
introduced, last_affected, fixed, explicit, ifnull(platforms, ''))) FROM (SELECT * FROM feeds_line_status s WHERE s.source_id = c.source_id
AND s.product = c.product AND s.cve = c.cve ORDER BY line)), '') FROM feeds_line_cve c WHERE c.source_id = ?`, sourceID)
	if err != nil {
		return nil, nil, fmt.Errorf("feeds: read line rows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sigs, days = map[string]string{}, map[string]string{}
	for rows.Next() {
		var id, day, sig string
		if err := rows.Scan(&id, &day, &sig); err != nil {
			return nil, nil, fmt.Errorf("feeds: read line rows: %w", err)
		}
		sigs[id], days[id] = sig, day
	}
	return sigs, days, rows.Err()
}

// applySupport replaces the line support a source states with rows, the last row of a line winning, and writes only the difference
// (a row stored as stated is not written); changed says whether any row changed.
func applySupport(ctx context.Context, tx *sql.Tx, sourceID string, rows []lineSupport) (changed bool, err error) {
	type lineKey struct{ product, line string }
	want := make(map[lineKey]lineSupport, len(rows))
	for _, r := range rows {
		want[lineKey{r.Product, r.Line}] = r
	}
	q, err := tx.QueryContext(ctx, `SELECT product, line, released, ifnull(assessed_until, ''), ifnull(eol, ''), ifnull(last_release, '')
FROM feeds_line_support WHERE source_id = ?`, sourceID)
	if err != nil {
		return false, fmt.Errorf("feeds: read line support: %w", err)
	}
	var gone []lineKey
	for q.Next() {
		var s lineSupport
		if err := q.Scan(&s.Product, &s.Line, &s.Released, &s.AssessedUntil, &s.EOL, &s.Last); err != nil {
			_ = q.Close()
			return false, fmt.Errorf("feeds: read line support: %w", err)
		}
		k := lineKey{s.Product, s.Line}
		switch w, ok := want[k]; {
		case !ok:
			gone = append(gone, k)
		case w == s: // stored as stated: not written
			delete(want, k)
		}
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return false, fmt.Errorf("feeds: read line support: %w", err)
	}
	for _, k := range gone {
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_line_support WHERE product = ? AND line = ? AND source_id = ?`, k.product, k.line, sourceID); err != nil {
			return false, fmt.Errorf("feeds: clear line support: %w", err)
		}
	}
	for _, r := range want {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO feeds_line_support (product, line, source_id, released, assessed_until, eol, last_release)
VALUES (?, ?, ?, ?, ?, ?, ?)`, r.Product, r.Line, sourceID, r.Released, nullStr(r.AssessedUntil), nullStr(r.EOL), nullStr(r.Last)); err != nil {
			return false, fmt.Errorf("feeds: write line support: %w", err)
		}
	}
	return len(gone) > 0 || len(want) > 0, nil
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// LineRow is one release line a line source states for a CVE (feeds_line_status), for findings.
type LineRow struct {
	Source, Product, CVE, Line, Status string
	Introduced, LastAffected, Fixed    string
	Explicit                           bool
	Platforms                          []string
}

// LineCover says a line source speaks about a CVE for a product (feeds_line_cve): a line it does not list is read by its convention
// (Absent), only while the source is fresh (Stale false) and its statement is not older than the CVE (StatedAt).
type LineCover struct {
	Source, Product, CVE, Ref string
	Name                      string // how texts name the source (line-sources.json)
	Rank                      string // the source's rank (line-sources.json rank; RankVendor when it names none)
	Listed                    string // what a row of the source states (line-sources.json listed)
	StatedAt                  time.Time
	Absent                    string
	Builds                    []string // the product's builds whose releases the source numbers (line-sources.json); empty: every build
	OnlyBuilds                []string // the builds the statement is limited to (a part only they ship); empty: every build
	// Parts are how texts name the parts of the product a statement limited to some builds places the CVE in ("JavaFX", "Oracle's Java
	// plugin": line-sources.json csaf parts), and AbsentFrom the builds known to ship none of them, which the CVE does not affect. Both
	// are empty for a statement that names no parts (the OpenJDK advisories'), one whose stored parts do not read, and one in a part no
	// build is known to lack: another build is then told nothing.
	Parts       []string
	AbsentFrom  []LineAbsence
	Stale       bool
	NeedsRanges bool   // line-sources.json convention_needs_ranges
	RaiseOnly   bool   // line-sources.json raise_only
	Line        string // line-sources.json line: the source's release-line rule for a product without trains
	ByName      bool   // line-sources.json by_name: Product is "brand|product" as the maker names it, not a catalogue key
	// In are the parts a statement of a source listing parts places the CVE in, for Product; empty for every other source.
	In []LinePart
}

// LinePart is one part a statement places its CVE in (a source listing parts), as it stands to the statement's product.
type LinePart struct {
	ID   string // the part's id in the source's parts data ("desktop"); "" for a name the data does not place: nothing is ruled out then
	Name string // how texts name the part ("the Windows Desktop runtime")
	// Kind is PartOwn (the part is the product), PartBeside (installed beside the product at the same version, and a device's list says
	// whether it is: observe.PkgMeta.Parts names its id) or PartApart (another product, or a package an app brings: never the product).
	Kind string
}

// Kinds of LinePart.
const (
	PartOwn    = "own"
	PartBeside = "beside"
	PartApart  = "apart"
)

// partLine is the line a row of a source listing parts is stored under: the release line for the product's own part ("8.0"), with the
// part's id for one installed beside it ("8.0/desktop"). Findings reads the same form (partRow).
func partLine(line string, p LinePart) string {
	if p.Kind == PartBeside {
		return line + "/" + p.ID
	}
	return line
}

// LineAbsence is a build known to ship none of the parts a statement places its CVE in: the catalogue's name of the build
// ("Temurin"), the first release line that holds for ("11"; "" for every line), and the pages that state it.
type LineAbsence struct {
	Build, FromLine string
	Refs            []string
}

// lineComponentsMaxBytes bounds a stored components value read back: anything longer is not one applyLines wrote.
const lineComponentsMaxBytes = 2048

// absentFrom is, for the parts a statement places its CVE in (stored: the JSON array applyLines wrote) and what line-sources.json
// knows of the product's parts, how texts name the parts and the builds known to ship none of them: a build every part names, from the
// highest release line any of them holds from, with every page that states it. A value that does not read, an empty one, or a part no
// build is known to lack gives nothing: a statement on parts some build may ship never decides that build (fail closed).
func absentFrom(parts map[string]CSAFPart, stored string) (names []string, out []LineAbsence) {
	var comps []string
	if len(stored) > lineComponentsMaxBytes || json.Unmarshal([]byte(stored), &comps) != nil || len(comps) == 0 {
		return nil, nil
	}
	for _, comp := range comps {
		part, ok := parts[comp]
		if !ok {
			return nil, nil
		}
		if !slices.Contains(names, part.Name) {
			names = append(names, part.Name)
		}
	}
	for _, cand := range parts[comps[0]].AbsentFrom {
		a, every := LineAbsence{Build: cand.Build}, true
		for _, comp := range comps {
			part := parts[comp]
			i := slices.IndexFunc(part.AbsentFrom, func(x PartAbsence) bool { return x.Build == cand.Build })
			if i < 0 {
				every = false
				break
			}
			if e := part.AbsentFrom[i]; cmpLineName(e.FromLine, a.FromLine) > 0 {
				a.FromLine = e.FromLine
			}
			if ref := cmp.Or(part.AbsentFrom[i].Ref, part.Ref); !slices.Contains(a.Refs, ref) {
				a.Refs = append(a.Refs, ref)
			}
		}
		if every {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return names, out
}

// cmpLineName orders two release lines a part's absence holds from by their numbers ("" first: every line).
func cmpLineName(a, b string) int {
	nums := func(s string) []int {
		var out []int
		for f := range strings.SplitSeq(s, ".") {
			if n, err := strconv.Atoi(f); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	return slices.Compare(nums(a), nums(b))
}

// LineSupport is one release line of a product with when its vendor assessed it (feeds_line_support); zero times for none.
type LineSupport struct {
	Source, Product, Line              string
	Released, AssessedUntil, EOL, Last time.Time
}

// lineStale says line source r's last good pull is too old at now for its conventions to say anything (LineCover.Stale): a row it
// lists stays valid, "not listed means not affected" needs a fresh statement. An outage of hours or a few days changes nothing.
func lineStale(r sourceRow, now time.Time) bool {
	return r.LastSuccess == nil || r.LastSuccess.After(now) || now.Sub(*r.LastSuccess) >= freshAge(r.IntervalHours)
}

// LineData is what the line sources that are on say about cves: their rows, their covers, and the support of every line of the
// products they cover. A source switched off says nothing, and so does one line-sources.json does not name: rows a later build stored
// (a box moved back to an older release) are not read by rules that do not know what they state.
func (s *Store) LineData(ctx context.Context, cves []string, now time.Time) ([]LineRow, []LineCover, []LineSupport, error) {
	if len(cves) == 0 {
		return nil, nil, nil, nil
	}
	cat, err := lineCat()
	if err != nil {
		return nil, nil, nil, err
	}
	srcs, err := s.sources(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	on, stale := map[string]bool{}, map[string]bool{}
	for _, r := range srcs {
		if !r.Builtin || !r.Enabled {
			continue
		}
		on[r.ID] = true
		stale[r.ID] = lineStale(r, now)
	}
	list, _ := json.Marshal(cves)
	rdr := s.db.Reader()
	var covers []LineCover
	q, err := rdr.QueryContext(ctx, `SELECT source_id, product, cve, stated_at, ref, ifnull(only_builds, ''), ifnull(components, '') FROM feeds_line_cve
WHERE cve IN (SELECT value FROM json_each(?)) ORDER BY cve, source_id, product`, string(list))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read line covers: %w", err)
	}
	products := map[string]bool{}
	for q.Next() {
		var c LineCover
		var day, only, comps string
		if err := q.Scan(&c.Source, &c.Product, &c.CVE, &day, &c.Ref, &only, &comps); err != nil {
			_ = q.Close()
			return nil, nil, nil, fmt.Errorf("feeds: read line covers: %w", err)
		}
		def, known := cat.sources[c.Source]
		if !on[c.Source] || !known { // a source line-sources.json does not name (a later build's) cannot be read: it says nothing
			continue
		}
		if only != "" {
			if err := json.Unmarshal([]byte(only), &c.OnlyBuilds); err != nil || len(c.OnlyBuilds) == 0 {
				continue // limited to builds that cannot be read: the source says nothing about the CVE
			}
		}
		// the builds known to ship none of the parts, only beside a limit to builds: a statement with no limit, or a limited one that
		// names no parts (every statement of the OpenJDK advisories), never reads as "in nothing any build ships"
		if len(c.OnlyBuilds) > 0 && comps != "" {
			c.Parts, c.AbsentFrom = absentFrom(cat.parts[c.Source][c.Product], comps)
		}
		if def.Listed == ListedParts {
			var ok bool
			if c.In, ok = linePartsOf(comps, c.Product); !ok {
				continue // parts that cannot be read: the source says nothing about the CVE
			}
		}
		c.StatedAt, _ = time.Parse(time.DateOnly, day)
		c.Absent, c.Name, c.Builds, c.Stale = def.Absent, def.Name, def.Builds, stale[c.Source]
		c.Rank, c.Listed, c.NeedsRanges, c.RaiseOnly, c.Line, c.ByName = cmpOrStr(def.Rank, RankVendor), def.Listed, def.ConventionNeedsRanges, def.RaiseOnly, def.Line, def.ByName
		if c.Absent == "" {
			c.Absent = AbsentUnknown
		}
		covers = append(covers, c)
		products[c.Product] = true
	}
	_ = q.Close()
	if err := q.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read line covers: %w", err)
	}
	var rowsOut []LineRow
	q, err = rdr.QueryContext(ctx, `SELECT source_id, product, cve, line, status, introduced, last_affected, fixed, explicit, ifnull(platforms, '')
FROM feeds_line_status WHERE cve IN (SELECT value FROM json_each(?)) ORDER BY cve, source_id, product, line`, string(list))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read line rows: %w", err)
	}
	for q.Next() {
		var r LineRow
		var plat string
		if err := q.Scan(&r.Source, &r.Product, &r.CVE, &r.Line, &r.Status, &r.Introduced, &r.LastAffected, &r.Fixed, &r.Explicit, &plat); err != nil {
			_ = q.Close()
			return nil, nil, nil, fmt.Errorf("feeds: read line rows: %w", err)
		}
		if plat != "" {
			_ = json.Unmarshal([]byte(plat), &r.Platforms)
		}
		if _, known := cat.sources[r.Source]; on[r.Source] && known {
			rowsOut = append(rowsOut, r)
		}
	}
	_ = q.Close()
	if err := q.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("feeds: read line rows: %w", err)
	}
	var support []LineSupport
	if len(products) > 0 {
		ps, _ := json.Marshal(slices.Sorted(maps.Keys(products)))
		q, err = rdr.QueryContext(ctx, `SELECT source_id, product, line, released, ifnull(assessed_until, ''), ifnull(eol, ''), ifnull(last_release, '')
FROM feeds_line_support WHERE product IN (SELECT value FROM json_each(?)) ORDER BY product, line, source_id`, string(ps))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("feeds: read line support: %w", err)
		}
		for q.Next() {
			var l LineSupport
			var rel, until, eol, last string
			if err := q.Scan(&l.Source, &l.Product, &l.Line, &rel, &until, &eol, &last); err != nil {
				_ = q.Close()
				return nil, nil, nil, fmt.Errorf("feeds: read line support: %w", err)
			}
			if !on[l.Source] {
				continue
			}
			l.Released, _ = time.Parse(time.DateOnly, rel)
			l.AssessedUntil, _ = time.Parse(time.DateOnly, until)
			l.EOL, _ = time.Parse(time.DateOnly, eol)
			l.Last, _ = time.Parse(time.DateOnly, last)
			support = append(support, l)
		}
		_ = q.Close()
		if err := q.Err(); err != nil {
			return nil, nil, nil, fmt.Errorf("feeds: read line support: %w", err)
		}
	}
	return rowsOut, covers, support, nil
}

// LineProducts is the catalogue keys of every product a line source speaks for (line-sources.json), sorted.
func LineProducts() []string {
	cat, err := lineCat()
	if err != nil {
		return nil
	}
	var out []string
	for _, ks := range cat.keys {
		out = append(out, ks...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// LineCVEs is the catalogue's CVEs a line source that is on states rows for, of the given catalogue product keys: the match set
// compares them even before NVD or the CVE record name the product with a range.
func (s *Store) LineCVEs(ctx context.Context, products []string) ([]string, error) {
	if len(products) == 0 {
		return nil, nil
	}
	ps, _ := json.Marshal(products)
	q, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT c.cve FROM feeds_line_cve c JOIN feeds_source s ON s.id = c.source_id AND s.enabled = 1
WHERE c.product IN (SELECT value FROM json_each(?)) AND EXISTS (SELECT 1 FROM feeds_cve v WHERE v.cve = c.cve) ORDER BY c.cve`, string(ps))
	if err != nil {
		return nil, fmt.Errorf("feeds: line CVEs: %w", err)
	}
	defer func() { _ = q.Close() }()
	var out []string
	for q.Next() {
		var c string
		if err := q.Scan(&c); err != nil {
			return nil, fmt.Errorf("feeds: line CVEs: %w", err)
		}
		out = append(out, c)
	}
	return out, q.Err()
}

// LineNamedCVEs is the CVEs a by-name line source that is on (the makers' advisories) states rows for, of the products keep says the
// devices run: the match set compares them even when no range of NVD or the CVE record names the maker, as a CVE only the maker's
// bulletin ties to a product (an HPE iLO 4's OpenSSL CVE, which NVD lists for OpenSSL alone) would never be compared. A statement's
// product is "brand|product" as the maker names it; keep reads vendor and product as they stand there.
func (s *Store) LineNamedCVEs(ctx context.Context, keep func(vendor, product string) bool) ([]string, error) {
	ids := keepingSources()
	if len(ids) == 0 || keep == nil {
		return nil, nil
	}
	list, _ := json.Marshal(ids)
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT DISTINCT c.product FROM feeds_line_cve c JOIN feeds_source s ON s.id = c.source_id AND s.enabled = 1
WHERE c.source_id IN (SELECT value FROM json_each(?))`, string(list))
	if err != nil {
		return nil, fmt.Errorf("feeds: line statements by name: %w", err)
	}
	var kept []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("feeds: line statements by name: %w", err)
		}
		if v, name, ok := strings.Cut(p, "|"); ok && keep(v, name) {
			kept = append(kept, p)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("feeds: line statements by name: %w", err)
	}
	return s.LineCVEs(ctx, kept)
}

// lineHeld is the held note of a line source: how many catalogue CVEs it speaks about, for which products.
func lineHeld(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var n, lines int
	if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum((SELECT count(*) FROM feeds_line_status s WHERE s.source_id = c.source_id AND s.product = c.product
AND s.cve = c.cve)), 0) FROM feeds_line_cve c WHERE c.source_id = ? AND EXISTS (SELECT 1 FROM feeds_cve v WHERE v.cve = c.cve)`, id).Scan(&n, &lines); err != nil {
		return "", err
	}
	if cat, err := lineCat(); err == nil && cat.sources[id].Listed == ListedRanges {
		return fmt.Sprintf("Makers' affected ranges of %s CVEs (%s ranges).", grouped(n), grouped(lines)), nil
	}
	if cat, err := lineCat(); err == nil && cat.sources[id].Listed == ListedOSVRanges {
		return fmt.Sprintf("Reviewed affected ranges of %s catalogue CVEs (%s ranges).", grouped(n), grouped(lines)), nil
	}
	return fmt.Sprintf("Per release line, %s catalogue CVEs (%s line statements).", grouped(n), grouped(lines)), nil
}

// supportHeld is the held note of a support source: how many release lines it gives the support of, and how many it dates the first
// release of for products named by CPE (feeds_release_line).
func supportHeld(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var n, dated int
	if err := tx.QueryRowContext(ctx, `SELECT count(*), (SELECT count(*) FROM feeds_release_line WHERE source_id = ?) FROM feeds_line_support WHERE source_id = ?`, id, id).Scan(&n, &dated); err != nil {
		return "", err
	}
	return fmt.Sprintf("Support dates of %s release lines, to tell which lines a vendor still assesses; first release days of %s release lines named by CPE, "+
		"one fact of a not-affected proof. Never a CVE verdict on its own.", grouped(n), grouped(dated)), nil
}

// keepingSources is the ids of the line sources whose signed facts file is a public list whose CVEs the reporting window keeps like an
// exploited list's (the by-name sources: the makers' advisories, INV-34, INV-64), sorted. The same file reaches every box, so asking
// NVD and the CVE Program for its CVEs by ID tells nothing about the devices, and a box whose catalogue does not hold such a CVE yet
// gets it. The ids are line-sources.json's feed ids, checked against the built-in feeds ([a-z0-9-]).
func keepingSources() []string {
	cat, err := lineCat()
	if err != nil {
		return nil
	}
	var ids []string
	for id, d := range cat.sources {
		if d.ByName && feedIDRE.MatchString(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// keepingSourcesSQL is keepingSources quoted for an IN list of a composed query (an empty string literal for none): each id matched
// feedIDRE, so no quote can stand in it.
func keepingSourcesSQL() string {
	ids := keepingSources()
	if len(ids) == 0 {
		return "''"
	}
	return "'" + strings.Join(ids, "', '") + "'"
}

// feedIDRE is a built-in feed's id as it may stand in a query.
var feedIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
