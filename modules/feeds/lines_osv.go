package feeds

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// The reviewed ecosystem databases of Go (osv-go): GitHub's reviewed advisories (GHSA) and the Go vulnerability database (GO), as
// OSV.dev exports them for the Go ecosystem (one all.zip, one OSV record per advisory). A line source of rank reviewed_database
// (line-sources.json): it states, per catalogue product whose Go module line-sources.json names (one module per product), the affected
// ranges of each CVE, read into feeds_line_cve and feeds_line_status (one row per range). Only a record its database reviewed counts
// (GHSA database_specific.github_reviewed, GO database_specific.review_status REVIEWED); a withdrawn record, a malicious-package record
// (MAL) and a record with no CVE alias state nothing. A package under the module's path (GitHub names "<module>/modules/caddyhttp")
// is the module. It fails closed: a record that does not decode, or whose ranges of the module do not read, drops its CVEs for that
// product; two records that state the module's ranges of a CVE differently (GitHub and Go disagreeing) leave only what either calls
// affected, as rows that never prove a version unaffected (explicit 0).

const (
	osvGoFeedID = "osv-go" // OSV.dev's Go ecosystem: GitHub's reviewed advisories and the Go vulnerability database

	// DecoderOSVGo is the decoder of the Go ecosystem's reviewed databases (parseOSVGo).
	DecoderOSVGo Decoder = "osv-go"

	osvGoNotice = "CC BY 4.0, GitHub Advisory Database (reviewed advisories) and Go Vulnerability Database, converted by OSV.dev. Facts only: " +
		"CVE ids, module names and the affected and fixed releases."
)

var (
	// osvGoZipLimits: OSV.dev's Go all.zip on 2026-12-11 was 13.3 MB, 10,220 files (5,219 GHSA, 4,979 GO, 21 MAL, 1 OSV), 50 MB
	// unpacked, the largest file 42 kB. Every GHSA and GO file is read (a file name names no CVE).
	// strict: a record left unread (two files of one name, one past maxEntry) could state the CVE the other database alone would then
	// decide, and its CVEs are not known without reading it, so the pull fails and the stored statements stay.
	osvGoZipLimits = zipLimits{maxBytes: 64 << 20, maxFiles: 60_000, maxDir: 16 << 20, maxEntry: 1 << 20, maxUnpacked: 400 << 20,
		record: "an OSV record of a Go advisory (GHSA-….json or GO-….json)", key: "advisory", strict: true}
	// osvGoEntryRE is a file of the archive Vedette reads: a GitHub advisory or a Go vulnerability database entry (never MAL-…).
	osvGoEntryRE = regexp.MustCompile(`^((?:GHSA(?:-[0-9a-z]{4}){3})|(?:GO-[0-9]{4}-[0-9]{4,7}))\.json$`)
	// osvSemverRE is a release an OSV event names: three numbers, an optional "v", an optional pre-release ("-beta.1") and an optional
	// "+incompatible" (a module path without a major version suffix at v2 or later). Another build suffix is not read.
	osvSemverRE = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,9})(-[0-9A-Za-z][0-9A-Za-z.-]{0,79})?(?:\+incompatible)?$`)
	// osvModuleMajorRE is a Go module path's major version suffix ("/v2"): the module's releases are all of that major version.
	osvModuleMajorRE = regexp.MustCompile(`/v([2-9]|[1-9][0-9]{1,3})$`)
	// osvMajorSegmentRE is a path segment that names a major version from 2 on: "<module>/v3" is another module, not a package of
	// <module>; Go has no "/v1" suffix, so "<module>/v1/api" is a package of <module>.
	osvMajorSegmentRE = regexp.MustCompile(`^v([2-9]|[1-9][0-9]+)$`)
)

// osvGoRecord is one OSV record of the Go archive, the fields read.
type osvGoRecord struct {
	ID        string   `json:"id"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges   []osvRange `json:"ranges"`
		Versions []string   `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific struct {
		GitHubReviewed bool   `json:"github_reviewed"`
		ReviewStatus   string `json:"review_status"`
	} `json:"database_specific"`
}

// osvRange is one range of an affected package: its type and its events ({"introduced": "0"}, {"fixed": "2.11.4"}).
type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// reviewed says the record's own database reviewed it: GitHub's reviewed advisories, the Go team's REVIEWED entries. An unreviewed one
// copies NVD or a report without a person's check of the ranges.
func (r osvGoRecord) reviewed() bool {
	switch {
	case strings.HasPrefix(r.ID, "GHSA-"):
		return r.DatabaseSpecific.GitHubReviewed
	case strings.HasPrefix(r.ID, "GO-"):
		return r.DatabaseSpecific.ReviewStatus == "REVIEWED"
	}
	return false
}

// osvSpan is one affected range of a module, in releases: from lo ("" from the first release) up to hi, excluded (a fix) or included
// (the last affected release, incl); hi "" for no end.
type osvSpan struct {
	lo, hi string
	incl   bool
}

// osvSaid is what one record states about one module for its CVEs.
type osvSaid struct {
	id    string
	spans []osvSpan
}

// osvCVERE is a CVE id anywhere in a record's text: the CVEs of a record that does not decode are marked not read.
var osvCVERE = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,19}`)

// parseOSVGo reads OSV.dev's Go all.zip into one statement per CVE and catalogue product of pkgs (an OSV package "Go:<module path>" ->
// the catalogue key, one per product): one row per affected range of the module. The records of one module and CVE that agree give
// explicit rows; records that disagree give the union of their ranges as affected-only rows (explicit false). A CVE of a record that
// does not decode, or whose ranges of the module do not read, is dropped for the product. The stats count the records of the named
// modules: read (accepted) or not (rejected, with the reason).
func parseOSVGo(r io.Reader, pkgs map[string]string) ([]lineStatement, Stats, error) {
	t := newTally()
	type cm struct{ cve, mod string }
	said := map[cm][]osvSaid{}
	unread := map[cm]bool{}
	first := map[cm]string{} // the day the earliest record of the CVE and module was published
	err := eachZipEntry(r, osvGoEntryRE, osvGoZipLimits, func(string) bool { return true }, t, func(key string, body io.Reader) error {
		raw, err := io.ReadAll(body)
		if err != nil {
			return err
		}
		var rec osvGoRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID != key {
			// its CVEs may be ones another record states: the other record alone would read as the databases' whole word
			if mods, cves := osvUnreadable(raw, pkgs); len(mods) > 0 && len(cves) > 0 {
				t.reject(0, "%s: not an OSV record Vedette reads", key)
				for _, m := range mods {
					for _, c := range cves {
						unread[cm{c, m}] = true
					}
				}
			}
			return nil
		}
		if !rec.reviewed() || rec.Withdrawn != "" {
			return nil
		}
		var cves []string
		for _, a := range rec.Aliases {
			if nodeCVERE.MatchString(a) && !slices.Contains(cves, a) {
				cves = append(cves, a)
			}
		}
		spans := map[string][]osvSpan{} // module -> its ranges in this record (the module's own and those of its packages)
		bad := map[string]bool{}
		for _, a := range rec.Affected {
			mod, ok := osvModuleOf(pkgs, a.Package.Ecosystem, a.Package.Name)
			if !ok {
				continue
			}
			got, ok := osvRanges(strings.TrimPrefix(mod, "Go:"), a.Ranges)
			if !ok {
				bad[mod] = true
				continue
			}
			spans[mod] = append(spans[mod], got...)
		}
		if len(spans)+len(bad) == 0 || len(cves) == 0 {
			return nil // about no module line-sources.json names, or about no CVE
		}
		for mod := range bad {
			t.reject(0, "%s: ranges of "+mod+" Vedette does not read", rec.ID)
			for _, c := range cves {
				unread[cm{c, mod}] = true
			}
		}
		read := false
		day := ""
		if len(rec.Published) >= 10 && isDay(rec.Published[:10]) {
			day = rec.Published[:10]
		}
		for mod, ss := range spans {
			if bad[mod] {
				continue
			}
			read = true
			ss = osvUnion(ss) // the module's packages of one record: what any of them calls affected
			for _, c := range cves {
				k := cm{c, mod}
				said[k] = append(said[k], osvSaid{id: rec.ID, spans: ss})
				if day != "" && (first[k] == "" || day < first[k]) {
					first[k] = day
				}
			}
		}
		if read {
			t.Accepted++
		}
		return nil
	})
	if err != nil {
		return nil, Stats{}, err
	}
	out := make([]lineStatement, 0, len(said))
	for _, k := range slices.SortedFunc(maps.Keys(said), func(a, b cm) int { return cmp.Or(strings.Compare(a.cve, b.cve), strings.Compare(a.mod, b.mod)) }) {
		if unread[k] {
			t.reject(0, "%s: a record of "+k.mod+" does not read, so the databases' word on it is not whole", k.cve)
			continue
		}
		ss := said[k]
		agree, all := true, slices.Clone(ss[0].spans)
		for _, o := range ss[1:] {
			agree = agree && slices.Equal(o.spans, ss[0].spans)
			all = append(all, o.spans...)
		}
		if !agree { // GitHub and Go disagree: what either calls affected stays affected, nothing is proved unaffected
			all = osvUnion(all)
		} else {
			all = ss[0].spans
		}
		st := lineStatement{CVE: k.cve, Product: pkgs[k.mod], StatedAt: first[k]}
		var ids []string
		for _, o := range ss {
			ids = append(ids, o.id)
		}
		st.Ref = osvRef(ids)
		for _, sp := range all {
			row := lineRow{Line: cmpOrStr(sp.lo, "0"), Status: "affected", Introduced: sp.lo, Explicit: agree}
			if sp.incl {
				row.LastAffected = sp.hi
			} else {
				row.Fixed = sp.hi
			}
			st.Rows = append(st.Rows, row)
		}
		if len(st.Rows) > 0 {
			out = append(out, st)
		}
	}
	return out, t.stats(), nil
}

// osvModuleOf is the module of pkgs (its "Go:<module path>") an affected package of a record is part of: the module itself, or a
// package under its path ("<module>/modules/caddyhttp"), never another major version's module under it ("<module>/v3"); the longest
// such module when several are named.
func osvModuleOf(pkgs map[string]string, ecosystem, name string) (string, bool) {
	best := ""
	for sel := range pkgs {
		eco, mod, ok := strings.Cut(sel, ":")
		if !ok || eco != ecosystem {
			continue
		}
		rest, under := strings.CutPrefix(name, mod+"/")
		if name != mod && (!under || osvMajorSegmentRE.MatchString(strings.SplitN(rest, "/", 2)[0])) {
			continue
		}
		if len(sel) > len(best) {
			best = sel
		}
	}
	return best, best != ""
}

// osvUnreadable is, for a record that does not decode, the named modules it may be about and its CVEs: read loosely from its aliases
// and packages, else every named module and every CVE id its text names.
func osvUnreadable(raw []byte, pkgs map[string]string) (mods, cves []string) {
	var loose struct {
		Aliases  []string `json:"aliases"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(raw, &loose) == nil {
		for _, a := range loose.Affected {
			if m, ok := osvModuleOf(pkgs, a.Package.Ecosystem, a.Package.Name); ok && !slices.Contains(mods, m) {
				mods = append(mods, m)
			}
		}
		for _, a := range loose.Aliases {
			if nodeCVERE.MatchString(a) {
				cves = append(cves, a)
			}
		}
		return mods, cves
	}
	for _, c := range osvCVERE.FindAll(raw, 1000) {
		cves = append(cves, string(c))
	}
	return slices.Sorted(maps.Keys(pkgs)), cves
}

// osvRanges reads the SEMVER ranges of one affected package of a record, in releases, the module path giving the major version of
// its releases ("/v2": every release is 2.x, so "introduced 0" is 2.0.0). A pre-release bound reads as the release it precedes:
// for a release, at or past "2.5.0-beta.1" is at or past 2.5.0, so "fixed 2.5.0-beta.1" is a fix in 2.5.0 (a last affected
// pre-release is not read: no release is named as the last affected one). A range that holds no release is left out. ok is false
// when any range is not read: another type, an event Vedette does not read (limit), a release that is not three numbers, a bound of
// another major version than the path's, events out of order, or a range that ends before it starts. A package listed by its versions
// only (no range) is not read either.
func osvRanges(module string, ranges []osvRange) ([]osvSpan, bool) {
	if len(ranges) == 0 {
		return nil, false
	}
	major := ""
	if m := osvModuleMajorRE.FindStringSubmatch(module); m != nil {
		major = m[1]
	}
	var out []osvSpan
	for _, rg := range ranges {
		if rg.Type != "SEMVER" || len(rg.Events) == 0 {
			return nil, false
		}
		var cur *osvSpan
		for _, e := range rg.Events {
			if len(e) != 1 {
				return nil, false
			}
			for k, raw := range e {
				v, pre, ok := osvVersion(raw, k == "introduced", major)
				if !ok || pre && k == "last_affected" {
					return nil, false
				}
				switch {
				case k == "introduced" && cur == nil:
					cur = &osvSpan{lo: v}
				case (k == "fixed" || k == "last_affected") && cur != nil:
					cur.hi, cur.incl = v, k == "last_affected"
					switch c := osvCompare(cmpOrStr(cur.lo, "0.0.0"), cur.hi); {
					case c > 0:
						return nil, false // ends before it starts
					case c < 0 || cur.incl:
						out = append(out, *cur)
					} // a fix at its start: a range of pre-releases only, no release
					cur = nil
				default:
					return nil, false
				}
			}
		}
		if cur != nil { // affected from its introduction on, no fix yet
			out = append(out, *cur)
		}
	}
	return out, true
}

// osvVersion is an OSV event's release as Vedette stores it: three numbers without "v", "+incompatible" or a pre-release (pre says it
// had one: "2.5.0-beta.1" reads 2.5.0, the release it precedes); "" for "introduced 0" (from the first release), which for a module of
// a major version suffix is that major's first release ("2.0.0"). ok is false for any other text, a zero introduced anywhere else, or a
// release of another major version than the module path's.
func osvVersion(raw string, introduced bool, major string) (v string, pre, ok bool) {
	if raw == "0" && introduced {
		if major != "" {
			return major + ".0.0", false, true
		}
		return "", false, true
	}
	m := osvSemverRE.FindStringSubmatch(raw)
	if m == nil {
		return "", false, false
	}
	v = trimZeros(m[1]) + "." + trimZeros(m[2]) + "." + trimZeros(m[3])
	if major != "" && (trimZeros(m[1]) != major || strings.HasSuffix(raw, "+incompatible")) {
		return "", false, false
	}
	return v, m[4] != "", true
}

// osvUnion is the union of ranges: sorted by their start, overlapping or touching ones merged (the later end wins; at one end, the
// included one), so what any of them calls affected is affected in exactly one row.
func osvUnion(ss []osvSpan) []osvSpan {
	ss = slices.Clone(ss)
	slices.SortFunc(ss, func(a, b osvSpan) int {
		return cmp.Or(osvCompare(cmpOrStr(a.lo, "0.0.0"), cmpOrStr(b.lo, "0.0.0")), strings.Compare(a.lo, b.lo))
	})
	var out []osvSpan
	for _, s := range ss {
		if len(out) == 0 {
			out = append(out, s)
			continue
		}
		cur := &out[len(out)-1]
		if cur.hi != "" && osvCompare(cmpOrStr(s.lo, "0.0.0"), cur.hi) > 0 {
			out = append(out, s)
			continue
		}
		switch c := osvCompare(s.hi, cur.hi); {
		case cur.hi == "": // already open
		case s.hi == "":
			cur.hi, cur.incl = "", false
		case c > 0:
			cur.hi, cur.incl = s.hi, s.incl
		case c == 0:
			cur.incl = cur.incl || s.incl
		}
	}
	return out
}

// osvCompare orders two releases of three numbers (osvVersion's form).
func osvCompare(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range 3 {
		var x, y uint64
		if i < len(pa) {
			x, _ = strconv.ParseUint(pa[i], 10, 64)
		}
		if i < len(pb) {
			y, _ = strconv.ParseUint(pb[i], 10, 64)
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// osvRef is the advisory link of a statement: GitHub's advisory page of its first GHSA record, else the Go database's page of its
// first GO entry (both built from the record's id, never a link of the record).
func osvRef(ids []string) string {
	ids = slices.Sorted(slices.Values(ids))
	for _, id := range ids {
		if strings.HasPrefix(id, "GHSA-") {
			return "https://github.com/advisories/" + id
		}
	}
	if len(ids) > 0 {
		return "https://pkg.go.dev/vuln/" + ids[0]
	}
	return ""
}

// osvMemory is what the box read at the last good pull of the archive: its address and validators, the signature of the modules
// line-sources.json names, and every statement of those modules, the catalogue's CVEs or not. A 304 answers for the same archive, so
// the statements are applied again: a CVE that entered the catalogue since is stored then. Kept in memory only: after a restart, a new
// address or another list of modules the archive is read whole again (no validators are sent).
type osvMemory struct {
	url, etag, lastModified, sig string
	stmts                        []lineStatement
	st                           Stats
}

// osvSig is the signature of the modules a source reads.
func osvSig(pkgs map[string]string) string {
	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(pkgs)) {
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, pkgs[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// osvNeeds says some device runs a product the source reads modules of (yes or maybe), so the archive is worth a download: the
// content is never chosen by the devices (the whole archive, the same for every box), only whether it is fetched. An inventory that
// cannot say (off, or a failed read) counts as yes.
func (s *Service) osvNeeds(ctx context.Context, keys []string) bool {
	if !s.inventoryOn() {
		return true
	}
	var ps []Product
	for _, k := range keys {
		if p, ok := productid.ByKey(k); ok {
			ps = append(ps, Product{Vendor: p.Vendor, Product: p.Product})
		}
	}
	got, err := s.Inventory.MatchProducts(ctx, ps)
	if err != nil {
		s.Log.WarnContext(ctx, "reading the devices of the products the Go advisories are read for failed", "error", err)
		return true
	}
	for _, p := range ps {
		if len(got[p.Key()]) > 0 {
			return true
		}
	}
	return false
}

// osvProducts names the products a source reads modules of, for the Feeds page ("Caddy").
func osvProducts(keys []string) string {
	var names []string
	for _, k := range keys {
		if p, ok := productid.ByKey(k); ok {
			names = append(names, p.Display)
		}
	}
	return strings.Join(names, ", ")
}

// buildOSVLines pulls OSV.dev's Go all.zip once a day while a device runs a product it is read for (osvNeeds): what the reviewed
// databases state about the products line-sources.json names. After a good pull of the same address and modules the request is
// conditional (the archive's ETag and Last-Modified); a 304 applies the statements read then again (osvMemory). The archive is read
// whole (its directory is at its end) under osvGoZipLimits: a cut, damaged or oversized archive fails the pull and keeps what is stored.
func (s *Service) buildOSVLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	need := s.osvNeeds(ctx, cat.keys[src.ID])
	s.setDistroIdle(src.ID, !need)
	if !need {
		return p, errDistroNoDevice
	}
	pkgs := cat.osv[src.ID]
	sig := osvSig(pkgs)
	s.advMu.Lock()
	mem := s.osvGo
	s.advMu.Unlock()
	var sts []lineStatement
	var st Stats
	req := Request{URL: src.URL, MaxBytes: osvGoZipLimits.maxBytes, Stream: func(r io.Reader) error {
		var err error
		sts, st, err = parseOSVGo(r, pkgs)
		return err
	}}
	if mem != nil && mem.url == src.URL && mem.sig == sig && src.Status == "ok" {
		req.ETag, req.LastModified = mem.etag, mem.lastModified
	}
	ctx, cancel := context.WithTimeout(ctx, distroFetchTimeout)
	defer cancel()
	resp, err := s.Fetcher.Fetch(ctx, req)
	if err != nil {
		return p, err
	}
	if resp.NotModified { // the archive read last time: its statements again, for the catalogue as it is now
		p.out = outcome{OK: true, NotModified: true, ETag: req.ETag, LastModif: req.LastModified}
		p.lines, p.hasLines = mem.stmts, true
		return p, nil
	}
	if err := accepted(st); err != nil {
		return p, err
	}
	s.advMu.Lock()
	s.osvGo = &osvMemory{url: src.URL, etag: resp.ETag, lastModified: resp.LastModified, sig: sig, stmts: sts, st: st}
	s.advMu.Unlock()
	p.out = outcome{OK: true, ETag: resp.ETag, LastModif: resp.LastModified}
	p.lines, p.hasLines = sts, true
	p.out.fill(st, len(sts))
	return p, nil
}
