package feeds

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The reviewed ecosystem databases of Go (osv-go): GitHub's reviewed advisories (GHSA) and the Go vulnerability database (GO), as
// OSV.dev exports them for the Go ecosystem (one all.zip, one OSV record per advisory). A line source of rank reviewed_database
// (line-sources.json): it states, per catalogue product whose Go module line-sources.json names, the affected ranges of each CVE, read
// into feeds_line_cve and feeds_line_status (one row per range). Only a record its database reviewed counts (GHSA
// database_specific.github_reviewed, GO database_specific.review_status REVIEWED); a withdrawn record, a malicious-package record (MAL)
// and a record with no CVE alias state nothing. It fails closed: a record whose ranges of a named package do not read (another range
// type, a pre-release bound, a bound of another major version than the module's path, ranges out of order) drops its CVEs for that
// product, and so do two records that state one package's ranges of a CVE differently (GitHub and Go disagreeing).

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
	osvGoZipLimits = zipLimits{maxBytes: 64 << 20, maxFiles: 60_000, maxDir: 16 << 20, maxEntry: 1 << 20, maxUnpacked: 400 << 20,
		record: "an OSV record of a Go advisory (GHSA-….json or GO-….json)", key: "advisory"}
	// osvGoEntryRE is a file of the archive Vedette reads: a GitHub advisory or a Go vulnerability database entry (never MAL-…).
	osvGoEntryRE = regexp.MustCompile(`^((?:GHSA(?:-[0-9a-z]{4}){3})|(?:GO-[0-9]{4}-[0-9]{4,7}))\.json$`)
	// osvSemverRE is a release an OSV event names: three numbers, an optional "v" and "+incompatible" (a module path without a major
	// version suffix at v2 or later). A pre-release or another build suffix is not read.
	osvSemverRE = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,9})(?:\+incompatible)?$`)
	// osvModuleMajorRE is a Go module path's major version suffix ("/v2"): the module's releases are all of that major version.
	osvModuleMajorRE = regexp.MustCompile(`/v([2-9]|[1-9][0-9]{1,3})$`)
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

// osvSpan is one affected range of a package: from lo ("" from the first release) up to hi, excluded (a fix) or included (the last
// affected release, incl); hi "" for no end.
type osvSpan struct {
	lo, hi string
	incl   bool
}

// osvSaid is what one record states about one package for its CVEs.
type osvSaid struct {
	id    string
	spans []osvSpan
}

// parseOSVGo reads OSV.dev's Go all.zip into one statement per CVE and catalogue product of pkgs (an OSV package "Go:<module path>" ->
// the catalogue key): one affected row per range. Two records of one package and CVE must state the same ranges (GitHub and Go
// disagreeing drop the CVE for the product); a product named by several packages takes the ranges of each. The stats count the
// records of the named packages, read or not.
func parseOSVGo(r io.Reader, pkgs map[string]string) ([]lineStatement, Stats, error) {
	t := newTally()
	type pc struct{ cve, pkg string }
	said := map[pc][]osvSaid{}
	unread := map[pc]bool{}
	first := map[string]string{} // cve|product -> the day the earliest record was published
	err := eachZipEntry(r, osvGoEntryRE, osvGoZipLimits, func(string) bool { return true }, t, func(key string, body io.Reader) error {
		var rec osvGoRecord
		if err := json.NewDecoder(body).Decode(&rec); err != nil || rec.ID != key {
			t.reject(0, "%s: not an OSV record Vedette reads", key)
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
		spans := map[string][]osvSpan{} // package -> its ranges in this record
		bad := map[string]bool{}
		for _, a := range rec.Affected {
			pkg := a.Package.Ecosystem + ":" + a.Package.Name
			if _, ok := pkgs[pkg]; !ok {
				continue
			}
			got, ok := osvRanges(a.Package.Name, a.Ranges)
			if !ok {
				bad[pkg] = true
				continue
			}
			spans[pkg] = append(spans[pkg], got...)
		}
		if len(spans)+len(bad) == 0 || len(cves) == 0 {
			return nil // about no package line-sources.json names, or about no CVE
		}
		for pkg, ss := range spans {
			if bad[pkg] {
				continue
			}
			if ss, ok := osvOrdered(ss); ok {
				spans[pkg] = ss
			} else {
				bad[pkg] = true
			}
		}
		for pkg := range bad {
			t.reject(0, "%s: ranges of "+pkg+" Vedette does not read", rec.ID)
			for _, c := range cves {
				unread[pc{c, pkg}] = true
			}
		}
		if !slices.ContainsFunc(slices.Collect(maps.Keys(spans)), func(p string) bool { return !bad[p] }) {
			return nil // nothing of the record read
		}
		t.Accepted++
		day := ""
		if len(rec.Published) >= 10 && isDay(rec.Published[:10]) {
			day = rec.Published[:10]
		}
		for pkg, ss := range spans {
			if bad[pkg] {
				continue
			}
			for _, c := range cves {
				said[pc{c, pkg}] = append(said[pc{c, pkg}], osvSaid{id: rec.ID, spans: ss})
				if k := c + "|" + pkgs[pkg]; day != "" && (first[k] == "" || day < first[k]) {
					first[k] = day
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, Stats{}, err
	}
	type cp struct{ cve, product string }
	spans := map[cp][]osvSpan{} // the ranges of every package of the product
	dropped := map[cp]bool{}
	ids := map[cp][]string{}
	for _, k := range slices.SortedFunc(maps.Keys(said), func(a, b pc) int { return cmp.Or(strings.Compare(a.cve, b.cve), strings.Compare(a.pkg, b.pkg)) }) {
		key := cp{k.cve, pkgs[k.pkg]}
		ss := said[k]
		agree := !unread[k]
		for _, o := range ss[1:] {
			agree = agree && slices.Equal(o.spans, ss[0].spans)
		}
		if !agree {
			if !dropped[key] {
				t.reject(0, "%s: the reviewed records of "+k.pkg+" state its ranges differently, or one does not read", k.cve)
			}
			dropped[key] = true
			continue
		}
		spans[key] = append(spans[key], ss[0].spans...)
		for _, o := range ss {
			ids[key] = append(ids[key], o.id)
		}
	}
	for k := range unread { // a package of the product whose record does not read: the product's statement is not whole
		dropped[cp{k.cve, pkgs[k.pkg]}] = true
	}
	out := make([]lineStatement, 0, len(spans))
	for _, k := range slices.SortedFunc(maps.Keys(spans), func(a, b cp) int { return cmp.Or(strings.Compare(a.cve, b.cve), strings.Compare(a.product, b.product)) }) {
		ss, ok := osvOrdered(spans[k]) // the ranges of several packages of one product must not overlap either
		if dropped[k] || !ok {
			continue
		}
		st := lineStatement{CVE: k.cve, Product: k.product, StatedAt: first[k.cve+"|"+k.product], Ref: osvRef(ids[k])}
		for _, sp := range ss {
			row := lineRow{Line: cmpOrStr(sp.lo, "0"), Status: "affected", Introduced: sp.lo, Explicit: true}
			if sp.incl {
				row.LastAffected = sp.hi
			} else {
				row.Fixed = sp.hi
			}
			st.Rows = append(st.Rows, row)
		}
		out = append(out, st)
	}
	return out, t.stats(), nil
}

// osvRanges reads the SEMVER ranges of one affected package of a record, the module path giving the major version of its releases
// ("/v2": every release is 2.x, so "introduced 0" is 2.0.0). ok is false when any range is not read: another type, an event
// Vedette does not read (limit), a release that is not three numbers, a bound of another major version than the path's, or events
// out of order. A package listed by its versions only (no range) is not read either.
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
				v, ok := osvVersion(raw, k == "introduced", major)
				if !ok {
					return nil, false
				}
				switch {
				case k == "introduced" && cur == nil:
					cur = &osvSpan{lo: v}
				case (k == "fixed" || k == "last_affected") && cur != nil:
					cur.hi, cur.incl = v, k == "last_affected"
					out = append(out, *cur)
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

// osvVersion is an OSV event's release as Vedette stores it: three numbers without "v" or "+incompatible"; "" for "introduced 0"
// (from the first release), which for a module of a major version suffix is that major's first release ("2.0.0"). ok is false for any
// other text, a zero introduced anywhere else, or a release of another major version than the module path's.
func osvVersion(raw string, introduced bool, major string) (string, bool) {
	if raw == "0" && introduced {
		if major != "" {
			return major + ".0.0", true
		}
		return "", true
	}
	m := osvSemverRE.FindStringSubmatch(raw)
	if m == nil {
		return "", false
	}
	v := trimZeros(m[1]) + "." + trimZeros(m[2]) + "." + trimZeros(m[3])
	if major != "" && (trimZeros(m[1]) != major || strings.HasSuffix(raw, "+incompatible")) {
		return "", false
	}
	return v, true
}

// osvOrdered sorts a package's ranges by their start and checks that each ends after it starts and before the next starts (OSV's
// ranges of a package never overlap); ok is false otherwise, or for an open range below another.
func osvOrdered(ss []osvSpan) ([]osvSpan, bool) {
	ss = slices.Clone(ss)
	slices.SortFunc(ss, func(a, b osvSpan) int { return osvCompare(cmpOrStr(a.lo, "0.0.0"), cmpOrStr(b.lo, "0.0.0")) })
	for i, s := range ss {
		lo := cmpOrStr(s.lo, "0.0.0")
		if s.hi != "" {
			if c := osvCompare(lo, s.hi); c > 0 || c == 0 && !s.incl {
				return nil, false
			}
		}
		if i == 0 {
			continue
		}
		prev := ss[i-1]
		if prev.hi == "" {
			return nil, false
		}
		if c := osvCompare(prev.hi, lo); c > 0 || c == 0 && prev.incl {
			return nil, false
		}
	}
	return ss, true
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

// buildOSVLines pulls OSV.dev's Go all.zip (once a day, conditional on the last archive's ETag and Last-Modified after a good pull):
// what the reviewed databases state about the products line-sources.json names. A 304 keeps the stored statements; a CVE that entered
// the catalogue since is read when the archive next changes (OSV.dev rewrites it as Go advisories change). The archive is read whole
// (its directory is at its end) under osvGoZipLimits: a cut, damaged or oversized archive fails the pull and keeps what is stored.
func (s *Service) buildOSVLines(ctx context.Context, src sourceRow, p pullPlan) (pullPlan, error) {
	cat, err := lineCat()
	if err != nil {
		return p, err
	}
	var sts []lineStatement
	var st Stats
	req := Request{URL: src.URL, MaxBytes: osvGoZipLimits.maxBytes, Stream: func(r io.Reader) error {
		var err error
		sts, st, err = parseOSVGo(r, cat.osv[src.ID])
		return err
	}}
	if src.Status == "ok" {
		req.ETag, req.LastModified = orEmpty(src.ETag), orEmpty(src.LastModified)
	}
	ctx, cancel := context.WithTimeout(ctx, distroFetchTimeout)
	defer cancel()
	resp, err := s.Fetcher.Fetch(ctx, req)
	if err != nil {
		return p, err
	}
	if resp.NotModified {
		p.out = outcome{OK: true, NotModified: true, ETag: req.ETag, LastModif: req.LastModified}
		return p, nil
	}
	if err := accepted(st); err != nil {
		return p, err
	}
	p.out = outcome{OK: true, ETag: resp.ETag, LastModif: resp.LastModified}
	p.lines, p.hasLines = sts, true
	p.out.fill(st, len(sts))
	return p, nil
}
