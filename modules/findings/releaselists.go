package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
)

// A vendor that lists the last affected release of each release line (content/catalog/release-lists.json). Its own record's exact
// release "L.n", L a release line of the product (Vuln.Releases), reads as "every release of L up to n": at or below it is affected,
// past it is fixed. An older line of the same major that the list does not name, out of support before the CVE was published, is
// affected too, in words of its own and never proving a fix. Anything else is read as before: no line data, a value that is only a
// line, a product with a version scheme, a row that is lost, open, ranged or from another party, a record that states its unlisted
// versions unaffected, two lists that name different newest releases of the line, and a distribution's package.

// listedPerLine is the one meaning release-lists.json can give a list.
const listedPerLine = "last_affected_per_line"

type releaseList struct {
	Vendor string `json:"vendor"`
	Name   string `json:"name"`
	Listed string `json:"listed"`
	Ref    string `json:"ref"`
}

var releaseLists, releaseListsErr = loadReleaseLists(catalogdata.ReleaseLists)

// loadReleaseLists reads release-lists.json by normalised vendor: an unknown field, a meaning not known, a row without a name or a
// page, or a vendor twice fails, and none of the file is used then.
func loadReleaseLists(data []byte) (map[string]releaseList, error) {
	var f struct {
		About   string        `json:"_about"`
		Vendors []releaseList `json:"vendors"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, err
	}
	out := map[string]releaseList{}
	for _, l := range f.Vendors {
		k := productid.Norm(l.Vendor)
		if _, twice := out[k]; twice || k == "" || l.Name == "" || l.Listed != listedPerLine || !strings.HasPrefix(l.Ref, "https://") {
			return nil, fmt.Errorf("release list of %q does not read", l.Vendor)
		}
		out[k] = l
	}
	if len(out) == 0 {
		return nil, errors.New("no release lists")
	}
	return out, nil
}

type listVerdict int

const (
	listNone     listVerdict = iota
	listAffected             // at or below the listed release of its line
	listFixed                // past it
	listOlder                // an older line, out of support before the CVE was published
)

// listRead is what a vendor's list says about one version.
type listRead struct {
	verdict listVerdict
	list    releaseList
	line    string
	newest  string    // the listed release of the line (affected, fixed)
	listed  []string  // the listed releases of the same major (older)
	eol     time.Time // older: the day the line's support ended
	read    Vuln      // affected, fixed: v with the line's listed releases read as the range they state
}

func (r listRead) ok() bool { return r.verdict != listNone }

func (r listRead) tri() Tri {
	if r.verdict == listFixed {
		return No
	}
	return Yes
}

func (r listRead) within() VersionRange {
	switch r.verdict {
	case listOlder:
		return VersionRange{EndIncl: r.listed[len(r.listed)-1]}
	case listNone:
		return VersionRange{}
	}
	return VersionRange{StartIncl: r.line, EndIncl: r.newest}
}

func releaseListDecides(in swInfo, v Vuln) bool {
	_, ok := releaseListRead(in, v)
	return ok
}

// listedRow is one release a row of the vendor's record names, with the row's place in Vuln.Affected.
type listedRow struct {
	at     int
	lit    string
	nums   []uint64
	line   string // all its numbers but the last, when the release-line data names that line; "" otherwise
	record bool   // the CVE record's row read beside NVD's
}

// releaseListRead reads the version of row in by the vendor's list of v, ok false when the rule does not apply.
func releaseListRead(in swInfo, v Vuln) (listRead, bool) {
	if len(v.Releases) == 0 || len(releaseLists) == 0 || in.pkgBuilt() || in.channel != "" || !in.given {
		return listRead{}, false
	}
	var list releaseList
	var ref ProductRef
	var rows []listedRow
	for i, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _ := in.owns(c, af); !own {
			continue
		}
		vn, _ := c.Vendor.Literal()
		l, known := releaseLists[productid.Norm(vn)]
		lit, upd, exact := exactRow(af)
		nums, plain := leadingRelease(lit)
		if !known || !exact || upd || !plain || !plainNumeric(lit) || len(nums) < 3 || !af.VendorCNA || af.Lost || af.ADPRow ||
			af.DefaultUnaffected || af.LineFix != "" || oracleJava(c) {
			return listRead{}, false
		}
		if p, ok := productid.ResolveStored("", "", "", af.CPE); ok && p.Scheme != "" {
			return listRead{}, false
		}
		list, ref = l, cpeProduct(c)
		row := listedRow{at: i, lit: lit, nums: nums, record: af.AffectedOnly || af.VendorList}
		if line := joinRelease(nums[:len(nums)-1]); lineNamed(v.Releases, ref, lit, line) {
			row.line = line
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 || lostRow(in, v, nil) || slices.ContainsFunc(slices.Concat(v.VendorLists, v.StatedUnaffected), func(af Affected) bool {
		c, err := af.cpe()
		if err != nil {
			return true
		}
		own, _ := in.owns(c, af)
		return own
	}) {
		return listRead{}, false
	}
	ver := in.ver
	if p, ok := productid.ResolveStored("", "", "", v.Affected[rows[0].at].CPE); ok {
		ver = p.Canonical(ver)
	}
	// a build appended to the release ("7.2.16.172425") compares by the listed numbers only
	have, plain := leadingRelease(ver)
	line, found := releaseLineOf(v.Releases, ref, ver)
	if !plain || !plainNumeric(ver) || !found {
		return listRead{}, false
	}
	width, ok := leadingRelease(line.Line)
	if !ok || len(have) <= len(width) {
		return listRead{}, false
	}
	out := listRead{list: list, line: line.Line}
	var newest [2]*listedRow // by source: NVD's rows, the record's beside them
	for i := range rows {
		r := &rows[i]
		if r.line != line.Line {
			continue
		}
		k := 0
		if r.record {
			k = 1
		}
		if newest[k] == nil || slices.Compare(r.nums, newest[k].nums) > 0 {
			newest[k] = r
		}
	}
	top := newest[0]
	if top == nil {
		top = newest[1]
	}
	if top == nil {
		return olderListed(out, rows, line, width, v)
	}
	if newest[0] != nil && newest[1] != nil && slices.Compare(newest[0].nums, newest[1].nums) != 0 {
		return listRead{}, false // two lists that disagree
	}
	out.newest, out.verdict = top.lit, listAffected
	if have[len(width)] > top.nums[len(width)] {
		out.verdict = listFixed
	}
	// the range is the vendor's own record's statement, whichever copy of the list the box read: the closing gate reads it as that
	// record's included end
	out.read = v
	out.read.Origin, out.read.RangesFrom = RangeCNA, RangesCVEOrg
	out.read.Affected = slices.Clone(v.Affected)
	var drop []int
	for _, r := range rows {
		if r.line == line.Line {
			drop = append(drop, r.at)
		}
	}
	af := out.read.Affected[top.at]
	c, err := af.cpe()
	if err != nil {
		return listRead{}, false
	}
	c.Version = Attr{Kind: Any}
	af.parsed, af.Range, af.AffectedOnly, af.VendorList = &c, VersionRange{StartIncl: line.Line, EndIncl: top.lit}, false, false
	out.read.Affected[top.at] = af
	for _, i := range slices.Backward(drop) {
		if i != top.at {
			out.read.Affected = slices.Delete(out.read.Affected, i, i+1)
		}
	}
	return out, true
}

// lineNamed says the release-line data names line as the line of release lit of product p.
func lineNamed(rs []ProductReleases, p ProductRef, lit, line string) bool {
	l, ok := releaseLineOf(rs, p, lit)
	return ok && l.Line == line
}

// olderListed reads a version on a line the list does not name: affected when the list names a later line of the same major and the
// version's line was out of support before the CVE was published.
func olderListed(out listRead, rows []listedRow, line ReleaseLine, width []uint64, v Vuln) (listRead, bool) {
	if v.Published.IsZero() || line.EOL.IsZero() || !line.EOL.Before(v.Published) || len(width) < 2 {
		return listRead{}, false
	}
	var major []listedRow
	later := false
	for _, r := range rows {
		if r.line == "" || r.nums[0] != width[0] {
			continue
		}
		major = append(major, r)
		later = later || slices.Compare(r.nums[:len(r.nums)-1], width) > 0
	}
	if !later {
		return listRead{}, false
	}
	slices.SortFunc(major, func(a, b listedRow) int { return slices.Compare(a.nums, b.nums) })
	for _, r := range major {
		if !slices.Contains(out.listed, r.lit) {
			out.listed = append(out.listed, r.lit)
		}
	}
	out.verdict, out.eol = listOlder, line.EOL
	return out, true
}

// releaseListNote is the evidence of a vendor's list: what it listed, for which release, with the vendor's page.
func releaseListNote(a Asset, s Software, in swInfo, v Vuln, r listRead) string {
	sw := withVersion(s.Display, in.ver)
	switch r.verdict {
	case listFixed:
		return fmt.Sprintf("Not affected: %s is later than %s, the release of line %s that %s lists as affected by %s. %s lists the last "+
			"affected release of each line (%s). Vedette closed this by itself and reopens it if a later match says the device is affected.",
			sw, r.newest, r.line, r.list.Name, v.CVE, r.list.Name, r.list.Ref)
	case listOlder:
		return fmt.Sprintf("%s runs %s. %s lists only %s as affected by %s. It does not test releases out of support and says earlier "+
			"releases are likely affected, and release line %s has been out of support since %s (%s)"+suspectedClause,
			clean(a.Name), sw, r.list.Name, strings.Join(r.listed, ", "), v.CVE, r.line, orgtime.CalendarDay(r.eol), r.list.Ref)
	}
	return fmt.Sprintf("%s runs %s. %s lists %s as affected by %s, and lists the last affected release of each line, so every release "+
		"of line %s up to %s is affected (%s)"+suspectedClause, clean(a.Name), sw, r.list.Name, r.newest, v.CVE, r.line, r.newest, r.list.Ref)
}
