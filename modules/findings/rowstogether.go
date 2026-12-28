package findings

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// How the rows of one CVE are read together, once, before a line is compared with any of them (ParseCPEs).
//
// Systems. NVD writes the system a flaw is on into the product's name (target_sw); the CNA's record often names the product alone. Where every row
// NVD has of a product is pinned to operating systems, the record's rows of it that name none are read on those (onNVDSystems): CVE-2026-3845 is
// "Firefox" in Mozilla's record, Firefox for Android in its description and in NVD's row.
//
// Editions. Mozilla builds Firefox and Thunderbird as a normal release and as Extended Support Releases (ESR), each a line of its own that gets
// the security fixes: a flaw is fixed in 162, in ESR 153.9 and in ESR 115.47 on one day. Its record names those releases, in one list ("unaffected from
// 115.47 to 115.*, from 153.9 to 153.*, from 162 on") or, before 2025, an entry each ("Firefox" before 128, "Firefox ESR" before 115.13). NVD's rows are
// written from the same advisory with the edition in sw_edition, as a product of its own ("firefox_esr"), or nowhere: "firefox before 162" alone
// holds the fixed ESR 115.47 too. So where the maker's own record names both, its list is the CVE's word on the product (ownEditions), one row for the
// normal release and one for each stretch of ESR builds without a fix (asRows).
//
// An ESR line the list does not name, though Mozilla was still releasing it, gets no finding and no question (esrUnnamed): the flaw is not in it, or
// Mozilla fixes it in the normal release alone; either way there is no update of the line to install.

// editionProduct is a product built in editions and whether a row's name is its ESR's.
type editionProduct struct {
	product string
	esr     bool
}

// editionProducts are the names rows give those products (productid.Norm of vendor and product).
var editionProducts = map[identity]editionProduct{
	{vendor: "mozilla", product: "firefox"}:        {product: "firefox"},
	{vendor: "mozilla", product: "firefoxesr"}:     {product: "firefox", esr: true},
	{vendor: "mozilla", product: "thunderbird"}:    {product: "thunderbird"},
	{vendor: "mozilla", product: "thunderbirdesr"}: {product: "thunderbird", esr: true},
}

// editionList is what the maker's own record says of one such product: the normal release that fixes the CVE and the release of each ESR line that does.
type editionList struct {
	main  string            // "" when it names none: the flaw is in the ESR alone
	lines map[uint64]string // by the line, an ESR's first number
}

// readTogether reads v's rows as a whole.
func (v *Vuln) readTogether() {
	v.editions = nil
	pinned := false
	names := map[string]bool{} // the products built in editions v's rows name
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		pinned = pinned || !statedByRecord(c, af) && rowSystem(c) != ""
		if vn, pn, ok := c.normNames(); ok {
			if p, ok := editionProducts[identity{vendor: vn, product: pn}]; ok {
				names[p.product] = true
			}
		}
	}
	if pinned {
		v.Affected = onNVDSystems(v.Affected)
	}
	for _, p := range slices.Sorted(maps.Keys(names)) {
		l, ok := v.ownEditions(p)
		if !ok {
			continue
		}
		if v.editions == nil {
			v.editions = map[string]editionList{}
		}
		v.editions[p] = l
		if l.main != "" && len(l.lines) > 0 {
			v.Affected = l.asRows(v.Affected, p)
		}
	}
}

// statedByRecord says row af (parsed c) is a CVE record's, not NVD's.
func statedByRecord(c CPE, af Affected) bool {
	return c.Part.Kind == Any || af.CNARow || af.ADPRow || af.AffectedOnly || af.VendorList
}

// rowSystem is the operating system row c is pinned to, as it writes it; "" for none, or for another word ("wordpress").
func rowSystem(c CPE) string {
	lit, ok := c.TargetSW.Literal()
	if !ok || c.TargetSW.Kind != Value || osFamilies[strings.ToLower(lit)] == "" {
		return ""
	}
	return strings.ToLower(lit)
}

// onNVDSystems is rows with each record row that names no system limited to the systems NVD's rows of its product name, when all of them name one.
func onNVDSystems(rows []Affected) []Affected {
	out := make([]Affected, 0, len(rows))
	for _, af := range rows {
		c, err := af.cpe()
		if err != nil || !statedByRecord(c, af) || c.TargetSW.Kind != Any {
			out = append(out, af)
			continue
		}
		var systems []string
		name := c.listName()
		for _, o := range rows {
			n, err := o.cpe()
			if err != nil || statedByRecord(n, o) {
				continue
			}
			if l := n.listName(); name == nil || l == nil || !l.SameProduct(name) {
				continue
			}
			sys := rowSystem(n)
			if sys == "" {
				systems = nil
				break
			}
			if !slices.Contains(systems, sys) {
				systems = append(systems, sys)
			}
		}
		if len(systems) == 0 {
			out = append(out, af)
		}
		for _, sys := range systems {
			on := af
			f := strings.Split(af.CPE, ":")
			if len(f) != 13 {
				out = append(out, af) // an escaped name: left as it is
				break
			}
			f[10] = sys
			on.setCPE(strings.Join(f, ":"))
			out = append(out, on)
		}
	}
	return out
}

// setCPE names row af by another CPE.
func (af *Affected) setCPE(s string) {
	af.CPE, af.parsed = s, nil
	if c, err := ParseCPE(s); err == nil {
		c = c.withNames()
		af.parsed = &c
	}
}

// ownEditions is the maker's own word on product: the ranges its record states unaffected, else its affected rows, each ending at a fix; where the
// record names the product only for a phone ("Firefox for iOS"), or was not read, NVD's rows of the maker's CVE. An ESR line NVD's rows end on is named
// too: beside them the feeds leave out a record's row that calls another line's fix affected ("before 128.3.1" beside "before 115.16.1"). ok is false
// when the record was read in part, or says anything else of the product.
func (v *Vuln) ownEditions(product string) (editionList, bool) {
	l := editionList{lines: map[uint64]string{}}
	of := func(af Affected) (editionProduct, CPE, bool) {
		c, err := af.cpe()
		if err != nil || !af.VendorCNA {
			return editionProduct{}, c, false
		}
		vn, pn, _ := c.normNames()
		p, ok := editionProducts[identity{vendor: vn, product: pn}]
		return p, c, ok && p.product == product
	}
	for _, u := range v.StatedUnaffected {
		if p, _, ok := of(u); ok && !l.add(u.Range.StartIncl, p.esr, u.Range.EndExcl == "" && u.Range.EndIncl == "") {
			return editionList{}, false
		}
	}
	for _, record := range []bool{true, false} {
		had := l.main != "" || len(l.lines) > 0
		for _, af := range v.Affected {
			p, c, ok := of(af)
			if ok && af.Lost {
				return editionList{}, false
			}
			if !ok || statedByRecord(c, af) != record || record && had || !record && !editionAlone(c) {
				continue
			}
			lit, _ := c.fields()[attrSWEdition].Literal()
			end, esr := af.Range.EndExcl, p.esr || strings.EqualFold(lit, mozillaESR)
			if had { // NVD's rows beside the list
				l.addLine(end, esr)
			} else if rowSystem(c) != "" || !l.add(end, esr, true) {
				return editionList{}, false
			}
		}
	}
	return l, l.main != "" || len(l.lines) > 0
}

// addLine names an ESR line the list has no release of by release, where that is one of the ESR's.
func (l *editionList) addLine(release string, esr bool) {
	n := leadingNumbers(release, 1)
	if e, _ := mozillaEdition("", release); len(n) > 0 && l.lines[n[0]] == "" && (esr || e == mozillaESR) {
		l.lines[n[0]] = release
	}
}

// add reads one fixed release into the list: an ESR line's when the record names it so (esr) or its numbers do (mozillaEdition: 115.47), or when the
// record's word ends with the release's own line (later false); else the normal release. Of two for one the later counts. ok is false for no release.
func (l *editionList) add(release string, esr, later bool) bool {
	n := leadingNumbers(release, 1)
	if len(n) == 0 {
		return false
	}
	after := func(had string) string {
		if o, ok := compareBound(release, had); had == "" || ok && o > 0 {
			return release
		}
		return had
	}
	if e, _ := mozillaEdition("", release); esr || e == mozillaESR || e == "" && !later {
		l.lines[n[0]] = after(l.lines[n[0]])
	} else {
		l.main = after(l.main)
	}
	return true
}

// asRows is rows with those of product (under its ESR's name too) replaced by the list: "-" before the normal release, and for each stretch of ESR
// builds without a fix a row as "esr" and one as the product some lists and programs call the ESR ("firefox_esr", "Firefox ESR"), up to the next
// line's fix ("116 up to before 153.9": a line Mozilla no longer fixes has the next one's to go to). A row
// limited to anything but an edition (Firefox for Android's) stays. The new rows carry the marks of NVD's row of the product, else of the record's.
func (l editionList) asRows(rows []Affected, product string) []Affected {
	out := make([]Affected, 0, len(rows)+len(l.lines)+1)
	var like *Affected
	nvd := false
	for i, af := range rows {
		c, err := af.cpe()
		var p editionProduct
		if err == nil {
			vn, pn, _ := c.normNames()
			p = editionProducts[identity{vendor: vn, product: pn}]
		}
		if p.product != product || !editionAlone(c) {
			out = append(out, af)
			continue
		}
		if n := !statedByRecord(c, af); like == nil || n && !nvd {
			like, nvd = &rows[i], n
		}
	}
	if like == nil {
		return rows
	}
	row := func(name, edition, from, to string) {
		af := *like
		af.setCPE("cpe:2.3:a:mozilla:" + name + ":*:*:*:*:" + edition + ":*:*:*")
		af.Range, af.LineFix = VersionRange{StartIncl: from, EndExcl: to}, ""
		out = append(out, af)
	}
	esr := func(from, to string) { // under both names a line of it may have
		row(product, mozillaESR, from, to)
		row(product+"_esr", "*", from, to)
	}
	row(product, mozillaPlain, "", l.main)
	from := ""
	for _, line := range slices.Sorted(maps.Keys(l.lines)) {
		esr(from, l.lines[line])
		from = strconv.FormatUint(line+1, 10)
	}
	if o, ok := compareBound(from, l.main); ok && o < 0 {
		esr(from, l.main)
	}
	return out
}

// editionAlone says row c names nothing after its version but an edition; a "-" in another attribute names nothing (NVD writes the normal release's
// in the wrong one now and then).
func editionAlone(c CPE) bool {
	f := c.fields()
	for i := attrEdition; i < len(f); i++ {
		if i != attrSWEdition && f[i].Kind == Value {
			return false
		}
	}
	return true
}

// words are the releases of the list for a sentence: "162, ESR 115.47 and ESR 153.9".
func (l editionList) words() string {
	var out []string
	if l.main != "" {
		out = append(out, clean(l.main))
	}
	for _, line := range slices.Sorted(maps.Keys(l.lines)) {
		out = append(out, "ESR "+clean(l.lines[line]))
	}
	if n := len(out); n > 1 {
		return strings.Join(out[:n-1], ", ") + " and " + out[n-1]
	}
	return strings.Join(out, "")
}

// cameWith is the normal release a release of Firefox or Thunderbird came out with: ESR M.k beside M+k (115.47 beside 162). A point release (fix: the
// release a fix is in) came after it, so with the next at the latest.
func cameWith(release string, fix bool) uint64 {
	n := leadingNumbers(release, 3)
	var out uint64
	for i, x := range n {
		switch {
		case i < 2:
			out += x
		case fix && x > 0:
			out++
		}
	}
	return out
}

// esrUnnamed is the sentence that rules out an ESR build no ESR update answers the CVE for: the maker's own record names no fix of its line, and none
// of a later ESR, or the line was still released when the fix came out: the build came out with it or later (cameWith), the next ESR was not out yet
// (nextESR), or the release-date source gives the line a later end (Vuln.Releases; Firefox's: it has no Thunderbird, whose ESR lines end earlier).
// Mozilla fixes a flaw in every line it still releases and lists the line, unless the flaw is not in it (then it came in after that line, and is in no
// earlier one either) or it leaves the fix to the normal release. A line whose end had come stays matched by a later line's fix (asRows).
func esrUnnamed(s Software, in swInfo, v Vuln) (string, bool) {
	at := in.install
	l, ok := v.editions[at.product]
	if !ok || at.edition != mozillaESR || at.esrLine == 0 || l.lines[at.esrLine] != "" {
		return "", false
	}
	fixed, later := cameWith(l.main, true), false
	for line, r := range l.lines {
		fixed, later = max(fixed, cameWith(r, true)), later || line > at.esrLine
	}
	released := cameWith(in.ver, false) >= fixed || fixed <= nextESR(at.esrLine) || at.product == "firefox" && v.lineReleased(at.product, at.esrLine)
	why := "which it still released then, so no update of " + withVersion(s.Display, in.ver) + " answers it"
	switch {
	case !later && !released:
		why = "nor of a later ESR, so no ESR update of " + withVersion(s.Display, in.ver) + " answers it"
	case !released:
		return "", false
	}
	return fmt.Sprintf("Mozilla's own record of %s names the releases that fix it (%s) and none of ESR %d, %s and Vedette opens nothing for it.",
		v.CVE, l.words(), at.esrLine, why), true
}

// nextESR is the normal release the ESR after line came out with, up to which the line is released (and two more); the earliest it can be for the newest.
func nextESR(line uint64) uint64 {
	for _, m := range mozillaESRMajors {
		if m > line {
			return m
		}
	}
	return line + mozillaESRGap
}

// lineReleased says the release-date source gives product's line an end after the day v was published. False while the source gives none of the
// product's lines an end: its days are not on the box yet.
func (v Vuln) lineReleased(product string, line uint64) bool {
	if v.Published.IsZero() {
		return false
	}
	for _, r := range v.Releases {
		if r.Product.Vendor != "mozilla" || r.Product.Product != product || !slices.ContainsFunc(r.Lines, func(x ReleaseLine) bool { return !x.EOL.IsZero() }) {
			continue
		}
		for _, x := range r.Lines {
			if x.Line == strconv.FormatUint(line, 10) {
				return !x.Released.After(v.Published) && (x.EOL.IsZero() || x.EOL.After(v.Published))
			}
		}
	}
	return false
}
