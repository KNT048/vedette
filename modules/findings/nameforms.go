package findings

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// A program, a vendor's own package or a picked line is also known by further names (productid.Names): its name without the version, channel
// or edition written in it, its maker under a longer or a shorter name, a package's maker as its metadata names it, a project under its
// own name, and the reviewed names of content/programs. The line's own
// names come first: where they say anything of an entry, that is the answer, whatever the further ones would say. Where they say nothing,
// the line is read with all its names, and that reading counts whole: what opened a finding also closes it once the version leaves the
// range (readNames; the closing gate reads the names the match read).

// One installation may register its parts beside the program, each with its version: a line whose further names lead to what another line of
// that version is by its own names, or to what the program is whose name it starts with ("Acme Studio 5.1 Help Pack" beside "Acme Studio
// 5.1"), is such a part, and only the program's line says it (setBeside).

// rowNames are a row's exploited-list keys as keyedBy compares them (rowKeys), and its further names.
type rowNames struct {
	keys    []string
	further *lineNames
}

// lineNames are a line's further names, and the lines beside it on its device that take some of them (setBeside).
type lineNames struct {
	*productid.Names
	beside []besideLine
	// apart: the names of one entry that speak of another edition than the line's, which the entry names too (of)
	apart []*productid.ListedName
	// ver: the line's version, and whether a comparison reads it (speaks)
	ver   string
	reads bool
}

// speaks says entry v says anything of a line by its further names: when it is exploited, or a row of it that they reach compares with the
// line's version. Else every CVE of a product whose build has no release number ("N-129410-g7deb6639f9-20261130"), or was numbered before its
// maker went over to the year ("10.0.5" beside "before 2026.1.4"), would leave a question nobody can answer.
func (n *lineNames) speaks(v Vuln) bool {
	return v.listed() || slices.ContainsFunc(v.Affected, func(af Affected) bool {
		c, err := af.cpe()
		if err != nil {
			return false
		}
		l := c.listName()
		return l != nil && n.Reaches(l) && n.compares(c, af.Range)
	})
}

// compares says row c with range r is written in a numbering the line's version compares with, or names every version.
func (n *lineNames) compares(c CPE, r VersionRange) bool {
	if notedReads(c, r, n.ver) {
		return true
	}
	if !n.reads {
		return false
	}
	if lit, ok := c.Version.Literal(); r.IsZero() && ok {
		r = VersionRange{StartIncl: lit, EndIncl: lit}
	}
	return !schemeClash(r, n.ver)
}

// besideLine is another program of the device at a line's version, with its further names when the line is a part of it.
type besideLine struct {
	in      *swInfo
	further *productid.Names
}

// reaches says list name l is one of the line's further names.
func (n *lineNames) reaches(l *productid.ListedName) bool {
	if n == nil {
		return false
	}
	return n.Reaches(l) && !slices.ContainsFunc(n.beside, func(b besideLine) bool { return b.is(l) }) &&
		!slices.ContainsFunc(n.apart, func(a *productid.ListedName) bool { return a.Vendor == l.Vendor && a.Product == l.Product })
}

// is says l names the program by its own names, or by a further one.
func (b besideLine) is(l *productid.ListedName) bool {
	if b.in.hasCPE {
		if v, p, ok := b.in.cpe.normNames(); ok && v == l.Vendor && p == l.Product {
			return true
		}
	}
	return b.further != nil && b.further.Reaches(l) || slices.ContainsFunc(b.in.ids, func(i identity) bool {
		if i.fold {
			return i.foldMatches(l)
		}
		return !i.weak && i.fw == nil && i.matches(l.Vendor, l.Product)
	})
}

// setBeside gives each program line of a device the lines beside it.
func setBeside(sws []Software, infos []swInfo) {
	byVer := map[string][]int{}
	for i, s := range sws {
		if s.builtBy() == "agent" && (!s.Packaged || infos[i].further != nil) && versionKnown(infos[i].ver) {
			byVer[infos[i].ver] = append(byVer[infos[i].ver], i)
		}
	}
	for i := range infos {
		n := infos[i].further
		if n == nil {
			continue
		}
		for _, j := range byVer[infos[i].ver] {
			if j == i {
				continue
			}
			b := besideLine{in: &infos[j]}
			if m := infos[j].further; m != nil && n.PartOf(m.Names) {
				b.further = m.Names
			}
			n.beside = append(n.beside, b)
		}
	}
}

// own is n without the further names.
func (n rowNames) own() rowNames { return rowNames{keys: n.keys} }

// furtherNames are the further names of line s: nil for anything but a program the agent read, a package another party than the
// distribution built (vendorBuilt: vendorPackage) or a line a person gave, so none for a distribution's package, a device's firmware or an
// operating system.
func furtherNames(s Software, vendorBuilt bool) *lineNames {
	program := s.builtBy() == "agent" && (!s.Packaged || vendorBuilt) || s.Source == "manual"
	if !program || s.Guess || ownFirmware(s) {
		return nil
	}
	var in swInfo
	var known [][2]string // the names the line is known by already: the reviewed names are found by them too
	if s.CPE != "" {
		if c, err := ParseCPE(s.CPE); err == nil {
			in.cpe, in.hasCPE = c, true
			if v, p, ok := c.normNames(); ok {
				known = append(known, [2]string{v, p})
			}
		}
	}
	if firmwareLine(s, in) || in.hasCPE && partIs(in.cpe.Part, "h") {
		return nil
	}
	if s.Source == "manual" && productid.DeviceSystem(s.Vendor, s.Product) {
		if n := productid.SystemNames(s.Vendor, s.Product); n != nil {
			return &lineNames{Names: n}
		}
		return nil
	}
	for _, a := range aliasesOf(s.Vendor, s.Product) {
		if !a.prefix && !a.record {
			known = append(known, [2]string{a.vendor, a.product})
		}
	}
	if _, ok := productid.ByKey(productid.Key(s.Vendor, s.Product)); ok { // a catalogue product's own name may be a list's
		known = append(known, [2]string{s.Vendor, s.Product})
	}
	var n *productid.Names
	switch {
	case vendorBuilt && productid.Norm(s.Vendor) == productid.Norm(s.Product): // no catalogue names it: the line is the package's name
		n = productid.PackageNames(s.Product, s.Meta, known...)
	case s.builtBy() == "agent" && !s.Packaged:
		n = productid.InstalledNames(s.Vendor, s.Product, s.Display, s.Version, known...)
	default:
		n = productid.LineNames(s.Vendor, s.Product, s.Display, s.Version, known...)
	}
	if n == nil {
		return nil
	}
	return &lineNames{Names: n}
}

// exact is the row's reading without its further names.
func (in swInfo) exact() swInfo {
	in.further = nil
	return in
}

// of is n, a line's further names, for entry v (ek: keyOf; own: the line's own exploited-list keys are its key): nil when none is a name the
// entry gives a product, so they say nothing of it (foldReach, keyedBy). An entry that names the line's edition and the plain product ("Acme
// Vault Enterprise" and "Acme Vault", each with its own releases) is read by the edition alone.
func (n *lineNames) of(v Vuln, ek entryKey, own bool) *lineNames {
	if n == nil {
		return nil
	}
	if names := n.InOwnEntry(); own && names != n.Names {
		n = &lineNames{Names: names, beside: n.beside, ver: n.ver, reads: n.reads}
	}
	if !n.speaks(v) {
		return nil
	}
	var named []*productid.ListedName
	for _, afs := range [3][]Affected{v.Affected, v.StatedUnaffected, v.VendorLists} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			l := c.listName()
			if l == nil || len(named) > 0 && l == named[len(named)-1] { // the rows of one CPE share it (ParseCPEs)
				continue
			}
			if n.reaches(l) && !slices.Contains(named, l) {
				named = append(named, l)
			}
		}
	}
	if len(named) == 0 {
		if !ek.none && !ek.multi && n.reaches(&ek.list) {
			return n
		}
		return nil
	}
	var apart []*productid.ListedName
	for _, l := range named {
		if slices.ContainsFunc(named, func(m *productid.ListedName) bool { return m.EditionOf(l) }) {
			apart = append(apart, l)
		}
	}
	if len(apart) == 0 {
		return n
	}
	return &lineNames{Names: n.Names, beside: n.beside, apart: apart, ver: n.ver, reads: n.reads}
}

// fixNames is the line read as in, and entry v's key when it reaches the line (keys: rowKeys), as the readers of a fix read them: by the
// line's own names alone where a row of the entry is of one of them, as the match then decides the line (readNames), else by its further
// names too. So the fix named is one of the product the finding rests on.
func fixNames(in swInfo, keys rowNames, v Vuln) (swInfo, []identity) {
	ek, exact := keyOf(v), in.exact()
	var key []identity
	own := keyedBy(keys.own(), ek)
	if own {
		key = keyIDs(v)
	}
	if in.further == nil && keys.further == nil || len(fixedPartsOf(exact, v, key).ents) > 0 {
		return exact, key
	}
	if in.further = in.further.of(v, ek, own); in.further == nil && keys.further.of(v, ek, own) == nil {
		return exact, key
	}
	if key == nil && keyedBy(keys, ek) {
		key = keyIDs(v)
	}
	return in, key
}

// readNames is matchOne of one row by all its names (keys: rowKeys; key: keyIDs of v, or nil): the reading by its own names where that
// settles it (settles), or says the entry is about another product; else, where a further name reaches the entry, the reading with them, unless
// both leave the pair open: then the own names' word stands. in and keyed are those of the reading returned.
func readNames(a Asset, s Software, in swInfo, v Vuln, keys rowNames, ek entryKey, key []identity, named bool, now time.Time) (Match, outcome, swInfo, bool) {
	exact, keyed := in.exact(), keyedBy(keys.own(), ek)
	if keyed && key == nil {
		key = keyIDs(v)
	}
	m, out := matchOne(a, s, exact, v, keyed, key, named, now)
	if m.otherProduct || settles(m, out) {
		return m, out, exact, keyed
	}
	if in.further = in.further.of(v, ek, keyed); in.further == nil && keys.further.of(v, ek, keyed) == nil {
		return m, out, exact, keyed
	}
	allKeyed := keyedBy(keys, ek)
	if allKeyed && key == nil {
		key = keyIDs(v)
	}
	all, allOut := matchOne(a, s, in, v, allKeyed, key, named, now)
	if out != outNone && !settles(all, allOut) {
		return m, out, exact, keyed
	}
	return all, allOut, in, allKeyed
}

// settles says reading m, out settles its pair, or waits for what only a person can give: not the "no" that proves nothing (the entry's key
// names the line, its rows another product), nor a match on the product's name alone.
func settles(m Match, out outcome) bool {
	switch out {
	case outNone:
		return false
	case outRuledOut:
		return m.Evidence.Summary != ""
	case outMatch:
		return versionBacked(m)
	}
	return true
}

// furtherCandidates are, per row, the entries of vulns whose rows give a product one of the row's further names.
func furtherCandidates(names []*lineNames, vulns []Vuln) []map[int]bool {
	out := make([]map[int]bool, len(names))
	rows := map[string][]int{}
	for i, n := range names {
		if n != nil {
			for _, k := range n.Keys() {
				rows[k] = append(rows[k], i)
			}
		}
	}
	if len(rows) == 0 {
		return out
	}
	for vi, v := range vulns {
		eachListName(v, func(l *productid.ListedName) {
			for _, k := range l.Keys() {
				for _, i := range rows[k] {
					if !out[i][vi] && names[i].reaches(l) && names[i].speaks(v) {
						if out[i] == nil {
							out[i] = map[int]bool{}
						}
						out[i][vi] = true
					}
				}
			}
		})
	}
	return out
}

// furtherOf are the further names of rows read as infos.
func furtherOf(infos []swInfo) []*lineNames {
	out := make([]*lineNames, len(infos))
	for i := range infos {
		out[i] = infos[i].further
	}
	return out
}

// eachListName calls f with each name v's rows give a product; one repeated on the next row (a Windows CVE has hundreds) once.
func eachListName(v Vuln, f func(l *productid.ListedName)) {
	var last *productid.ListedName
	for _, afs := range [2][]Affected{v.Affected, v.StatedUnaffected} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			if l := c.listName(); l != nil && (last == nil || l != last && (l.Vendor != last.Vendor || l.Product != last.Product || l.Addon != last.Addon)) {
				last = l
				f(l)
			}
		}
	}
}

// siteApp says agent line s of a Windows device is a web site a browser installed as an app (productid.SiteApp): a page's title at a
// constant version. It stays in the device's software, and the match reads it as no program (withoutSites).
func siteApp(a Asset, s Software) bool {
	return s.builtBy() == "agent" && !s.Packaged && familyOf(a.AgentOS) == "windows" && productid.SiteApp(s.Product, s.Vendor, s.Version)
}

// withoutSites is sws without the web sites among them.
func withoutSites(a Asset, sws []Software) []Software {
	if !slices.ContainsFunc(sws, func(s Software) bool { return siteApp(a, s) }) {
		return sws
	}
	return slices.DeleteFunc(slices.Clone(sws), func(s Software) bool { return siteApp(a, s) })
}

func siteNote(s Software) string {
	return fmt.Sprintf("This match was wrong and Vedette took it back: %s is a web site a browser installed as an app, not the program of that name.", clean(s.Display))
}

// goneSiteNote is siteNote for finding f whose line is gone, "" when the line was no web site: an older release named a site as the
// catalogue's product of its title, and the agent's next list gives the site itself, a new line of the same title and version.
func goneSiteNote(a Asset, f Finding) string {
	if f.Evidence == nil || f.Evidence.Read == nil || f.Evidence.Read.Source != "agent" {
		return ""
	}
	r := f.Evidence.Read
	for _, s := range a.Software {
		if siteApp(a, s) && s.Version == r.Version && softwareName(s.Display, s.Version) == r.Software {
			return siteNote(s)
		}
	}
	return ""
}

// misnamedNote says why a finding of entry v on program line s was a wrong match, "" when nothing shows it: the line is a web site (siteApp), or the reviewed table
// (content/programs "!" and "~") names a product v gives as another one than the program, and neither a row of v nor its exploited entry
// names the line by any name it has now. A rule the matcher no longer has opened it. Only the table's word counts: that the rules no longer
// reach the line is no proof, as a mistake in a rule would then end real findings.
func misnamedNote(a Asset, s Software, v Vuln) string {
	if s.builtBy() != "agent" {
		return ""
	}
	if siteApp(a, s) {
		return siteNote(s)
	}
	in := rowInfo(s, a)
	if !in.reviewed.HasOthers() || keyedBy(rowKeys(s, in), keyOf(v)) {
		return ""
	}
	other := ""
	for _, afs := range [4][]Affected{v.Affected, v.StatedUnaffected, v.VendorLists, v.VendorRecord} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil { // a row kept as its vendor wrote it may hold a version no CPE can ("6.7.x 6.7.0"): its product is read alone
				if c, err = cpeAnyVersion(af.CPE); err != nil {
					return ""
				}
			}
			if own, known := in.owns(c, af); own || !known {
				return ""
			}
			if l := c.listName(); other == "" && l != nil && in.reviewed.Another(l) {
				other = cpeProductName(c)
			}
		}
	}
	if other == "" {
		return ""
	}
	return fmt.Sprintf("This match was wrong and Vedette took it back: %q in the vulnerability lists is another product than %s, or counts its versions another way.",
		other, clean(s.Display))
}

// cpeAnyVersion is a CPE by its part, vendor and product alone.
func cpeAnyVersion(cpe string) (CPE, error) {
	f := strings.SplitN(cpe, ":", 6)
	if len(f) < 6 {
		return CPE{}, ErrInvalidCPE
	}
	return ParseCPE(strings.Join(f[:5], ":") + ":*:*:*:*:*:*:*:*")
}

// cpeProductName is a CPE's vendor and product in a sentence: "acme sync client".
func cpeProductName(c CPE) string {
	v, _ := c.Vendor.Literal()
	p, _ := c.Product.Literal()
	name := strings.ReplaceAll(p, "_", " ")
	if productid.Norm(v) != productid.Norm(p) {
		name = strings.ReplaceAll(v, "_", " ") + " " + name
	}
	return clean(name)
}
