package findings

import (
	"cmp"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// A program or picked line is also known by further names (productid.Names): its name without the version, channel or edition written in
// it, its maker under a longer or a shorter name, a project under its own name, and the reviewed names of content/programs. The line's own
// names come first: where they say anything of an entry, that is the answer, whatever the further ones would say. Where they say nothing,
// the line is read with all its names, and that reading counts whole: what opened a finding also closes it once the version leaves the
// range (readNames; the closing gate reads the names the match read).

// rowNames are a row's exploited-list keys as keyedBy compares them (rowKeys), and its further names.
type rowNames struct {
	keys    []string
	further *productid.Names
}

// own is n without the further names.
func (n rowNames) own() rowNames { return rowNames{keys: n.keys} }

// furtherNames are the further names of line s: nil for anything but a program the agent read or a line a person gave, so none for a
// distribution's package, a device's firmware or an operating system.
func furtherNames(s Software) *productid.Names {
	program := s.builtBy() == "agent" && !s.Packaged || s.Source == "manual"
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
	for _, a := range cpeAliases[identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}] {
		if !a.prefix && !a.record {
			known = append(known, [2]string{a.vendor, a.product})
		}
	}
	return productid.LineNames(s.Vendor, s.Product, s.Display, s.Version, known...)
}

// exact is the row's reading without its further names.
func (in swInfo) exact() swInfo {
	in.further = nil
	return in
}

// furtherReach says one of n's names, a line's further ones, is a name entry v (ek: keyOf) gives a product: only then can they say anything
// of it (foldReach, keyedBy).
func furtherReach(n *productid.Names, v Vuln, ek entryKey) bool {
	if n == nil {
		return false
	}
	if !ek.none && !ek.multi && n.Reaches(&ek.list) {
		return true
	}
	var last *productid.ListedName
	for _, afs := range [3][]Affected{v.Affected, v.StatedUnaffected, v.VendorLists} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			if l := c.listName(); l != nil && l != last { // the rows of one CPE share it (ParseCPEs)
				if last = l; n.Reaches(l) {
					return true
				}
			}
		}
	}
	return false
}

// fixNames is the line read as in, and entry v's key when it reaches the line (keys: rowKeys), as the readers of a fix read them: by the
// line's own names alone where one of them meets the entry, as the match then decides the line (readNames), else by its further names too.
// So the fix named is one of the product the finding rests on.
func fixNames(in swInfo, keys rowNames, v Vuln) (swInfo, []identity) {
	ek := keyOf(v)
	exact := in.exact()
	if keyedBy(keys.own(), ek) {
		return exact, keyIDs(v)
	}
	if in.further == nil && keys.further == nil || len(fixedPartsOf(exact, v, nil).ents) > 0 {
		return exact, nil
	}
	if keyedBy(keys, ek) {
		return in, keyIDs(v)
	}
	return in, nil
}

// readNames is matchOne of one row by all its names (keys: rowKeys; key: keyIDs of v, or nil): the reading by its own names where that
// says anything, or says the entry is about another product; else, where a further name reaches the entry, the reading with them. in and
// keyed are those of the reading returned.
func readNames(a Asset, s Software, in swInfo, v Vuln, keys rowNames, ek entryKey, key []identity, named bool, now time.Time) (Match, outcome, swInfo, bool) {
	exact, keyed := in.exact(), keyedBy(keys.own(), ek)
	if keyed && key == nil {
		key = keyIDs(v)
	}
	m, out := matchOne(a, s, exact, v, keyed, key, named, now)
	if out != outNone || m.otherProduct || !furtherReach(cmp.Or(in.further, keys.further), v, ek) {
		return m, out, exact, keyed
	}
	if keyed = keyedBy(keys, ek); keyed && key == nil {
		key = keyIDs(v)
	}
	m, out = matchOne(a, s, in, v, keyed, key, named, now)
	return m, out, in, keyed
}

// furtherCandidates are, per row of sws, the entries of vulns whose rows give a product one of the row's further names.
func furtherCandidates(sws []Software, vulns []Vuln) []map[int]bool {
	out := make([]map[int]bool, len(sws))
	rows := map[string][]int{}
	names := make([]*productid.Names, len(sws))
	for i, s := range sws {
		if names[i] = furtherNames(s); names[i] != nil {
			for _, k := range names[i].Keys() {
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
					if !out[i][vi] && names[i].Reaches(l) {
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

// eachListName calls f with each name v's rows give a product; one repeated on the next row (a Windows CVE has hundreds) once.
func eachListName(v Vuln, f func(l *productid.ListedName)) {
	var last *productid.ListedName
	for _, afs := range [2][]Affected{v.Affected, v.StatedUnaffected} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			if l := c.listName(); l != nil && (last == nil || l != last && (l.Vendor != last.Vendor || l.Product != last.Product)) {
				last = l
				f(l)
			}
		}
	}
}
