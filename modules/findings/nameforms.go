package findings

import (
	"slices"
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
	// rank: of the names one entry gives, only those this close to the line's whole name count (of); -1 for every one
	rank int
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
	r := n.Names.Rank(l)
	return r >= 0 && (n.rank < 0 || r == n.rank) && !slices.ContainsFunc(n.beside, func(b besideLine) bool { return b.is(l) })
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
	for _, a := range cpeAliases[identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}] {
		if !a.prefix && !a.record {
			known = append(known, [2]string{a.vendor, a.product})
		}
	}
	if _, ok := productid.ByKey(productid.Key(s.Vendor, s.Product)); ok { // a catalogue product's own name may be a list's
		known = append(known, [2]string{s.Vendor, s.Product})
	}
	var n *productid.Names
	if vendorBuilt && productid.Norm(s.Vendor) == productid.Norm(s.Product) { // no catalogue names it: the line is the package's name
		n = productid.PackageNames(s.Product, s.Version, s.Meta, known...)
	} else {
		n = productid.LineNames(s.Vendor, s.Product, s.Display, s.Version, known...)
	}
	if n == nil {
		return nil
	}
	return &lineNames{Names: n, rank: -1}
}

// exact is the row's reading without its further names.
func (in swInfo) exact() swInfo {
	in.further = nil
	return in
}

// of is n, a line's further names, for entry v (ek: keyOf): nil when none is a name the entry gives a product, so they say nothing of it
// (foldReach, keyedBy). An entry that names the line's product closely and by fewer words too ("Acme Vault Enterprise" and "Acme Vault",
// each with its own releases) is read by the closest name alone.
func (n *lineNames) of(v Vuln, ek entryKey) *lineNames {
	if n == nil {
		return nil
	}
	best, more := -1, false
	var last *productid.ListedName
	for _, afs := range [3][]Affected{v.Affected, v.StatedUnaffected, v.VendorLists} {
		for _, af := range afs {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			l := c.listName()
			if l == nil || l == last { // the rows of one CPE share it (ParseCPEs)
				continue
			}
			if last = l; !n.reaches(l) {
				continue
			}
			r := n.Rank(l)
			more = more || best >= 0 && r != best
			if best < 0 || r < best {
				best = r
			}
		}
	}
	switch {
	case more:
		return &lineNames{Names: n.Names, beside: n.beside, rank: best}
	case best >= 0 || !ek.none && !ek.multi && n.reaches(&ek.list):
		return n
	}
	return nil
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
	in.further = in.further.of(v, ek)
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
	if out != outNone || m.otherProduct {
		return m, out, exact, keyed
	}
	if in.further = in.further.of(v, ek); in.further == nil && keys.further.of(v, ek) == nil {
		return m, out, exact, keyed
	}
	if keyed = keyedBy(keys, ek); keyed && key == nil {
		key = keyIDs(v)
	}
	m, out = matchOne(a, s, in, v, keyed, key, named, now)
	return m, out, in, keyed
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
					if !out[i][vi] && names[i].reaches(l) {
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
			if l := c.listName(); l != nil && (last == nil || l != last && (l.Vendor != last.Vendor || l.Product != last.Product)) {
				last = l
				f(l)
			}
		}
	}
}
