package findings

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/knt048/vedette/core/productid"
)

// Two measures of the decision coverage that say what the matcher cannot judge, beside the pairs it reached (coverage.go):
//   - the installations nothing on the box can judge (Coverage.Unjudged): no source of pairs whose word decides them, so no pair of
//     theirs is ever related, decided or asked about, and the pair counts alone would never show them;
//   - the distribution's completeness (Coverage.DistroMissed): every (line, CVE) a loaded distribution row states anything about for
//     an own build's release and source package is a pair of the pass; the count of those it did not relate is zero by construction,
//     and a source of pairs that skips the distribution's rows makes it more than zero.

// The causes of an installation nothing can judge, in the order the coverage names them when the counts tie.
const (
	// UnjudgedOriginUnknown: a package of the device's package database with the distribution's marks, whose builder the box cannot
	// tell (its revision outside the distribution's own form, or a device whose distribution the box does not know).
	UnjudgedOriginUnknown = "origin_unknown"
	// UnjudgedDistroNoData: a distribution's package whose distribution's security data the box does not hold (a distribution Vedette
	// reads no data of, its feed off, or its first pull still to come).
	UnjudgedDistroNoData = "distro_no_data"
	// UnjudgedDistroNative: a package the distribution's own archive lists (Software.PkgOrigin) whose release carries no package
	// revision (a native package, a metapackage): the matcher reads it as its upstream product, and nothing names that product. A
	// package of a builder the device does not tell (no origin) stays UnjudgedIdentityNone.
	UnjudgedDistroNative = "distro_native"
	// UnjudgedIdentityPending: nothing names its product yet, and the customer's AI is set up and has not answered for its name.
	UnjudgedIdentityPending = "identity_pending"
	// UnjudgedIdentityNone: nothing names its product (no CPE, no catalogue alias, no CVE record that writes its name, no package
	// metadata or AI choice).
	UnjudgedIdentityNone = "identity_none"
	// UnjudgedVersionMissing: its product is known, and no source states its version (or a sensor only guessed the row).
	UnjudgedVersionMissing = "version_missing"
)

// UnjudgedCauses lists the causes of Coverage.Unjudged.
var UnjudgedCauses = []string{UnjudgedOriginUnknown, UnjudgedDistroNoData, UnjudgedDistroNative, UnjudgedIdentityPending, UnjudgedIdentityNone, UnjudgedVersionMissing}

// CoverageUnjudged is how many installations the pass counted and, by cause, how many of them nothing on the box can judge.
type CoverageUnjudged struct {
	Installations int                     `json:"installations"`
	Causes        []CoverageUnjudgedCause `json:"causes"` // those with an exploited product's name first, then the most
}

// CoverageUnjudgedCause is the installations of one cause, and how many of them carry the vendor's and the product's name of an
// exploited-list entry (a hint of exploited exposure the box cannot check: nothing ties the installation to that product).
type CoverageUnjudgedCause struct {
	Cause         string `json:"cause"`
	Installations int    `json:"installations"`
	Exploited     int    `json:"exploited"`
}

// CoverageDistroMissed is the (line, CVE) pairs of a distribution's own build that a loaded row of its data states anything about
// (any status) for the device's release and the package's source package, within the reporting window, that the pass did not relate:
// how many, of them on an exploited list, and by package (the most first, at most distroMissedTop).
type CoverageDistroMissed struct {
	Pairs     int                     `json:"pairs"`
	Exploited int                     `json:"exploited"`
	Packages  []CoverageMissedPackage `json:"packages"`
}

// CoverageMissedPackage is the missed pairs of one source package of one distribution's release.
type CoverageMissedPackage struct {
	Distro  string `json:"distro"`
	Release string `json:"release"`
	Package string `json:"package"`
	Pairs   int    `json:"pairs"`
}

// distroMissedTop bounds the packages Coverage.DistroMissed names.
const distroMissedTop = 20

// missedPackage is one key of the missed pairs' counts.
type missedPackage struct{ distro, release, pkg string }

// judgeInputs is what coverOf reads besides the device's match: the pass's whole set of entries (the distribution's rows are read from
// it, not from the device's part, so an entry the device's part left out is missed too) and the names the customer's AI answered for.
type judgeInputs struct {
	set *matchSet
	// aiReady: the customer's AI can identify software (ReadState.Ready); aiAnswered: the names it answered for (fnd_identity).
	aiReady    bool
	aiAnswered map[nameKey]bool
}

// judgeInputsOf is judgeInputs of a pass of set: whether the customer's AI can identify software (rs, and the identifier wired) and the
// names it answered for. Answers that cannot be read count as none.
func (s *Service) judgeInputsOf(ctx context.Context, set *matchSet, rs ReadState) judgeInputs {
	ji := judgeInputs{set: set, aiReady: rs.Ready && s.cfg.Identifier != nil}
	if !ji.aiReady {
		return ji
	}
	if ids, err := s.identities(ctx); err == nil {
		ji.aiAnswered = make(map[nameKey]bool, len(ids.ai))
		for k := range ids.ai {
			ji.aiAnswered[k] = true
		}
	}
	return ji
}

// unjudgedOf counts the installations of device dm.a (the rows of a line sameInstallation puts together; a line's readings of one
// installation are judged when any of them is) and, by cause, those nothing can judge, after pairStates marked the rows that reached a
// related pair (dm.relatedRow: a record or NVD row names the product, so the row has a source of pairs).
func unjudgedOf(dm *devMatch, ji judgeInputs) (installs int, out map[string][2]int) {
	var probe Vuln
	if ji.set != nil && len(ji.set.vulns) > 0 {
		probe = ji.set.vulns[0]
	}
	names := ji.set.exploitedNames()
	for _, group := range dm.installations() {
		installs++
		cause := ""
		for k, i := range group {
			c := judgeOf(dm.sws[i], dm.infos[i], i < len(dm.relatedRow) && dm.relatedRow[i], probe, ji)
			if c == "" {
				cause = ""
				break
			}
			if k == 0 {
				cause = c
			}
		}
		if cause == "" {
			continue
		}
		if out == nil {
			out = map[string][2]int{}
		}
		n := out[cause]
		n[0]++
		if names.name(dm.sws[group[0]]) {
			n[1]++
		}
		out[cause] = n
	}
	return installs, out
}

// installations is the rows of dm grouped by installation: per line, in row order, the rows sameInstallation puts with the first row of
// a group.
func (dm *devMatch) installations() [][]int {
	byLine := map[string][]int{} // line -> the indexes of its groups in out
	var out [][]int
	for i, s := range dm.sws {
		if s.ID == "" {
			continue
		}
		at := -1
		for _, g := range byLine[s.ID] {
			if dm.sameInstallation(out[g][0], i) {
				at = g
				break
			}
		}
		if at < 0 {
			byLine[s.ID] = append(byLine[s.ID], len(out))
			out = append(out, []int{i})
			continue
		}
		out[at] = append(out[at], i)
	}
	return out
}

// judgeOf is why reading s (read as in) gives the box no source of pairs whose word decides it, one of UnjudgedCauses; "" when one
// does: the distribution's own build with its data loaded (probe: an entry of the pass, which carries the feeds' state), or a product
// identity of any method (a CPE, the catalogue, a CVE record or NVD row its name reaches (related), its package metadata or the
// customer's AI) with a version.
func judgeOf(s Software, in swInfo, related bool, probe Vuln, ji judgeInputs) string {
	if d, _, ok := ownPackage(in); ok {
		if distroLoaded(d, probe) {
			return ""
		}
		return UnjudgedDistroNoData
	}
	identified := in.hasCPE || s.AIProduct != nil || related ||
		len(cpeAliases[identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}]) > 0
	switch {
	case s.Guess:
		return UnjudgedVersionMissing
	case identified && !in.given:
		return UnjudgedVersionMissing
	case identified:
		return ""
	case in.packaged: // the distribution's marks (a build with none is its upstream product), not its own build the box can read
		switch {
		case in.pkgDistro == nil && linuxDistro(in.osName) != "":
			return UnjudgedDistroNoData
		case in.pkgDistro == nil:
			return UnjudgedOriginUnknown
		case in.pkgVer == "" || in.pkgSrc == "" || in.pkgRel == "" && !in.pkgDistro.anyRelease:
			return UnjudgedVersionMissing
		}
		return UnjudgedOriginUnknown
	case in.upstreamBuild && s.PkgOrigin == PkgOriginDistribution:
		return UnjudgedDistroNative
	}
	if ji.aiReady {
		if ask, ok := unlinkedOf(s, in, IdentityNone); ok && !ji.aiAnswered[ask.key] {
			return UnjudgedIdentityPending
		}
	}
	return UnjudgedIdentityNone
}

// distroMissedOf is the (line, CVE) pairs of device dm.a that a loaded row of a distribution's data states anything about for an own
// build's release and source package (ownPackage), read from the pass's whole set, that state (the pairs the pass related) lacks, by
// package, with the exploited ones counted apart. Alpine's data lists fixed releases only and leaves the rest to the upstream ranges,
// so a row of another branch says nothing about the device: it is not counted.
func distroMissedOf(dm *devMatch, state map[string]pairState, ji judgeInputs) (out map[missedPackage]int, exploited int) {
	if ji.set == nil || len(ji.set.vulns) == 0 {
		return nil, 0
	}
	probe := ji.set.vulns[0]
	rows := ji.set.distroRows()
	seen := map[string]bool{}
	for i, s := range dm.sws {
		in := dm.infos[i]
		d, pkg, ok := ownPackage(in)
		if !ok || s.Guess || d.anyRelease || !distroLoaded(d, probe) {
			continue
		}
		line := storedLine(s.ID)
		for _, r := range rows[d.id+"|"+pkg] {
			if r.release != in.pkgRel {
				continue
			}
			v := ji.set.vulns[r.v]
			key := lineKey(v.CVE, line)
			if _, ok := state[key]; ok || seen[key] {
				continue
			}
			seen[key] = true
			if out == nil {
				out = map[missedPackage]int{}
			}
			out[missedPackage{d.id, in.pkgRel, pkg}]++
			if v.exploited() {
				exploited++
			}
		}
	}
	return out, exploited
}

// distroRow is one entry of the set a distribution's row of one release names a source package in (matchSet.distroRows).
type distroRow struct {
	v       int
	release string
}

// distroRows is, per "distribution|source package", the entries of the set with a row of the distribution's data about it (any status),
// once per release, each CVE once; computed once per pass. An entry whose CVE the matcher does not read (ValidCVE) is left out.
func (m *matchSet) distroRows() map[string][]distroRow {
	m.distroOnce.Do(func() {
		m.distroIdx = map[string][]distroRow{}
		seen := map[string]bool{}
		for i, v := range m.vulns {
			if !ValidCVE(v.CVE) {
				continue
			}
			for _, f := range v.Distro {
				k := f.Distro + "|" + f.Package
				if id := k + "|" + f.Release + "|" + v.CVE; !seen[id] {
					seen[id] = true
					m.distroIdx[k] = append(m.distroIdx[k], distroRow{v: i, release: f.Release})
				}
			}
		}
	})
	return m.distroIdx
}

// exploitedNames is the names of the vendors and products of the set's exploited-list entries (Vuln.Vendor, Product), by the vendor's
// first word; computed once per pass. An entry whose product is only its vendor's name, of a vendor the list names other products of
// ("Microsoft", "Microsoft" beside "Microsoft", "Windows"), names no product: it is left out.
func (m *matchSet) exploitedNames() exploitedNames {
	if m == nil {
		return nil
	}
	m.namesOnce.Do(func() {
		type name struct{ vendor, product []string }
		var all []name
		products := map[string]map[string]bool{} // vendor -> its products on the list
		for _, i := range m.listed {
			v := m.vulns[i]
			n := name{nameWords(v.Vendor), nameWords(v.Product)}
			if len(n.vendor) == 0 || len(n.product) == 0 || !v.exploited() {
				continue
			}
			k := strings.Join(n.vendor, " ")
			if products[k] == nil {
				products[k] = map[string]bool{}
			}
			products[k][strings.Join(n.product, " ")] = true
			all = append(all, n)
		}
		m.names = exploitedNames{}
		seen := map[string]bool{}
		for _, n := range all {
			vendor, product := strings.Join(n.vendor, " "), strings.Join(n.product, " ")
			if product == vendor && len(products[vendor]) > 1 || seen[vendor+"|"+product] {
				continue
			}
			seen[vendor+"|"+product] = true
			m.names[n.vendor[0]] = append(m.names[n.vendor[0]], [2][]string{n.vendor, n.product})
		}
	})
	return m.names
}

// exploitedNames is matchSet.exploitedNames: per first word of a vendor's name, the words of each of its names and products.
type exploitedNames map[string][][2][]string

// name says software s carries every word of the vendor's and the product's name of some exploited-list entry (its name, vendor,
// product and source package together): a hint that it may be that product, never a match.
func (n exploitedNames) name(s Software) bool {
	if len(n) == 0 {
		return false
	}
	words := map[string]bool{}
	for _, t := range []string{s.Display, s.Vendor, s.Product, s.PkgSource} {
		for _, w := range nameWords(t) {
			words[w] = true
		}
	}
	all := func(ws []string) bool { return !slices.ContainsFunc(ws, func(w string) bool { return !words[w] }) }
	for w := range words {
		for _, e := range n[w] {
			if all(e[0]) && all(e[1]) {
				return true
			}
		}
	}
	return false
}

// unjudgedSum is the installations of the devices' counts and their causes, those with an exploited product's name first, then the
// most, then in UnjudgedCauses order.
func unjudgedSum(installs int, causes map[string][2]int) *CoverageUnjudged {
	out := &CoverageUnjudged{Installations: installs, Causes: []CoverageUnjudgedCause{}}
	for _, c := range UnjudgedCauses {
		if n := causes[c]; n[0] > 0 {
			out.Causes = append(out.Causes, CoverageUnjudgedCause{Cause: c, Installations: n[0], Exploited: n[1]})
		}
	}
	slices.SortStableFunc(out.Causes, func(a, b CoverageUnjudgedCause) int {
		return cmp.Or(b.Exploited-a.Exploited, b.Installations-a.Installations)
	})
	return out
}

// distroMissedSum is the devices' missed pairs: their sum, and the packages the most first (at most distroMissedTop).
func distroMissedSum(m map[missedPackage]int, exploited int) *CoverageDistroMissed {
	out := &CoverageDistroMissed{Exploited: exploited, Packages: []CoverageMissedPackage{}}
	for k, n := range m {
		out.Pairs += n
		out.Packages = append(out.Packages, CoverageMissedPackage{Distro: k.distro, Release: k.release, Package: k.pkg, Pairs: n})
	}
	slices.SortFunc(out.Packages, func(a, b CoverageMissedPackage) int {
		return cmp.Or(b.Pairs-a.Pairs, strings.Compare(a.Distro, b.Distro), strings.Compare(a.Release, b.Release), strings.Compare(a.Package, b.Package))
	})
	if len(out.Packages) > distroMissedTop {
		out.Packages = out.Packages[:distroMissedTop]
	}
	return out
}

// matchSetOnce are the fields of matchSet these measures compute once per pass (embedded in matchSet).
type matchSetOnce struct {
	distroOnce sync.Once
	distroIdx  map[string][]distroRow
	namesOnce  sync.Once
	names      exploitedNames
}
