package feeds

import (
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// The affected versions of a CVE record as catalogue ranges (feeds_cve_range, origin cna or adp).
//
// Identity. An affected entry that names CPEs (CISA's ADP gives them) is that CPE's product: part, vendor and product as NVD writes
// them, and cpe is the CPE with any version. Any other entry is named by its own vendor and product, normalised the way the exploited
// lists are compared with the inventory (RecordProductKey): part and cpe stay empty. An entry whose vendor is "n/a" (VMware's records)
// is the CNA's product: its vendor is the assigner's short name. Nothing is mapped to an NVD name by guessing.
//
// Versions. "affected" versions become ranges: version + lessThan = [version, lessThan), + lessThanOrEqual = [version, x], a version
// alone is that exact version ([v, v]), a start that names no release (fromFirst: "0", "*", "n/a", "-") is no start, an end of "*" is no end. fixed is the end of a
// lessThan range whose change at that end says unaffected (the CNA states the fixed release), the release an unaffected version of the entry names
// on the range's own release line (closeRows, trainFixes), or, on the highest row of an entry whose only other unaffected statements are single
// versions above every affected row, the highest of them when it is on that row's release line (highestAbove, lineFixOf).
// version_type is the entry's versionType.
// A version a CNA writes in a notation of its own inside these fields (GitHub's comparators "< 2.4", ">= 2.0, < 2.3.1"; the product's name in
// front, "openssl-1.1.0"; a fix per release train after lessThan, "1.20.4,2.0.2"; a range written with a hyphen in "version", "1.0-1.23") is
// read first (recordNotation, cverecord_notation.go), then words ("All versions prior to 591.59", "6.1.x": cverecord_words.go), and the ranges
// and fixes of several release lines are read as each about its own (cverecord_lines.go).
// What cannot be compared without guessing is left out: a git commit (it names no release), a text that does not read, a status change inside a
// range that says neither where its stretches end nor a fix per line. The entry's other versions stand, and only ever say "affected"
// (LostNotation): the product's list is not whole, so nothing is proved by it, and what was left out is kept beside them as the vendor states it
// (recordGroup.leftOut). An entry with none left, one that contradicts itself (a
// reversed range, an unaffected version inside an affected one that closes no line), "affected except the listed versions" and an entry limited to some models
// (platforms other than processors and operating systems: recordSystems; an entry limited to operating systems gives its rows once per
// system, the system in platforms) give no row. A product with a version scheme is read whole or, by one such version, not at all: its rows are
// kept as the vendor states them (below). "n/a" and "unspecified" say nothing and are passed over; "all versions" is every version. The versions an entry gives
// of a Linux distribution's package are the package's, not the distribution's (distributionPackage).
//
// default_status is the entry's defaultStatus (affected, unaffected, or unknown when absent; on these rows "unaffected" only from the
// vendor's own CNA, ownCNA, else unknown): a product's list is complete when every row says affected or unaffected. An entry of the product that gives no row and does not say what an unlisted version is makes all of
// the product's rows unknown.
//
// Vendor notation. The versions of a product the rules above refuse are not lost: they are kept as the vendor states them, beside
// NVD's, with version_type "vendor:" and the entry's versionType ("vendor:custom"; "vendor:text" when it gives none). They are
// display-only for the generic comparison (Range.Generic, genericRowSQL): every reader that matches reads generic rows only, so what
// is matched is what it was before these rows were kept. A product's version scheme (core/versionscheme, declared in the product
// catalogue) reads them per release train (RangeScheme): VMware's "8.0 lessThan ESXi80U3d-24585383". statedRows says which rows are kept.

// RecordProductKey is the product key of a CVE record's affected entry that names no CPE, as feeds_cve_range stores it: the vendor
// without its company words and the product without the vendor's name in front, each [a-z0-9] only ("Palo Alto Networks", "PAN-OS"
// is "paloalto", "panos"; "Oracle Corporation", "Oracle Java SE" is "oracle", "javase"). A matcher asks Store.Ranges with this key
// of a product's names beside its NVD CPE names.
func RecordProductKey(vendor, product string) ProductKey {
	return ProductKey{Vendor: productid.NormVendor(vendor), Product: productid.NormProduct(product, vendor)}
}

// saysWhose says an entry of CNA assigner names the vendor of its product: in vendor, or, as CNAs write that leave it out, by a product name that
// begins with the CNA's own ("PostgreSQL" of PostgreSQL, "Intel(R) PROSet/Wireless" of intel).
func saysWhose(a cnaAffected, assigner string) bool {
	if !noVendor[productid.NormVendor(a.Vendor)] {
		return true
	}
	name, front := productid.NormVendor(assigner), ""
	for _, w := range strings.FieldsFunc(a.Product, func(r rune) bool { return !isAlnum(r) }) {
		if front += strings.ToLower(w); len(front) >= len(name) {
			break
		}
	}
	return name != "" && front == name
}

// makersOwn says CNA assigner writes of a product of its own (vendor: the product's), as far as the record's words tell: it is the vendor's CNA
// (ownCNA; the CNA list, which says more, is read with the rows: trustRow), or one name is part of the other ("php" of "PHP Group", "hpe" of "Hewlett
// Packard Enterprise (HPE)").
func makersOwn(a cnaAffected, assigner, vendor string) bool {
	s, v := productid.Norm(assigner), productid.Norm(a.Vendor)
	return ownCNA(assigner, vendor, "") || len(s) >= 3 && len(v) >= 3 && (strings.Contains(v, s) || strings.Contains(s, v))
}

func isAlnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

// goMajor is the major version a Go module's path ends with, a line of the one module ("github.com/sigstore/cosign/v3").
var goMajor = regexp.MustCompile(`/v[0-9]+$`)

// noVendor is a vendor an entry gives when it names none.
var noVendor = map[string]bool{"": true, "na": true, "unknown": true, "unspecified": true, "notapplicable": true, "none": true}

// recordGroup is the rows of one product of one container, as they are read.
type recordGroup struct {
	key       [3]string // part, vendor, product
	cpe       string
	entries   []cnaAffected // every entry of the product, read again as the vendor states them when the group is unusable
	rows      []Range
	names     []string      // what the entry of each row calls the product: its package's name, its product as written, and the parts of it (ownLines)
	leftOut   []cnaAffected // the affected versions its entries' rows leave out, kept as the vendor states them
	complete  bool          // every entry of the product says what a version it does not list is
	unusable  bool
	noRowPart bool   // an entry gave no row and does not say what an unlisted version is
	lostPart  bool   // such an entry states an affected version (or may: not only unaffected ones), which no row carries
	older     bool   // an entry of the maker's was read as its ranges beside defaultStatus "affected" (endsAffected): affected before the lowest start
	unread    bool   // an entry of it did not read; the rows are its other entries'
	commits   bool   // an entry of it names git commits only: its releases are its other entries'
	why       string // why an entry of it did not read (a Left constant); "" for a form of version
}

// recordRanges converts the CNA's affected list and each ADP's into ranges of cve (recordGroup rules above). leftOutBy counts what
// gave no compared row, by why.
//
// An entry of a product the reader cannot keep is a statement about the product the rows do not carry: it may be affected on another
// system, at another version. Such an entry gives no generic row (noRowPart: an "unspecified", "n/a" or unknown-status version and no
// defaultStatus; or the product's entries do not read, unusable), or one of its affected versions names no version beside its ranges
// (dropsVersion). Then every generic row of that product in the record (named by its CPE or its own words, lostKey) only ever says
// "affected" (Range.Lost, markLost): a version inside it is affected; outside it, past its fix, on another system or by a complete
// list nothing is proved. An entry whose product cannot be told (entryIdentity), or a container with more entries than the reader
// keeps, makes every row of the record so.
func recordRanges(cve, assigner, description string, cna []cnaAffected, adps []rawContainer, wp wpHints) (rows []Range, leftOutBy LeftOut) {
	stated := 0                   // the rows kept as the vendor states them, at most recordMaxStated a record
	lost := map[ProductKey]bool{} // the products an entry of which the reader could not keep (lostKey)
	allLost := false              // an entry or a container the reader could not keep names no product it can tell
	lostIn := map[string]bool{}   // the containers (by origin) such an entry or container is in (markUnread)
	// unknown: the container holds an entry (or more entries than the reader keeps) that names no product the reader can tell
	conv := func(origin string, list []cnaAffected, fallback string, unknown *bool) {
		if len(list) == 0 {
			return
		}
		if len(list) > recordMaxEntries {
			leftOutBy.add(LeftSize)
			*unknown, lostIn[origin] = true, true
			return
		}
		var groups []*recordGroup
		var others []Range // unread rows of the other products an entry's CPEs name
		start := len(rows)
		index := &entryIndex{list: list, fallback: fallback}
		worded, used := esxiTextRows(list, fallback) // VMware's ESXi versions written as words (esxitext.go)
		for i, a := range list {
			if len(used) > 0 {
				kept := a.Versions[:0:0]
				for j, v := range a.Versions {
					if !used[[2]int{i, j}] {
						kept = append(kept, v)
					}
				}
				if len(kept) == 0 {
					continue // every version of the entry is read from its words
				}
				a.Versions = kept
			}
			a.Versions = withoutRevisions(a.Versions)
			part, vendor, product, cpe, ok := entryIdentity(a, fallback)
			slugged := false
			if origin == OriginCNA { // a plugin or theme whose folder is known is that folder, wherever the record says its name (cverecord_wp.go)
				if k, s, found := wp.ownSlug(a, assigner, len(list)); found {
					if v, c := wpSlugCPE(k, s); v != "" {
						part, vendor, product, cpe, ok, slugged = "a", v, s, c, true, true
					}
				}
			}
			if ok && index.component(a) {
				continue
			}
			if !ok {
				if placeholderEntry(a) {
					continue // "n/a" for the product and every version: no statement about any product
				}
				if len(a.Versions) > 0 || cnaDefault(a.DefaultStatus) == DefaultAffected { // a statement about a product it cannot tell
					leftOutBy.add(LeftName)
					if names := cpeProducts(a.CPEs); len(names) > 0 {
						for _, n := range names { // its CPEs name the products (CPE 2.2, or more than one): only theirs are lost
							lost[lostKey(n[0], n[1])] = true
							if origin != OriginCNA {
								continue
							}
							// and the CNA's word on them was left out
							rows = append(rows, unreadRows(cve, origin, n[0], n[1], a)...)
						}
						lostIn[origin] = true
					} else {
						*unknown, lostIn[origin] = true, true
					}
				}
				continue
			}
			a.changesRead = slugged || !wordpressEntry(a, assigner)
			// the other products the CPEs of an entry name: the rows are not the CNA's whole word on them, and each the container gives no
			// row of its own is named by an unread row, so a device that runs it is asked
			if names, ok := cpeNames(a.CPEs); ok && len(names) > 1 {
				for _, n := range names {
					if k := lostKey(n[1], n[2]); k != lostKey(vendor, product) {
						lost[k], lostIn[origin] = true, true
						if origin == OriginCNA {
							others = append(others, unreadRows(cve, origin, n[1], n[2], a)...)
						}
					}
				}
			}
			// platforms that name models or ways of installing, no system a device reports: the ranges hold for the product, and only
			// ever say "affected" (Range.Lost), unless another statement of the product says something else for other platforms
			modelsOnly := len(a.Platforms) > 0 && !recordSkipVendors[vendor] && statesRange(a) && namesNoSystem(a.Platforms, a.Product) &&
				schemeReads(part, vendor, product) == nil && index.oneStatement(part, vendor, product)
			if modelsOnly {
				a.Platforms = nil
			}
			// the entry's word as CVE JSON 5 states it, written in the form the rules below read (cverecord_statements.go): a range
			// that ends where it starts (not for a product with a version scheme: its scheme reads that form itself, Synology's "7.2.1"
			// lessThan "7.2.1" being the whole line not affected), and the unaffected ranges of an entry whose unlisted versions are affected
			var described, passedOver bool
			if !SchemeProduct(Range{Part: part, Vendor: vendor, Product: product}) {
				a, described, passedOver = degenerateRead(a, description, list)
				a = listedFixes(joinedHalves(a))
				if b, ok := fixesAlone(a); ok {
					a, described = b, true // beside NVD's rows, which name the lines the CNA left out, passed over as such a word is
				}
			}
			own := origin == OriginCNA && makersOwn(a, assigner, vendor)
			if b, ok := complementEntry(a, own); ok {
				a = b
			}
			key := [3]string{part, vendor, product}
			i := slices.IndexFunc(groups, func(g *recordGroup) bool { return g.key == key })
			if i < 0 {
				groups = append(groups, &recordGroup{key: key, cpe: cpe, complete: true})
				i = len(groups) - 1
			}
			g := groups[i]
			g.entries = append(g.entries, a)
			g.lostPart = g.lostPart || passedOver // an affected statement the reader passed over: the rows are not its whole word
			if g.unusable {
				continue
			}
			reads := schemeReads(part, vendor, product)
			if reads == nil && cnaDefault(a.DefaultStatus) != DefaultAffected && commitsOnly(a) {
				g.commits = true
				continue
			}
			older := false
			if cnaDefault(a.DefaultStatus) == DefaultAffected && endsAffected(a, reads == nil) {
				// "affected" for every version beside affected ranges that end at a version ("0" to "6.5.23", each line to its fix):
				// the ends are the CNA's word on where the flaw stops, so a version past them is not stated affected; below the lowest
				// start the maker's "affected" stands (older lines), while a third party lists the versions it looked at. Only when the list reads whole as bounded ranges ("all versions" beside them says
				// every version twice): else every version, as before.
				// A list that leaves a version out (a letter-release range it cannot read as ranges) is not read whole: read with
				// "unaffected" for the rest, such an entry says it is not complete.
				b, whole := a, a
				b.DefaultStatus, whole.DefaultStatus = DefaultUnknown, DefaultUnaffected
				if got, _, _, ok := entryRows(b, reads); ok && len(got) > 0 && !slices.ContainsFunc(got, unbounded) {
					if _, _, complete, _ := entryVersions(whole, reads); complete { // the versions' word, whatever systems the entry names
						if _, ok := belowStarts(got); ok {
							a, older = b, own
						}
					}
				}
			}
			if !older && cnaDefault(a.DefaultStatus) == DefaultAffected && endsStated(a, reads) {
				// "affected" for every version beside affected ranges with ends the reading above could not take whole (a version of
				// unknown status listed beside them, Synology's "0" lessThan "7.2.1" unknown; ends in the product's own notation,
				// "7.2.1" lessThan "7.2.1-69057-12", which only its version scheme reads): the ends are still the CNA's word on where
				// the flaw stops. The listed ranges stand, and a version outside them is not stated either way: never every version,
				// which would call each fixed release affected and ask about a versionless line as if no version could matter.
				a.DefaultStatus = DefaultUnknown
				if own { // the maker's "affected" still stands below its lowest line, where it lists nothing
					a = unlistedBelow(a)
				}
				g.entries[len(g.entries)-1] = a // the vendor's stated rows (statedRows) read the entry so too
			}
			if cnaDefault(a.DefaultStatus) == DefaultUnaffected && (origin != OriginCNA || !saysWhose(a, assigner)) {
				// an ADP, or an entry that does not say whose product it is, is never the vendor's own word; a CNA's other rows keep its word, read as
				// the vendor's own or not when they are read (trustRow); g.entries keep its word
				a.DefaultStatus = DefaultUnknown
			}
			got, left, complete, ok := entryRows(a, reads)
			if len(left) > 0 {
				b := a
				b.Versions = left
				g.leftOut = append(g.leftOut, b)
			}
			if !ok {
				g.why = leftWhy(a, reads)
				if reads != nil {
					g.unusable, g.rows = true, nil
				} else { // the product's other entries are read, and only ever say "affected"
					g.lostPart, g.unread = true, true
					g.leftOut = append(g.leftOut, a)
				}
				continue
			}
			if modelsOnly {
				for i := range got {
					got[i].VersionType = LostNotation
				}
				complete = false
			}
			// a range whose changes leave versions it cannot say (changeRows): every generic row of the product only says "affected"
			g.lostPart = g.lostPart || slices.ContainsFunc(got, Range.Lost)
			if described { // read from the CNA's "X lessThan X" (degenerateRead): passed over beside NVD's rows (matchRows)
				for i := range got {
					got[i].VersionType = DescribedNotation
				}
			}
			g.older = g.older || older
			g.complete = g.complete && complete
			if len(got) == 0 && !complete {
				g.noRowPart = true
				// an entry that states only unaffected versions (kept as such, unaffectedRows) drops no affected one: it makes the list
				// not complete, never the product lost
				g.lostPart = g.lostPart || !onlyUnaffected(a)
			}
			def := cnaDefault(a.DefaultStatus)
			if def == DefaultUnaffected && !complete {
				def = DefaultUnknown // a version of the entry was left out (a letter release): an unlisted version may be one of it
			}
			for _, r := range got {
				r.CVE, r.Origin, r.Part, r.Vendor, r.Product, r.CPE, r.DefaultStatus = cve, origin, part, vendor, product, cpe, def
				if j := slices.IndexFunc(g.rows, func(h Range) bool { return sameSpan(h, r) && slices.Equal(h.Platforms, r.Platforms) }); j >= 0 {
					if def == DefaultUnknown {
						g.rows[j].DefaultStatus = DefaultUnknown // a row two entries give carries the weaker word
					}
					continue
				}
				g.rows = append(g.rows, r)
				g.names = append(g.names, nameKey(goMajor.ReplaceAllString(a.PackageName, ""))+"\x00"+strings.ToLower(strings.TrimSpace(a.Product)+"\x00"+strings.Join(a.Modules, "\x00")))
			}
		}
		for _, g := range groups {
			g.unusable = g.unusable || (g.unread || g.commits) && len(g.rows) == 0
			dropped := g.lostPart || slices.ContainsFunc(g.entries, dropsVersion) // an affected statement of the entry was left out
			if g.unusable || dropped {
				lost[lostKey(g.key[1], g.key[2])] = true
			}
			schemed := SchemeProduct(Range{Part: g.key[0], Vendor: g.key[1], Product: g.key[2]})
			// the rows of a CNA that names the vendor keep its word, read as the vendor's own or not when they are read (trustRow)
			vendors := origin == OriginCNA && !slices.ContainsFunc(g.entries, func(a cnaAffected) bool { return !saysWhose(a, assigner) })
			own := func(got []Range) {
				for _, r := range got {
					r.CVE, r.Origin, r.Part, r.Vendor, r.Product, r.CPE = cve, origin, g.key[0], g.key[1], g.key[2], g.cpe
					if r.ModelLimited() && !vendors && r.DefaultStatus == DefaultUnaffected {
						// a third party lists the hardware it tested: its "unaffected" for the rest says nothing about other models
						// (ownCNA); only the vendor's own record of a model-limited row says the product is affected on those models only
						r.DefaultStatus = DefaultUnknown
					}
					rows = append(rows, r)
				}
			}
			// the explicit "unaffected" ranges of the product's entries (unaffectedRows), kept only beside the product's affected rows:
			// without them nothing would show an affected version inside a range stated unaffected
			// (a product without a version scheme that is lost keeps none of them: statedOfLost)
			unaffected := func() {
				if got := unaffectedRows(g.entries); len(got) <= min(recordMaxStatedProduct, recordMaxStated-stated) {
					stated += len(got)
					own(got)
				} else {
					leftOutBy.add(LeftUnkept)
				}
			}
			// a product with a version scheme whose group left out an affected statement: one unread row under the group's own identity,
			// also when the group keeps no row, so that the product's rows under another identity (a CPE-named entry beside one in words)
			// are not read as the vendor's whole list either
			unread := func() Range { return Range{VersionType: UnreadNotation, DefaultStatus: DefaultUnknown} }
			// a product without one that the CNA's list names and of which the group keeps no row: one unread row per system its
			// entries are limited to, so a reader of the record's systems (findings' running-on rule, vendorSpeaks) sees the product
			// named and which systems the left-out word was about (Foxit's "Versions 2026.2 and earlier" on macOS)
			leftOut := func() {
				if origin != OriginCNA {
					return
				}
				for _, sys := range leftOutSystems(g.entries) {
					r := unread()
					if sys != "" {
						r.Platforms = []string{sys}
					}
					own([]Range{r})
				}
			}
			switch {
			case g.unusable:
				why := g.why
				if why == "" {
					why = LeftVersion
				}
				leftOutBy.add(why)
				got, partial, ok := statedRows(g.entries, min(recordMaxStatedProduct, recordMaxStated-stated), schemed)
				if !ok { // more rows than a product or the record may keep: none of the product's, counted
					leftOutBy.add(LeftUnkept)
					if schemed {
						own([]Range{unread()})
					} else {
						leftOut()
					}
					continue
				}
				if partial && len(got) == 0 && !schemed {
					leftOut()
				}
				if partial && (len(got) > 0 || schemed) { // an affected version left out: the rows kept are not the vendor's whole list
					for i := range got {
						if got[i].DefaultStatus == DefaultUnaffected {
							got[i].DefaultStatus = DefaultUnknown
						}
					}
					got = append(got, unread())
				}
				stated += len(got)
				unaffected()
				own(got)
				continue
			case len(g.rows) == 0:
				unaffected()
				switch {
				case dropped && schemed:
					own([]Range{unread()})
				case dropped:
					leftOut()
				}
				continue
			}
			unaffected()
			if dropped && schemed {
				own([]Range{unread()})
			}
			if !schemed {
				g.rows = ownLines(g.rows, g.names)
				for i := range g.rows {
					g.rows[i].wholeLine = false // the lines are closed
				}
				if got, _, ok := statedRows(g.leftOut, min(recordMaxStatedProduct, recordMaxStated-stated), false); ok {
					for i := range got {
						got[i].DefaultStatus = DefaultUnknown // not the vendor's whole list
					}
					stated += len(got)
					own(got)
				} else {
					leftOutBy.add(LeftUnkept)
				}
			}
			if !g.complete && g.noRowPart {
				for i := range g.rows {
					g.rows[i].DefaultStatus = DefaultUnknown
				}
			}
			if g.older { // before the lowest start of the product's rows, whichever entry listed it (one entry per line too)
				below, ok := belowStarts(g.rows)
				if !ok {
					below = []Range{{DefaultStatus: DefaultAffected}} // the starts of the entries do not order: every version, as before
				}
				for _, r := range below {
					r.CVE, r.Origin, r.Part, r.Vendor, r.Product, r.CPE = cve, origin, g.key[0], g.key[1], g.key[2], g.cpe
					if r.DefaultStatus == "" {
						r.DefaultStatus = DefaultUnknown
					}
					g.rows = append(g.rows, r)
				}
			}
			rows = append(rows, g.rows...)
		}
		for _, r := range worded {
			r.CVE, r.Origin = cve, origin
			rows = append(rows, r)
		}
		stated, named := len(rows), map[ProductKey]bool{} // the products the container's own entries give a row
		for _, r := range rows[start:stated] {
			named[lostKey(r.Vendor, r.Product)] = true
		}
		for _, r := range others {
			same := func(h Range) bool {
				return h.Vendor == r.Vendor && h.Product == r.Product && slices.Equal(h.Platforms, r.Platforms)
			}
			if !named[lostKey(r.Vendor, r.Product)] && !slices.ContainsFunc(rows[stated:], same) {
				rows = append(rows, r)
			}
		}
	}
	conv(OriginCNA, cna, assigner, &allLost)
	var adpLost [][2]int // the rows of a third party's container that holds an entry naming no product the reader can tell
	for _, a := range adps {
		start, unknown := len(rows), false
		conv(OriginADP, a.Affected, "", &unknown)
		if unknown {
			adpLost = append(adpLost, [2]int{start, len(rows)})
		}
	}
	rows = statedOfLost(rows, lost, allLost, lostIn)
	rows = markLost(rows, lost, allLost)
	for _, sp := range adpLost {
		markLost(rows[sp[0]:sp[1]], nil, true)
	}
	cnaSpelling(rows)
	return markUnread(rows, lostIn), leftOutBy
}

// cnaSpelling writes a third party's version in the record's own CNA spelling when the CNA writes the same version with other letter
// case: CISA's container lower-cases what Juniper writes "21.2R3-S8" ("21.2r3-s8"), so the same release would read two ways and make
// two fix steps on one device. A version the CNA does not write, or writes in two spellings, stays as the third party wrote it.
func cnaSpelling(rows []Range) {
	spelling := map[string]string{}
	for _, r := range rows {
		if r.Origin != OriginCNA {
			continue
		}
		for _, v := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl, r.Fixed} {
			if v == "" {
				continue
			}
			k := strings.ToLower(v)
			if had, ok := spelling[k]; ok && had != v {
				spelling[k] = "" // two spellings: neither is the vendor's one
			} else if !ok {
				spelling[k] = v
			}
		}
	}
	if len(spelling) == 0 {
		return
	}
	for i := range rows {
		if rows[i].Origin != OriginADP {
			continue
		}
		for _, v := range []*string{&rows[i].StartIncl, &rows[i].StartExcl, &rows[i].EndIncl, &rows[i].EndExcl, &rows[i].Fixed} {
			if own := spelling[strings.ToLower(*v)]; own != "" {
				*v = own
			}
		}
	}
}

// endsAffected says entry a lists only affected versions, one of them a range that ends at a version ("lessThan" or "lessThanOrEqual";
// not "*", not a word such as "latest": an end that names no version says the flaw has not stopped), beside unaffected releases when fixes says
// they are read as the fixes of their lines (fixStop).
func endsAffected(a cnaAffected, fixes bool) bool {
	ends := false
	for _, v := range a.Versions {
		if !affectedVersion(v) {
			if _, ok := fixStop(a, v); ok && fixes && strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") {
				continue
			}
			return false
		}
		for _, e := range []*string{v.LessThan, v.LessThanOrEqual} {
			if e != nil && cnaVersionOK(withoutProduct(strings.TrimSpace(*e), a)) {
				ends = true
			}
		}
	}
	return ends
}

// endsStated says every version entry a lists is affected or of unknown status, every affected one is a range that ends at a version,
// and each such range reads, in the generic order (its start below its end) or in the product's version scheme (reads: Synology's
// "7.2.1" lessThan "7.2.1-69057-12"): the entry states where the flaw stops, whatever its defaultStatus says of the versions it does
// not list. Not for "all versions", a git range, a letter-release branch or any bound that does not read: such a list does not read
// whole, and its defaultStatus stands (every version).
func endsStated(a cnaAffected, reads func(start, end string, incl bool) bool) bool {
	ends := false
	for _, v := range a.Versions {
		if !affectedVersion(v) {
			if !strings.EqualFold(strings.TrimSpace(v.Status), "unknown") {
				return false
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(v.VersionType), "git") || len(v.Changes) > 0 || (v.LessThan == nil) == (v.LessThanOrEqual == nil) {
			return false
		}
		end, incl := v.LessThan, false
		if end == nil {
			end, incl = v.LessThanOrEqual, true
		}
		start, e := withoutProduct(strings.TrimSpace(v.Version), a), withoutProduct(strings.TrimSpace(*end), a)
		if !cnaVersionOK(e) {
			return false
		}
		switch strings.ToLower(start) {
		case "", "0", "*":
		default:
			if !cnaVersionOK(start) {
				return false
			}
			if c, ok := cmpLead(start, e); (!ok || c >= 0) && (reads == nil || !reads(start, e, incl)) {
				return false
			}
		}
		ends = true
	}
	return ends
}

// unlistedBelow is entry a (read by endsStated) with one more affected version for what it leaves unlisted below its lowest affected
// range, where the record's "defaultStatus: affected" still speaks, as belowStarts keeps it for a list read whole: from the end of the
// highest "unknown" range below that range's start (from the oldest version when there is none) to that range's own end, which it
// already states affected, so the row reads in the product's scheme as the vendor's ranges do (a DSM scheme reads no bare "7.1" end).
// CVE-2024-10441's DSM entry: "0" lessThan "7.0" unknown, affected lines from 7.1, so 7.0 up to 7.1.1-42962-7 is affected. None when a
// range starts at the oldest version, an unknown range reaches the lowest start, or the starts do not order.
func unlistedBelow(a cnaAffected) cnaAffected {
	low, typ := "", ""
	var lowV cnaVersion
	for _, v := range a.Versions {
		if !affectedVersion(v) {
			continue
		}
		s := withoutProduct(strings.TrimSpace(v.Version), a)
		switch strings.ToLower(s) {
		case "", "0", "*":
			return a // the list reaches the oldest version
		}
		if low == "" {
			low, typ, lowV = s, v.VersionType, v
			continue
		}
		c, ok := cmpLead(s, low)
		if !ok {
			return a
		}
		if c < 0 {
			low, typ, lowV = s, v.VersionType, v
		}
	}
	if low == "" {
		return a
	}
	from := ""
	for _, v := range a.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Status), "unknown") {
			continue
		}
		end := v.LessThan
		if end == nil {
			end = v.LessThanOrEqual
		}
		if end == nil {
			continue
		}
		e := withoutProduct(strings.TrimSpace(*end), a)
		c, ok := cmpLead(e, low)
		if !ok {
			return a
		}
		if c >= 0 {
			if c == 0 {
				return a // the unknown range reaches the lowest start: nothing is left unlisted below it
			}
			continue // an unknown range above the lowest start says nothing of the versions below it
		}
		if from == "" {
			from = e
		} else if c, ok := cmpLead(e, from); ok && c > 0 {
			from = e
		}
	}
	if from == "" {
		from = "0"
	}
	out := a
	out.Versions = append(slices.Clone(a.Versions), cnaVersion{Version: from, Status: "affected", LessThan: lowV.LessThan, LessThanOrEqual: lowV.LessThanOrEqual, VersionType: typ})
	return out
}

// unbounded says row r has no bound at all: every version.
func unbounded(r Range) bool {
	return r.StartIncl == "" && r.StartExcl == "" && r.EndIncl == "" && r.EndExcl == ""
}

// belowStarts are the rows that keep a "defaultStatus: affected" entry's word below the lowest version its rows start at, one per
// set of systems the rows name: up to and including that start. None for rows of which one has no start (the list already reaches the
// oldest version). ok is false when the starts cannot be ordered (the entry is then read as before).
func belowStarts(rows []Range) (out []Range, ok bool) {
	low := map[string]Range{}
	var order []string
	open := map[string]bool{}
	for _, r := range rows {
		k := strings.Join(r.Platforms, "\x00")
		if r.StartIncl == "" && r.StartExcl == "" {
			open[k] = true
			continue
		}
		cur, seen := low[k]
		if !seen {
			low[k] = r
			order = append(order, k)
			continue
		}
		c, ok := cmpLead(r.StartIncl+r.StartExcl, cur.StartIncl+cur.StartExcl)
		if !ok || c == 0 && r.StartIncl+r.StartExcl != cur.StartIncl+cur.StartExcl {
			return nil, false
		}
		if c < 0 {
			low[k] = r
		}
	}
	for _, k := range order {
		if open[k] {
			continue
		}
		// up to and including the lowest start (that release is affected by the lowest range anyway): an excluded end would read
		// as a fix (pastRecordFix, FixBounds), and a version above every listed line would be proved not affected
		l := low[k]
		out = append(out, Range{VersionType: l.VersionType, Platforms: l.Platforms, EndIncl: l.StartIncl + l.StartExcl})
	}
	return out, true
}

// placeholderEntry says entry a names no product and no version: vendor and product "n/a" (or none), no CPE, versions that are all words
// that name no version ("n/a", "unspecified") without a range, and no defaultStatus "affected". Records moved from the old CVE list carry
// one: it states nothing.
func placeholderEntry(a cnaAffected) bool {
	k := RecordProductKey(a.Vendor, a.Product)
	if !noVendor[k.Vendor] || !noVendor[k.Product] || len(a.CPEs) > 0 || len(a.Versions) == 0 || cnaDefault(a.DefaultStatus) == DefaultAffected {
		return false // "every version affected" of a product it does not name is a statement, as before
	}
	return !slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
		return v.LessThan != nil || v.LessThanOrEqual != nil || len(v.Changes) > 0 || !saysNothing[strings.ToLower(strings.TrimSpace(v.Version))]
	})
}

// cpeProducts are the products the CPEs of an entry name (CPE 2.3, or 2.2 as Red Hat writes them: "cpe:/o:redhat:enterprise_linux:9"),
// nil when one of them is neither or names no product Vedette keeps.
func cpeProducts(cpes []string) [][2]string {
	if len(cpes) == 0 || len(cpes) > recordMaxVersions {
		return nil
	}
	var out [][2]string
	for _, c := range cpes {
		c = strings.TrimSpace(c)
		p, v, pr := cpeParts(c)
		if rest, ok := strings.CutPrefix(c, "cpe:/"); ok {
			f := strings.SplitN(rest, ":", 4)
			if len(f) < 3 {
				return nil
			}
			p, v, pr = strings.ToLower(f[0]), strings.ToLower(f[1]), strings.ToLower(f[2])
		}
		if p != "a" && p != "o" && p != "h" || !cpeName(v) || !cpeName(pr) || strings.ContainsAny(v+pr, "%~") {
			return nil // a percent-encoded or packed (CPE 2.2 "~") name is not the name the catalogue keys
		}
		if !slices.Contains(out, [2]string{v, pr}) {
			out = append(out, [2]string{v, pr})
		}
	}
	return out
}

// lostKey names a product the same way whether an entry names it by its CPE ("acme", "meeting_app") or by its own words ("Acme",
// "Meeting App"): a lost entry of either form marks the rows of both (markLost).
func lostKey(vendor, product string) ProductKey { return RecordProductKey(vendor, product) }

// unreadRows are the rows that say a CNA's entry a names the product and nothing of it was read: one per system the entry names.
func unreadRows(cve, origin, vendor, product string, a cnaAffected) (out []Range) {
	for _, sys := range leftOutSystems([]cnaAffected{a}) {
		r := Range{CVE: cve, Origin: origin, Vendor: vendor, Product: product, VersionType: UnreadNotation, DefaultStatus: DefaultUnknown}
		if sys != "" {
			r.Platforms = []string{sys}
		}
		out = append(out, r)
	}
	return out
}

// leftOutSystems are the operating systems (target_sw words, recordSystems) a product's entries are limited to, once each: one ""
// (every system) when an entry is limited to none or names a platform that is not one the reader can tell.
func leftOutSystems(entries []cnaAffected) []string {
	var out []string
	for _, a := range entries {
		systems, _, ok := recordSystems(a.Platforms, a.Vendor, a.Product)
		if !ok || len(systems) == 0 {
			return []string{""}
		}
		for _, s := range systems {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}

// dropsVersion says an affected version of entry a names no version and no range ("unspecified", "n/a" alone): the reader drops it,
// so the entry's rows are not its whole word.
func dropsVersion(a cnaAffected) bool {
	return slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
		return strings.EqualFold(strings.TrimSpace(v.Status), "affected") && v.LessThan == nil && v.LessThanOrEqual == nil &&
			saysNothing[strings.ToLower(strings.TrimSpace(v.Version))]
	})
}

// affectedVersion says v states affected versions.
func affectedVersion(v cnaVersion) bool {
	return strings.EqualFold(strings.TrimSpace(v.Status), "affected")
}

// markUnread marks the rows kept in a vendor's notation of the containers in lostIn (by origin: an entry or the container names a product
// the reader cannot tell, recordRanges), as markLost marks the generic ones: none states the unlisted versions unaffected any more, and
// each product gets one unread row (UnreadNotation). Only the container's own rows: a third party's entry (an ADP's, Red Hat's written
// with a CPE 2.2 name) does not make the CNA's list less than the vendor's whole word, which is what a list read as complete rests on. A
// product's own left-out versions are statedRows' partial (every such product is in recordRanges' lost, which only marks generic rows).
func markUnread(rows []Range, lostIn map[string]bool) []Range {
	if len(lostIn) == 0 {
		return rows
	}
	marked := map[[3]string]bool{}
	n := len(rows)
	for i := range n {
		r := rows[i]
		if !lostIn[r.Origin] || r.Generic() || r.Unaffected() {
			continue
		}
		if r.DefaultStatus == DefaultUnaffected {
			rows[i].DefaultStatus = DefaultUnknown
		}
		k := [3]string{r.Origin, r.Vendor, r.Product}
		if r.Unread() || marked[k] {
			marked[k] = true
			continue
		}
		marked[k] = true
		if !slices.ContainsFunc(rows[i+1:n], func(o Range) bool {
			return o.Unread() && o.Origin == r.Origin && o.Vendor == r.Vendor && o.Product == r.Product
		}) {
			rows = append(rows, Range{CVE: r.CVE, Origin: r.Origin, Part: r.Part, Vendor: r.Vendor, Product: r.Product, CPE: r.CPE,
				VersionType: UnreadNotation, DefaultStatus: DefaultUnknown})
		}
	}
	return rows
}

// LostNotation is the version_type of a generic CVE record row of a product an entry of which the reader could not keep (markLost).
const LostNotation = "record-lost"

// DescribedNotation is the version_type of a generic CVE record row read from the CNA's "X lessThan X" (degenerateRead): the versions
// before X, the CNA's word in its description rather than in the fields. matchRows passes it over beside NVD's rows. describedLost is
// such a row of a lost product (markLost): both Described and Lost.
const (
	DescribedNotation = "record-described"
	describedLost     = "record-described-lost"
)

// genericMarks are the version_type words of the reader's own generic rows: a record's versionType of one of them is no type.
var genericMarks = map[string]bool{LostNotation: true, DescribedNotation: true, describedLost: true}

// markLost marks the generic record rows of the lost products, or every one when all is true (recordRanges): each only ever says
// "affected" (Range.Lost). The row's own version type gives way to the mark (a described row stays described); its bounds, systems and
// defaultStatus stay.
func markLost(rows []Range, lost map[ProductKey]bool, all bool) []Range {
	if len(lost) == 0 && !all {
		return rows
	}
	for i, r := range rows {
		if r.Origin != OriginNVD && r.Generic() && (all || lost[lostKey(r.Vendor, r.Product)]) {
			rows[i].VersionType = LostNotation
			if r.Described() {
				rows[i].VersionType = describedLost
			}
		}
	}
	return rows
}

// statedOfLost drops the ranges stated unaffected (UnaffectedNotation) that the generic comparison reads (a product without a version
// scheme, a range for every device: Range.UnaffectedRow) of a product that is lost (an entry of it the reader could not keep, lost by
// key or every product of the record) or whose container holds an entry naming a product the reader cannot tell (lostIn): an affected
// statement the rows do not carry may name a version inside such a range, and the generic comparison would read the range alone. A
// scheme's product keeps them beside its unread row (markUnread, statedRows); a range limited to some models is never read so.
func statedOfLost(rows []Range, lost map[ProductKey]bool, all bool, lostIn map[string]bool) []Range {
	if len(lost) == 0 && !all && len(lostIn) == 0 {
		return rows
	}
	return slices.DeleteFunc(rows, func(r Range) bool {
		return r.Unaffected() && !SchemeProduct(r) && len(r.Platforms) == 0 && (all || lostIn[r.Origin] || lost[lostKey(r.Vendor, r.Product)])
	})
}

// maxAssigner bounds the stored assigner (feeds_cve.assigner): a CNA's short name is a word, never longer.
const maxAssigner = 64

// clipAssigner is the assigner as feeds_cve stores it: at most maxAssigner bytes.
func clipAssigner(s string) string {
	if len(s) > maxAssigner {
		return s[:maxAssigner]
	}
	return s
}

// ownCNA says the record's assigner is the vendor of the entry: assignerShortName and vendor name the same company once company words
// are dropped ("fortinet" and "Fortinet", "openssl" and "OpenSSL"), the assigner goes by the name of a product of the catalogue
// that only that vendor ships ("chrome" for Google: catalogueProductVendors, from the catalogue's own names), or it signs with a short
// name no rule leads to the vendor's ("TV" for TeamViewer: cnaVendors). Only then does the entry's defaultStatus "unaffected" say anything about the versions it does not list: the vendor knows every release
// it shipped, while a third-party CNA (VulnCheck, a bug bounty platform, a national CERT) lists the releases it tested, and its
// "unaffected" for the rest is no evidence (CVE JSON 5 leaves the trust in defaultStatus to the reader; versions.md). An entry that
// names no vendor ("n/a", empty) does not say whose product it is, so it is never the assigner's own. Such an entry is read with
// defaultStatus unknown: its listed versions still say "affected", a version it does not list stays a question.
// The CVE Program's CNA list (cnalist.go) also makes the assigner the vendor's own CNA when the list types it as a vendor and one form
// of its organization name is the vendor's ("zz" of "Zenith Widgets, Inc."): org is that organization name, "" while the box
// holds no list recent enough or the list does not hold the assigner as a possible vendor; then the rules above stand alone.
func ownCNA(assigner, vendor, org string) bool {
	return ownCNAIn(catalogueProductVendors(), assigner, vendor, org)
}

// ownCNAIn is ownCNA with the vendors of each product name (productVendors).
func ownCNAIn(names map[string][]string, assigner, vendor, org string) bool {
	v := productid.NormVendor(vendor)
	if noVendor[v] {
		return false
	}
	a := productid.NormVendor(assigner)
	if a == "" {
		return false
	}
	if a == v || cnaVendorNames()[strings.ToLower(strings.TrimSpace(assigner))][v] {
		return true
	}
	if vs := names[productid.Norm(assigner)]; len(vs) == 1 && vs[0] == v { // a name two vendors' products share says nothing
		return true
	}
	return orgNamesVendor(org, vendor)
}

// cnaVendors are the vendors of the CNAs that sign with a name of another form: an abbreviation ("TV"), the group's or the foundation's name, a
// project's own. Each has written of these vendors' products in the CVE list, nearly all its records or all.
var cnaVendors = map[string][]string{
	"3DS": {"Dassault Systèmes"}, "Absolute": {"Absolute Security"}, "AMZN": {"AWS", "Amazon", "Amazon Web Services", "FreeRTOS", "OpenSearch"},
	"ASUSTOR1": {"ASUSTOR"}, "B.Braun": {"B. Braun Melsungen AG"}, "Canon_EMEA": {"NT-ware", "I.R.I.S S.A."}, "Document Fdn.": {"The Document Foundation"},
	"DSF": {"djangoproject"}, "EDB": {"EnterpriseDB"}, "ESET": {"ESET, spol. s r.o."}, "facebook": {"Meta"}, "FERMAX": {"Fermax Electronica S.A.U."},
	"GandC": {"Xpdf"}, "glibc": {"The GNU C Library"}, "Go": {"Go standard library", "Go toolchain"}, "google_android": {"Google"},
	"Google_Devices": {"Google"}, "HITVAN": {"Hitachi Vantara"}, "HW": {"Hallo Welt! GmbH"}, "Kaspersky": {"Kaspersky Lab"},
	"libreswan": {"The Libreswan Project"}, "Linaro": {"TrustedFirmware"}, "Meta": {"Facebook", "Meta Platforms, Inc"}, "NEC": {"NEC Platforms, Ltd."},
	"NetDEF": {"FRRouting"}, "OAI": {"OpenAI"}, "openGauss": {"openGauss-server"}, "openjs": {"nodejs", "fastify", "undici"},
	"OX":     {"PowerDNS", "Open-Xchange GmbH"},
	"Payara": {"Azul Payara", "Payara Platform"}, "POSIT": {"Posit Software, PBC"}, "postiz": {"GitroomHQ"}, "rami.io": {"pretix"},
	"rt-labs": {"RT-Labs AB"}, "samsung.tv_appliance": {"Samsung Open Source", "Samsung Opensource", "Samsung Electronics"}, "SN": {"ServiceNow"},
	"Supermicro": {"SMCI"}, "symantec": {"Broadcom"}, "Tcpdump": {"The Tcpdump Group"}, "TQtC": {"Qt"}, "TV": {"TeamViewer"},
	"vmware": {"Spring", "Cloud Foundry", "Cloud Foundry Foundation"}, "YokogawaGroup": {"Yokogawa Electric Corporation"},
	"zephyr": {"zephyrproject", "zephyrproject-rtos"},
}

// cnaVendorNames is cnaVendors by a CNA's short name in lower case and a vendor's name as rows keep it.
var cnaVendorNames = sync.OnceValue(func() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for cna, vendors := range cnaVendors {
		names := map[string]bool{}
		for _, v := range vendors {
			names[productid.NormVendor(v)] = true
		}
		out[strings.ToLower(cna)] = names
	}
	return out
})

// trustRow applies, as a stored row is read, what the record's CNA is worth for it: VendorCNA says the assigner is the row's vendor
// (ownCNA, with org the CNA's organization from a recent CNA list), and a CNA row's defaultStatus "unaffected" from any other CNA is
// read as unknown: what a third party did not list, it did not test. That holds for every row the generic comparison reads and for a
// model-limited row (a third party lists the hardware it tested); the rows kept in a vendor's notation keep the record's word, as
// recordRanges stored them before. Every reader of stored ranges goes through it (readRanges, rangesComplete, RecordStamps, readChunkRanges), so a
// CNA list that arrives or changes later changes what is read without reading the records again.
func trustRow(r *Range, assigner, org string) {
	r.VendorCNA = r.Origin != OriginADP && ownCNA(assigner, r.Vendor, org)
	if r.Origin == OriginCNA && r.DefaultStatus == DefaultUnaffected && !r.VendorCNA && (r.Generic() || r.ModelLimited()) {
		r.DefaultStatus = DefaultUnknown
	}
}

// catalogueProductVendors is productVendors of the product catalogue built into the box.
var catalogueProductVendors = sync.OnceValue(func() map[string][]string { return productVendors(productid.Products()) })

// productVendors is, per product name (a product's own name and the product of each of its CPE names, productid.Norm), the vendors
// (productid.NormVendor) whose products go by it.
func productVendors(ps []productid.Product) map[string][]string {
	out := map[string][]string{}
	add := func(name, vendor string) {
		n, v := productid.Norm(name), productid.NormVendor(vendor)
		if n == "" || v == "" || slices.Contains(out[n], v) {
			return
		}
		out[n] = append(out[n], v)
	}
	for _, p := range ps {
		add(p.Product, p.Vendor)
		for _, c := range p.CPEs {
			add(c.Product, c.Vendor)
		}
	}
	return out
}

// recordMaxStatedProduct and recordMaxStated bound the rows kept as the vendor states them, per product and per record (415 is the
// most one product of the count sample has: Cisco's list of every affected ASA release). A product over either is kept in no form and
// counted (CVERecord.StatedDropped): a hostile record of many hotfix changes cannot make thousands of rows.
const (
	recordMaxStatedProduct = 500
	recordMaxStated        = 2000
)

// VendorNotation is the prefix of the version_type of a row kept as the vendor states it (display-only for the generic comparison).
const VendorNotation = "vendor:"

// UnaffectedNotation is the version_type of a row that states versions the vendor says are NOT affected ("unaffected" from 0 before
// 24.4R1: Juniper's statement that releases before 24.4 do not have the flaw; unaffectedRows). Kept in the vendor's notation, so no
// reader of affected ranges reads it (Range.Generic, RangeScheme); StatementScheme reads it for a product's version scheme.
const UnaffectedNotation = VendorNotation + "unaffected"

// Lost says the row is a CVE record row of a product an entry of which the reader could not keep (markLost): it only ever says
// "affected", for a version it states.
func (r Range) Lost() bool { return r.VersionType == LostNotation || r.VersionType == describedLost }

// Described says the row was read from the CNA's "X lessThan X" (DescribedNotation), lost or not.
func (r Range) Described() bool {
	return r.VersionType == DescribedNotation || r.VersionType == describedLost
}

// StatesUnlisted says a record row states what a version its product's list does not name is (defaultStatus affected or unaffected),
// so the list may be complete (recordComplete). Never for a lost row, nor for a third party's row that calls every version on one
// system affected: that says nothing of another system.
func (r Range) StatesUnlisted() bool {
	switch {
	case r.Lost():
		return false
	case r.DefaultStatus == DefaultUnaffected:
		return true
	case r.DefaultStatus == DefaultAffected:
		return r.VendorCNA || recordSystem(r) == ""
	}
	return false
}

// UnreadNotation is the version_type of the row that marks a product's rows kept in its vendor's notation as not the record's whole list:
// statedRows left out an affected entry or version of it (Range.Unread). The row states no version.
const UnreadNotation = VendorNotation + "unread"

// Unread says the row marks its product's vendor rows as not the record's whole list (UnreadNotation): an affected version of it was
// left out, so nothing may read the unlisted versions as unaffected.
func (r Range) Unread() bool { return r.VersionType == UnreadNotation }

// Unaffected says the row states versions the vendor says are not affected (UnaffectedNotation), not affected ones.
func (r Range) Unaffected() bool { return r.VersionType == UnaffectedNotation }

// ModelLimited says the row is a CVE record's affected range that holds only on the devices its platforms name (Juniper's "EX4000-48T",
// "EX Series"): Vedette does not know a device's model for certain, so the row can only tell that versions outside it are not
// affected, never that a version inside it is (StatementScheme). NVD's rows keep their own platforms (running-on CPEs).
func (r Range) ModelLimited() bool {
	return r.Origin != OriginNVD && len(r.Platforms) > 0 && !r.Unaffected()
}

// genericRowSQL is the rows of feeds_cve_range (alias r) the generic comparison reads: NVD's and the record rows it can order.
const genericRowSQL = `r.version_type NOT LIKE 'vendor:%'`

// Generic says the generic comparison reads the row: an NVD row, or a record row it can order (not one kept as the vendor states it).
func (r Range) Generic() bool { return !strings.HasPrefix(r.VersionType, VendorNotation) }

// statedRows keeps the versions of a product's entries as the vendor states them, for a product the generic rules refuse: an affected
// version or range with its bounds as written (lessThan: the end excluded; the fixed release when the record says the versions from
// there are unaffected, by a change at the end or by defaultStatus), a range with changes split into its affected stretches (each
// ending at the change to unaffected, its fix), and for an entry whose unlisted versions are affected, one range per unaffected
// version the entry lists (the fixed release of a branch: "6.1.149" of the kernel), from the version it names as affected when it
// names one. Left out: git commits (no device reports one), an entry limited to some operating systems or models (the row could not
// say which), a bound that is not printable ASCII, holds quotes, a backslash or a semicolon, or is longer than the column.
// At most limit rows: ok is false past it (the work stops there too). partial says an affected entry or version that names releases was
// left out (or a change of a range could not be read): the rows are then not the vendor's whole list. A git commit names no release a
// device reports, and a record that gives commits gives its releases in another entry (the kernel's semver entry): not partial.
func statedRows(entries []cnaAffected, limit int, models bool) (out []Range, partial, ok bool) {
	type key struct{ si, ei, ee, fixed, typ, def, plats string }
	seen := map[key]bool{}
	var plats []string // the models the entry being read is limited to (ModelLimited), nil for every device
	add := func(r Range) {
		r.Platforms = plats
		k := key{r.StartIncl, r.EndIncl, r.EndExcl, r.Fixed, r.VersionType, r.DefaultStatus, strings.Join(plats, "\x00")}
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	for _, a := range entries {
		if len(out) > limit {
			return nil, false, false
		}
		var limited bool
		plats, limited = entryModels(a.Platforms)
		if limited && plats == nil && models && len(a.Versions) <= recordMaxVersions {
			plats = splitModels(a.Platforms) // a list too long for one name, ended by ";" or joined with "and": its model names
		}
		if len(a.Versions) > recordMaxVersions || limited && (!models || plats == nil) {
			// left out: any affected or unknown version that names releases, or every release on those models (defaultStatus affected)
			partial = partial || len(a.Versions) > recordMaxVersions || cnaDefault(a.DefaultStatus) == DefaultAffected ||
				slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
					return !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") && !strings.EqualFold(strings.TrimSpace(v.VersionType), "git")
				})
			continue
		}
		def := cnaDefault(a.DefaultStatus)
		if def == DefaultAffected {
			for _, r := range exceptRows(a) {
				add(r)
			}
			continue
		}
		for _, v := range a.Versions {
			vt := strings.ToLower(strings.TrimSpace(v.VersionType))
			if !affectedVersion(v) {
				// a version of neither status the reader reads ("unknown") may be affected, as entryRows reads it (a git commit names no
				// release): the list is not the vendor's whole word
				partial = partial || vt != "git" && !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected")
				continue
			}
			if vt == "git" { // commits name no release: the record's releases are its entries that name them (the kernel's semver entry)
				continue
			}
			if v.LessThan != nil && v.LessThanOrEqual != nil {
				partial = true
				continue
			}
			typ := vendorType(vt)
			start, ok := vendorBound(v.Version)
			if !ok {
				partial = true
				continue
			}
			if v.LessThan == nil && v.LessThanOrEqual == nil {
				switch w := strings.ToLower(start); {
				case everyVersion[w]:
					add(Range{VersionType: typ, DefaultStatus: def})
				case start != "" && !saysNothing[w]:
					add(Range{StartIncl: start, EndIncl: start, VersionType: typ, DefaultStatus: def})
				default: // an affected version that names none ("unspecified", "n/a", "0", ""): left out
					partial = true
				}
				continue
			}
			if saysNothing[strings.ToLower(start)] || everyVersion[strings.ToLower(start)] {
				start = ""
			}
			if v.LessThanOrEqual != nil {
				end, ok := vendorBound(*v.LessThanOrEqual)
				if !ok {
					partial = true
					continue
				}
				if end == "*" {
					end = ""
				}
				add(Range{StartIncl: start, EndIncl: end, VersionType: typ, DefaultStatus: def})
				continue
			}
			end, ok := vendorBound(*v.LessThan)
			if !ok {
				partial = true
				continue
			}
			if end == "*" {
				end = ""
			}
			if fixes, ok := branchFixes(end); ok && len(v.Changes) == 0 { // Juniper's "22.3R2-S2, 22.3R3-S1": one fix per branch
				for i, f := range fixes {
					from := start
					if i > 0 {
						if from = branchStartAfter(fixes[i-1], f); from == "" {
							continue // a plain release ("22.4R3") that is the next branch starts it fixed: nothing of it is affected
						}
					}
					r := Range{StartIncl: from, EndExcl: f, VersionType: typ, DefaultStatus: def}
					if def == DefaultUnaffected {
						r.Fixed = f
					}
					add(r)
				}
				continue
			}
			// the stretches of the range: affected from its start, unaffected from a change, affected again from the next one
			from, affected := start, true
			for _, c := range v.Changes {
				if len(out) > limit {
					return nil, false, false
				}
				at, ok := vendorBound(c.At)
				if !ok || at == "" {
					partial = true
					break
				}
				switch st := strings.ToLower(strings.TrimSpace(c.Status)); {
				case st == "unaffected" && affected:
					add(Range{StartIncl: from, EndExcl: at, Fixed: at, VersionType: typ, DefaultStatus: def})
					affected = false
				case st == "affected" && !affected:
					from, affected = at, true
				case st != "affected" && st != "unaffected": // a change to a status the reader does not read: what follows is not stated
					partial = true
				}
			}
			if !affected || from == end && end != "" {
				continue
			}
			r := Range{StartIncl: from, EndExcl: end, VersionType: typ, DefaultStatus: def}
			if end != "" && def == DefaultUnaffected {
				r.Fixed = end
			}
			for _, c := range v.Changes {
				if strings.TrimSpace(c.At) == end && strings.EqualFold(strings.TrimSpace(c.Status), "unaffected") {
					r.Fixed = end
				}
			}
			add(r)
		}
	}
	if len(out) > limit {
		return nil, false, false
	}
	return out, partial, true
}

// recordMaxModels and recordMaxModel bound the models an entry may be limited to and each model's name (a hostile record cannot make
// a row of thousands of names); an entry past either is kept in no form, as before models were kept.
const (
	recordMaxModels = 64
	recordMaxModel  = 100
)

// entryModels is the platforms an entry is limited to, as written (limited: one of them is not a processor word, anyPlatform), nil
// when it is not limited or when a name cannot be kept (not printable, quotes, too long, too many).
func entryModels(ps []string) (models []string, limited bool) {
	if anyPlatform(ps) {
		return nil, false
	}
	if len(ps) > recordMaxModels {
		return nil, true
	}
	for _, p := range ps {
		p = strings.Join(strings.Fields(p), " ")
		if p == "" || len(p) > recordMaxModel || !printableASCII(p) || strings.ContainsAny(p, "\"'`;\\") {
			return nil, true
		}
		models = append(models, p)
	}
	return models, true
}

// modelSplitRE separates the model names of a platform text: a comma, a semicolon, an ampersand, or the word "and" or "or" (an Oxford
// comma leaves the word in front of the last name: modelLeadRE strips it).
var modelSplitRE = regexp.MustCompile(`\s*(?:,|;|&|\s+(?:and|or)\s+)\s*`)

// modelLeadRE is a joiner left in front of a name by a list written "A, B, and C".
var modelLeadRE = regexp.MustCompile(`^(?:and|or)\s+`)

// modelToken is one word of a model name: letters and digits, with "-" or "/" inside ("EX2200/VC", "EX4300-48MP", "vSRX", "QFX5100").
// A name is a model only when each of its words either holds a digit, is "Series" or "System", or is a short product code in capitals
// ("SRX", "vMX"); any other word ("and", "with", "running", "when", "besides", "excl.", "all", "non-SRX") means the text says
// something about the models, not which ones: it is no list of models and is never kept as one.
var (
	modelWordRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[/-][A-Za-z0-9]+)*$`)
	modelCodeRE  = regexp.MustCompile(`^v?[A-Z]{2,6}$`)
	modelNoteRE  = regexp.MustCompile(`^\([A-Za-z0-9/ -]{1,12}\)$`)
	modelWordMax = 4
)

// modelName says m looks like a model name (modelToken): up to four words, the last one possibly a bracketed note ("EX8200/VC (XRE)").
func modelName(m string) bool {
	words := strings.Split(m, " ")
	if n := len(words); n > modelWordMax+1 {
		return false
	}
	for i, w := range words {
		switch {
		case i > 0 && i == len(words)-1 && modelNoteRE.MatchString(strings.Join(words[i:], " ")):
		case !modelWordRE.MatchString(w):
			return false
		case strings.ContainsAny(w, "0123456789") || w == "Series" || w == "System" || modelCodeRE.MatchString(w):
		default:
			return false
		}
	}
	return true
}

// recordMaxModelsText is the longest platform text splitModels reads (a record is untrusted data).
const recordMaxModelsText = 4000

// splitModels is the model names of a platform list entryModels could not keep whole (longer than a model name may be, ended by a
// semicolon, joined with "and" or "or" or "&"): each name on its own, once each, in order. nil when any text is longer than
// recordMaxModelsText or there are more texts than names may be kept, a name is no model (modelName), a name is longer than a name may
// be, or there are too many names: the entry is then left out as before. It stops at the first excess, so a hostile list costs no more
// than the cap. Names are never merged or guessed at ("SRX550m SRX650" stays one name).
func splitModels(ps []string) []string {
	if len(ps) > recordMaxModels {
		return nil
	}
	var out []string
	for _, p := range ps {
		if len(p) > recordMaxModelsText {
			return nil
		}
		for _, m := range modelSplitRE.Split(strings.Join(strings.Fields(p), " "), -1) {
			m = strings.TrimRight(strings.TrimSpace(modelLeadRE.ReplaceAllString(strings.TrimSpace(m), "")), ".")
			if m == "" {
				continue
			}
			if len(m) > recordMaxModel || !printableASCII(m) || !modelName(m) {
				return nil
			}
			if !slices.Contains(out, m) {
				out = append(out, m)
				if len(out) > recordMaxModels {
					return nil
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// listsRelease says an unaffected version of an entry names a release or a range of releases, not every version of the product.
func listsRelease(v cnaVersion) bool {
	word := func(s string) bool {
		w := strings.ToLower(strings.TrimSpace(s))
		return w == "" || w == "?" || saysNothing[w] || everyVersion[w]
	}
	if !word(v.Version) {
		return true
	}
	for _, bound := range []*string{v.LessThan, v.LessThanOrEqual} {
		if bound != nil && !word(*bound) {
			return true
		}
	}
	return false
}

// unaffectedRows keeps the version ranges an entry explicitly states as unaffected ("0" lessThan "24.4R1", "0" lessThan "6.19",
// "149.0.2" lessThanOrEqual "*"), for every product: the record's word that those versions do not have the flaw, read for a product's
// version scheme (StatementScheme) or by the generic comparison (Range.UnaffectedRow), each only from the vendor's own CNA. An entry
// limited to some models speaks for every device only when every entry of the product is limited to the same models (the record names
// no other device; its platforms are kept for display); none is kept when an entry of the product is kept in no form (too many
// versions, models that cannot be kept). Only an entry whose unlisted versions are not stated affected (an "affected except" entry
// complementEntry could not read keeps its unaffected versions as fixed releases, exceptRows; one it read states them here), and only
// a range: an unaffected version alone is a fixed release (read as such elsewhere), a list as the end says nothing a scheme reads, and
// a range with changes is left out. An end of "*" is no end; a wildcard of a line ("6.19.*", "115.*") ends before the next line ("6.20",
// "116"), as CVE JSON 5's arbitrarily large number at the star means; a range of every version ("0" lessThanOrEqual "*") starts at
// "0", and so does the row of an entry whose unlisted versions are unaffected that states no version of another status and names no
// release (listsRelease: no version of the product is affected: Palo Alto's "Cloud NGFW"). A start written as words that name no release (no digit: "all version prior to" lessThan "23.4R1") is read as no start, as "0"
// is: the range is every release before its end.
func unaffectedRows(entries []cnaAffected) []Range {
	var first []string
	sameModels := true // every entry of the product is limited to the same models (or none is limited)
	for i, a := range entries {
		plats, limited := entryModels(a.Platforms)
		if len(a.Versions) > recordMaxVersions || limited && plats == nil {
			return nil // an entry kept in no form may state affected the versions another entry states unaffected
		}
		if i == 0 {
			first = plats
		} else if !slices.Equal(first, plats) {
			sameModels = false
		}
	}
	var out []Range
	seen := map[[3]string]bool{}
	for _, a := range entries {
		def := cnaDefault(a.DefaultStatus)
		plats, _ := entryModels(a.Platforms)
		if def == DefaultAffected || plats != nil && !sameModels {
			// an entry limited to some models while another entry names other devices: its statement holds for its models only,
			// and Vedette does not know the device's model
			continue
		}
		if def == DefaultUnaffected && !slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
			return !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || listsRelease(v)
		}) {
			// unlisted versions unaffected, no version of another status (not even a commit) and no release named: no version of
			// the product is affected (Palo Alto's "Cloud NGFW", defaultStatus unaffected, "All" unaffected). An entry that lists
			// only single releases as unaffected names the releases the flaw is fixed in and marks the rest wrongly: nothing is
			// claimed of the product
			if k := [3]string{"0", "", ""}; !seen[k] {
				seen[k] = true
				out = append(out, Range{StartIncl: "0", VersionType: UnaffectedNotation, DefaultStatus: def, Platforms: plats})
			}
			continue
		}
		for _, v := range a.Versions {
			if !strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") || strings.EqualFold(strings.TrimSpace(v.VersionType), "git") ||
				len(v.Changes) > 0 || (v.LessThan == nil) == (v.LessThanOrEqual == nil) {
				continue
			}
			start, ok := vendorBound(v.Version)
			if !ok {
				continue
			}
			if w := strings.ToLower(start); saysNothing[w] || everyVersion[w] || !strings.ContainsAny(start, "0123456789") {
				start = "" // words that name no release ("all version prior to" lessThan "23.4R1"): from the first release, as "0"
			} else if line, ok := wildcardLine(start); ok {
				start = line // "8.2.*": the line's first release on
			}
			bound, incl := v.LessThan, false
			if bound == nil {
				bound, incl = v.LessThanOrEqual, true
			}
			end, ok := vendorBound(*bound)
			if !ok || end == "" || strings.Contains(end, ",") {
				continue
			}
			if line, ok := endLine(end); ok { // the whole line: before the next one
				end, incl = line, false
			} else if end != "*" && strings.Contains(end, "*") {
				continue
			}
			r := Range{StartIncl: start, VersionType: UnaffectedNotation, DefaultStatus: def, Platforms: plats}
			switch {
			case end == "*" && start == "":
				r.StartIncl = "0" // every version: a bound, so the row states versions (recordBounded)
			case end == "*":
			case incl:
				r.EndIncl = end
			default:
				r.EndExcl = end
			}
			if k := [3]string{start, r.EndIncl, r.EndExcl}; !seen[k] {
				seen[k] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// junosFixRe is one fixed release of a Junos branch as Juniper's records list them after lessThan: release, R number, an optional
// service release and respin ("22.3R2-S2", "25.2R2", "21.4R3-S5.4").
var junosFixRe = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2})R([0-9]{1,3})(?:-S([0-9]{1,3}))?(?:\.[0-9]{1,3})?$`)

// branchFixes reads a lessThan that lists the fixed release of each maintenance branch of one release ("22.3R2-S2, 22.3R3-S1",
// "25.2R1-S2, 25.2R2"): Juniper writes "22.3 versions before 22.3R2-S2, 22.3R3-S1" for a flaw fixed in 22.3R2-S2 on the R2 branch and in
// 22.3R3-S1 on the R3 branch, so 22.3R2-S3 is fixed and 22.3R3 is not. ok is false unless every item is such a release of one
// release, in rising branch order: anything else stays as written (a scheme cannot read it, so it decides nothing).
func branchFixes(end string) ([]string, bool) {
	if !strings.Contains(end, ",") {
		return nil, false
	}
	items := strings.Split(end, ",")
	line, lastR := "", -1
	for i, it := range items {
		it = strings.TrimSpace(it)
		m := junosFixRe.FindStringSubmatch(strings.ToUpper(it))
		if m == nil || i > 0 && m[1] != line {
			return nil, false
		}
		r, _ := strconv.Atoi(m[2])
		if r <= lastR {
			return nil, false
		}
		line, lastR, items[i] = m[1], r, it
	}
	return items, len(items) > 1
}

// branchStartAfter is where the row of fix f starts, after the row of the fix before it (prev): the release after the branch prev closes
// ("18.4R2" for "18.4R3-S2" after "18.4R1-S7"), so a branch between two fixes stays affected (its fix is not listed). "" when f is a plain
// release that is that next branch itself ("22.4R3" after "22.4R2-S1"): nothing of it is affected. Both are releases of branchFixes.
func branchStartAfter(prev, f string) string {
	p, n := junosFixRe.FindStringSubmatch(strings.ToUpper(prev)), junosFixRe.FindStringSubmatch(strings.ToUpper(f))
	if p == nil || n == nil {
		return ""
	}
	pr, _ := strconv.Atoi(p[2])
	r, _ := strconv.Atoi(n[2])
	if n[3] == "" && pr+1 == r {
		return ""
	}
	return n[1] + "R" + strconv.Itoa(pr+1)
}

// exceptRows reads an entry whose unlisted versions are affected (defaultStatus affected): each unaffected version it lists, alone or
// up to a wildcard of its own branch ("6.1.149" lessThanOrEqual "6.1.*"), or with "and later", is a fixed release; the one version it
// lists as affected, when it lists one, is where the flaw starts. An unaffected range below a version ("0" lessThan "6.0") only says
// where the flaw starts.
func exceptRows(a cnaAffected) []Range {
	var intro, fixes []string
	fixed := map[string]bool{}
	for _, v := range a.Versions {
		ver, ok := vendorBound(v.Version)
		if !ok || ver == "" || saysNothing[strings.ToLower(ver)] || strings.EqualFold(strings.TrimSpace(v.VersionType), "git") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(v.Status)) {
		case "affected":
			if v.LessThan == nil && v.LessThanOrEqual == nil && !everyVersion[strings.ToLower(ver)] {
				intro = append(intro, ver)
			}
		case "unaffected":
			if v.LessThan != nil {
				continue
			}
			if v.LessThanOrEqual != nil {
				end := strings.TrimSpace(*v.LessThanOrEqual)
				if end != "*" && !strings.HasSuffix(end, ".*") {
					continue
				}
			}
			ver = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(ver, " and later"), " or later"))
			if ver != "" && !fixed[ver] {
				fixed[ver] = true
				fixes = append(fixes, ver)
			}
		}
	}
	start := ""
	if len(intro) == 1 {
		start = intro[0]
	}
	typ := vendorType("")
	for _, v := range a.Versions {
		if w := strings.ToLower(strings.TrimSpace(v.VersionType)); w != "" && w != "git" && w != "original_commit_for_fix" {
			typ = vendorType(w)
			break
		}
	}
	var out []Range
	for _, f := range fixes {
		out = append(out, Range{StartIncl: start, EndExcl: f, Fixed: f, VersionType: typ, DefaultStatus: DefaultAffected})
	}
	if len(out) == 0 && start != "" {
		out = append(out, Range{StartIncl: start, VersionType: typ, DefaultStatus: DefaultAffected})
	}
	return out
}

// markWords are the version_type words of the reader's own rows (UnaffectedNotation, UnreadNotation, RecordTextType): a record's
// versionType of one of them is read as "text", so an affected range never reads as one of those marks.
var markWords = map[string]bool{
	strings.TrimPrefix(UnaffectedNotation, VendorNotation): true,
	strings.TrimPrefix(UnreadNotation, VendorNotation):     true,
	strings.TrimPrefix(RecordTextType, VendorNotation):     true,
}

// vendorType is the version_type of a row kept as the vendor states it: VendorNotation and the entry's versionType ("vendor:custom"),
// "vendor:text" when it gives none (or one that is not a word).
func vendorType(vt string) string {
	w := recordWord(vt)
	if w == "" || markWords[w] { // a record's versionType never names one of the reader's own marks
		w = "text"
	}
	return (VendorNotation + w)[:min(len(VendorNotation)+len(w), 40)]
}

// vendorBound is a version or bound as the vendor writes it, blanks collapsed ("" for none); ok is false for one the column cannot
// hold or that is not plain text.
func vendorBound(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > nvdMaxVersion || !printableASCII(s) || strings.ContainsAny(s, "\"'`;\\") {
		return "", false
	}
	return s, true
}

// sameSpan says two rows of one product state the same versions.
func sameSpan(a, b Range) bool {
	return a.StartIncl == b.StartIncl && a.StartExcl == b.StartExcl && a.EndIncl == b.EndIncl && a.EndExcl == b.EndExcl &&
		a.Fixed == b.Fixed && a.VersionType == b.VersionType
}

// entryIdentity is the product an affected entry names: its CPE's when it gives CPEs (all of one product), else its own names
// (RecordProductKey; fallback when its vendor is "n/a"). A Windows release Microsoft names in its own words is that release's NVD
// product ("Windows 11 Version 26H2": o:microsoft:windows_11_26h2, windowsRelease), so the Windows matcher reads it as it reads NVD's
// rows. An entry that names neither vendor nor product but a package of a collection is the package's project when the collection is
// its own repository (packageIdentity). ok is false when it names none Vedette can key.
func entryIdentity(a cnaAffected, fallback string) (part, vendor, product, cpe string, ok bool) {
	if len(a.Vendor) > recordMaxName || len(a.Product) > recordMaxName || len(a.CPEs) > recordMaxVersions {
		return "", "", "", "", false
	}
	if len(a.CPEs) > 0 {
		if n, one := cpeIdentity(a); one {
			return n[0], n[1], n[2], "cpe:2.3:" + n[0] + ":" + n[1] + ":" + n[2] + ":*:*:*:*:*:*:*:*", true
		}
		return "", "", "", "", false
	}
	v := a.Vendor
	if noVendor[productid.NormVendor(v)] && noVendor[productid.NormProduct(a.Product, "")] && strings.TrimSpace(a.PackageName) != "" {
		return packageIdentity(a) // a package of a collection, in place of a vendor and a product
	}
	if noVendor[productid.NormVendor(v)] {
		v = fallback
	}
	if p, ok := windowsRelease(v, a.Product); ok { // Microsoft's name of a Windows release: that release's NVD name
		return "o", "microsoft", p, "cpe:2.3:o:microsoft:" + p + ":*:*:*:*:*:*:*:*", true
	}
	k := RecordProductKey(v, a.Product)
	if noVendor[k.Vendor] || noVendor[k.Product] || len(k.Vendor) > recordMaxName || len(k.Product) > recordMaxName {
		return "", "", "", "", false
	}
	return "", k.Vendor, k.Product, "", true
}

// cpeName is a CPE vendor or product Vedette keeps as a name: printable, no wildcard, no escape, no blank.
func cpeName(s string) bool {
	return s != "" && len(s) <= recordMaxName && printableASCII(s) && !strings.ContainsAny(s, `*?\ :`)
}

// cnaSpan is one affected range of a product, as read ("" = no bound).
type cnaSpan struct {
	start, end string
	incl       bool
}

// entryRows converts the versions of one affected entry (recordGroup rules); ok false: they cannot be ranges without guessing.
// complete says whether the entry states the status of the versions it does not list. A version with a letter-release bound
// (letterBranch) is left out alone, not the entry: the entry is then not complete.
// reads is the product's version scheme reading a range (schemeReads; nil for a product without one): a letter-release branch it reads
// is not left out (the entry then stays as the vendor states it, which the scheme reads).
//
// An entry limited to operating systems (platforms ["Windows"]) gives each row once per system, the system kept in Platforms: the
// matcher reads it as the CPE's target_sw, as NVD writes a row for one system (recordSystems). Only for a product without a version
// scheme (reads nil): a scheme's product keeps its rule for limited entries (statedRows). An entry that names some releases or editions
// of a system ("Windows Server 2019", "Linux(R580)") speaks for the system's family, but not for its other releases: it is not complete
// (a version it does not list is not stated unaffected on the family).
func entryRows(a cnaAffected, reads func(start, end string, incl bool) bool) (rows []Range, left []cnaVersion, complete, ok bool) {
	systems, some, ok := recordSystems(a.Platforms, a.Vendor, a.Product)
	if !ok || len(systems) > 0 && reads != nil {
		return nil, nil, false, false // only some models, or systems of a scheme's product: the rows would name every device of the product
	}
	rows, left, complete, ok = entryVersions(a, reads)
	if !ok || len(systems) == 0 {
		return rows, left, complete, ok
	}
	complete = complete && !some
	out := make([]Range, 0, len(rows)*len(systems))
	for _, sys := range systems {
		for _, r := range rows {
			if len(r.Platforms) > 0 && r.Platforms[0] != sys { // the version names its own system
				continue
			}
			r.Platforms = []string{sys}
			out = append(out, r)
		}
	}
	return out, left, complete, true
}

// entryVersions is entryRows for every platform of the entry. left are its affected versions the rows do not carry, or carry in part.
func entryVersions(a cnaAffected, reads func(start, end string, incl bool) bool) (rows []Range, left []cnaVersion, complete, ok bool) {
	changes := 0 // an entry's status changes, all its versions together: the work on them grows with their number and the rows'
	for _, v := range a.Versions {
		changes += len(v.Changes)
	}
	if len(a.Versions) > recordMaxVersions || changes > recordMaxVersions {
		return nil, nil, false, false
	}
	if cnaDefault(a.DefaultStatus) == DefaultAffected { // versions not listed are affected
		for _, v := range a.Versions {
			if strings.EqualFold(strings.TrimSpace(v.Status), "unaffected") {
				return nil, nil, false, false // everything but these versions: not a list of ranges
			}
		}
		unknown := slices.ContainsFunc(a.Versions, func(v cnaVersion) bool { return strings.EqualFold(strings.TrimSpace(v.Status), "unknown") })
		return []Range{{}}, nil, !unknown, true // every version is affected
	}
	var spans []cnaSpan
	var fixed []string // the unaffected versions the entry lists
	unaffected := 0    // the entry's unaffected statements, of any form
	var lone []string  // its unaffected versions stated alone (no range)
	var stops []lineStop
	partial := false // a letter-release version was left out
	unknown := false // a version's status is unknown
	holed := false   // a range's changes left versions whose status the rows cannot say (changeRows): its rows only say "affected"
	lost := false    // an affected version was read in part, or left out
	leave := func(v cnaVersion) { left, lost = append(left, v), true }
	commits := false // an affected version names a git commit
	packaged := reads == nil && distributionPackage(a)
versions:
	for _, v := range a.Versions {
		switch strings.ToLower(strings.TrimSpace(v.Status)) {
		case "affected":
		case "unaffected":
			unaffected++
			start := withoutProduct(strings.TrimSpace(v.Version), a)
			if line, ok := wildcardLine(start); ok {
				start = line // "11.3.0.xxx" unaffected: that line, so a range around it is still seen as holed
			}
			if stop, ok := fixStop(a, v); ok && reads == nil {
				start, stops = stop.text, append(stops, stop)
			}
			if cnaVersionOK(start) && start != "0" {
				fixed = append(fixed, start)
				if v.LessThan == nil && v.LessThanOrEqual == nil {
					lone = append(lone, start)
				}
			}
			continue
		default: // "unknown" says nothing, so the entry does not state every version
			unknown = true
			continue
		}
		if packaged {
			leave(v)
			continue
		}
		if reads == nil && noRange(v) {
			continue
		}
		vt := strings.ToLower(strings.TrimSpace(v.VersionType))
		if vt == "git" && reads == nil {
			if !namesReleases(v) { // no device reports a commit
				commits = true
				continue
			}
			vt = ""
		}
		if vt == "git" || v.LessThan != nil && v.LessThanOrEqual != nil {
			if reads != nil {
				return nil, nil, false, false
			}
			leave(v)
			continue
		}
		noted, ok := recordNotation(a, v, reads) // a CNA's own notation inside the fields (cverecord_notation.go)
		if !ok {
			if reads != nil {
				return nil, nil, false, false
			}
			leave(v)
			continue
		}
		for _, n := range noted {
			start, end, incl, bounded := n.start, n.end, n.incl, n.bounded
			lost = lost || n.partly
			changedAtEnd := false
			var cuts []cnaChange // the changes before the end, read below (changesRead)
			for _, c := range v.Changes {
				at, st := withoutProduct(strings.TrimSpace(c.At), a), strings.ToLower(strings.TrimSpace(c.Status))
				if at == end && st == "unaffected" && !incl {
					changedAtEnd = true
					continue
				}
				if reads == nil && bounded && st == "unaffected" && cnaVersionOK(at) {
					if o, ok := cmpLead(at, end); incl && at == end {
						// "up to X" and "X is not affected": nothing is said of X itself
						incl, lost = false, true
						continue
					} else if !a.changesRead && ok && o > 0 && trainEndRE.MatchString(at) {
						continue // past the end the range says so already
					}
				}
				if !a.changesRead || reads != nil || !bounded || st != "affected" && st != "unaffected" { // holes it cannot say
					if reads != nil {
						return nil, nil, false, false
					}
					leave(v)
					continue versions
				}
				cuts = append(cuts, cnaChange{at: at, affected: st == "affected"})
			}
			r := Range{VersionType: recordWord(vt), wholeLine: n.line}
			if n.system != "" {
				r.Platforms = []string{n.system}
			}
			if genericMarks[r.VersionType] { // a record's versionType never names one of the reader's own marks
				r.VersionType = ""
			}
			if !bounded {
				switch w := strings.ToLower(start); {
				case saysNothing[w]:
					continue // "n/a", "unspecified": no version to compare
				case everyVersion[w]:
					rows = append(rows, r) // "all versions": every version, as the CNA says
					spans = append(spans, cnaSpan{})
					continue
				case !cnaVersionOK(start) || start == "0":
					if reads != nil {
						return nil, nil, false, false
					}
					leave(v)
					continue versions
				}
				r.StartIncl, r.EndIncl = start, start
				rows = append(rows, r)
				spans = append(spans, cnaSpan{start: start, end: start, incl: true})
				continue
			}
			switch {
			case end == "*": // "and every later version"
				end = ""
			case !cnaVersionOK(end) && (reads != nil || !boundOK(end)):
				if reads != nil {
					return nil, nil, false, false
				}
				leave(v)
				continue versions
			case incl:
				r.EndIncl = end
			default:
				r.EndExcl = end
				if changedAtEnd {
					r.Fixed = end
				}
			}
			if reads == nil && (zeros(start) || fromFirst(start)) { // "0.0.0", as "0" is; "-", "any"
				start = ""
			}
			switch strings.ToLower(start) {
			case "", "0", "*", "n/a", "unspecified": // "affected below the end"
				start = ""
			default:
				if !cnaVersionOK(start) {
					if reads != nil {
						return nil, nil, false, false
					}
					leave(v)
					continue versions
				}
				if n.startExcl {
					r.StartExcl = start
				} else {
					r.StartIncl = start
				}
			}
			if reads == nil && !incl && start == numbersOf(end) {
				if c, ok := cmpStaged(end, start); ok && c < 0 { // "2.5.0" before "2.5.0b4": the builds of 2.5.0 before that one
					start += versionscheme.FirstBuild
					r.StartIncl = start
				}
			}
			if start != "" && end != "" { // a reversed, empty or unordered range is a typo, not data
				c, ok := cmpStaged(start, end)
				if reads != nil {
					c, ok = cmpLead(start, end)
				}
				if ok && c == 0 && start != end && !n.startExcl && letterBranch(start, end) && (reads == nil || !reads(start, end, incl)) {
					partial, left = true, append(left, v) // one letter-release branch ("1.1.1" to "1.1.1zk"): this version is left out, not the entry
					continue
				}
				if !ok || c > 0 || c == 0 && (start != end || !incl || n.startExcl) { // equal numbers, other texts ("3.0.5-h2" to "3.0.5-h1"): no order to trust
					if c, ok := cmpLead(start, end); reads != nil || ok && c > 0 {
						// an end below its start is in another notation, as the entry's other ends may be ("14.1" to "12.35", "13.1" to "51.15": builds)
						return nil, nil, false, false
					}
					leave(v)
					continue versions
				}
			}
			if len(cuts) > 0 {
				got, above, hole, ok := changeRows(r, start, end, incl, cuts)
				if fixes, hot := hotfixLines(r, r.EndExcl, cuts); hot && !incl {
					got, above, hole, ok = fixes, nil, false, true
				}
				if !ok {
					leave(v)
					continue versions
				}
				if hole { // its rows say less than it does
					leave(v)
				}
				for _, y := range above { // a fix after a last affected version: read as an unaffected version alone (highestAbove)
					unaffected++
					fixed, lone = append(fixed, y), append(lone, y)
				}
				holed = holed || hole
				for _, g := range got {
					rows = append(rows, g)
					s, e := g.StartIncl, g.EndExcl
					if s == "" {
						s = g.StartExcl
					}
					if e == "" {
						e = g.EndIncl
					}
					spans = append(spans, cnaSpan{start: s, end: e, incl: g.EndIncl != ""})
				}
				continue
			}
			rows = append(rows, r)
			spans = append(spans, cnaSpan{start: start, end: end, incl: incl})
		}
	}
	if len(stops) > 0 {
		if rows, ok = closeRows(rows, stops); !ok {
			return nil, nil, false, false
		}
		spans = spans[:0]
		for i := range rows {
			spans = append(spans, readTo(rows, i))
		}
	}
	for _, f := range fixed { // an unaffected version inside an affected range: a backported fix the rows cannot say
		for _, sp := range spans {
			if within(f, sp) {
				return nil, nil, false, false
			}
		}
	}
	if len(lone) > 0 && unaffected == len(lone) && !partial && !holed && reads == nil {
		if y, ok := highestAbove(trainFixes(rows, lone), spans); ok {
			if i, ok := lineFixOf(y, spans); ok && rows[i].Fixed == "" && (rows[i].EndExcl == "" || rows[i].wholeLine) { // a row that ends at its fix names it
				rows[i].Fixed = y
			}
		}
	}
	if len(rows) == 0 && (lost || commits) {
		return nil, nil, false, false
	}
	if lost { // the rows are not the entry's whole word: each only ever says "affected"
		for i := range rows {
			rows[i].VersionType = LostNotation
		}
	}
	return rows, left, cnaDefault(a.DefaultStatus) == DefaultUnaffected && !partial && !unknown && !holed && !lost, true
}

// zeros says s is a release of zeros only ("0.0.0").
func zeros(s string) bool { return strings.Contains(s, "0") && strings.Trim(s, "0.") == "" }

// noRange says range v names neither where it starts nor where it ends ("unspecified" lessThanOrEqual "None").
func noRange(v cnaVersion) bool {
	none := func(s string) bool { s = strings.ToLower(strings.TrimSpace(s)); return saysNothing[s] && s != "0" }
	end := v.LessThan
	if end == nil {
		end = v.LessThanOrEqual
	}
	return end != nil && none(*end) && none(v.Version) && len(v.Changes) == 0
}

// commitsOnly says every version of entry a is a git commit: no word on any release.
func commitsOnly(a cnaAffected) bool {
	return len(a.Versions) > 0 && !slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
		return !strings.EqualFold(strings.TrimSpace(v.VersionType), "git") || namesReleases(v)
	})
}

// namesReleases says affected version v, typed as a git commit, names releases ("6.9.0" through "7.14.0").
func namesReleases(v cnaVersion) bool {
	dotted := false
	for _, s := range []*string{&v.Version, v.LessThan, v.LessThanOrEqual} {
		if s == nil {
			continue
		}
		switch t := strings.TrimSpace(*s); {
		case t == "" || t == "0" || t == "*":
		case !strings.Contains(t, ".") || !comparedVersion(t):
			return false
		default:
			dotted = true
		}
	}
	return dotted
}

// wordpressCNAs are the CNAs that write records of WordPress add-ons (by short name, lower case).
var wordpressCNAs = map[string]bool{"patchstack": true, "wpscan": true, "wordfence": true}

// wordpressEntry says the entry names a WordPress plugin or theme: its collection is WordPress's directory or an add-on marketplace,
// or the record's CNA writes records of WordPress add-ons and it is not WordPress itself. Such an entry names its product in words a device's
// software can share (an add-on called "Brave" beside the browser), so the reader keeps its changes as before: only a fix at a range's end.
func wordpressEntry(a cnaAffected, assigner string) bool {
	if nameKey(a.Product) == "wordpress" {
		return false
	}
	if wordpressCNAs[strings.ToLower(strings.TrimSpace(assigner))] {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(a.CollectionURL))
	if err != nil {
		return false
	}
	switch strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") {
	case "wordpress.org", "themeforest.net", "codecanyon.net":
		return true
	}
	return false
}

// cnaChange is one change of a version range's status (CVE JSON 5 changes[]): from at on, the versions are affected or not.
type cnaChange struct {
	at       string
	affected bool
}

// changeRows reads the changes of range r that are not the fix at its end (an entry the reader reads them for, changesRead: not a
// WordPress add-on's, whose words a device's software can share). start and end are the range's bounds as entryVersions reads them
// ("" for none), incl says end is the last affected version.
//
//   - Past the end ("0" lessThanOrEqual "6.5.5", a change at "6.5.6" to unaffected): the range is as written, and each change is
//     a fixed release above it (above), read as an unaffected version alone is (trainFixes, highestAbove, lineFixOf).
//   - Inside a range that ends where it is fixed: the stretches the changes alternate between, when every change to unaffected is
//     followed by one back to affected (HashiCorp's "1.19.25" unaffected, "1.20.0" affected): [from, change) with that change its fix.
//   - Inside, every change to unaffected (EEF's "2.1.3.4", "2.1.9.1", "2.2.1" in "1.3.7" to "*", GitHub's "3.19.18" in "3.19.0" to
//     "3.19.*"): the fix of each release line, as CNAs write it, where the schema's letter says every version from the first change on is
//     unaffected and leaves the other changes without a meaning. Each closes its line (fixedLines).
//   - Inside, any other way (a mix of both, or releases that name no line: Hitachi's "12-50-71"): only what every reading agrees on is
//     kept, the stretch before the first change (hole: the row only says "affected", Range.Lost); nothing is said of the versions from
//     it on.
//
// Every change must order strictly inside the range and after the one before it by its leading numbers (cmpLead, as entryVersions
// orders a range's bounds); ok is false otherwise (a hotfix build of the same release, "3.0.5-h2" beside "3.0.5", or a commit), and
// for a change to affected while the range is affected.
func changeRows(r Range, start, end string, incl bool, cuts []cnaChange) (rows []Range, above []string, hole, ok bool) {
	if incl {
		if end == "" {
			return nil, nil, false, false
		}
		for _, c := range cuts {
			if o, ok := cmpLead(c.at, end); c.affected || !ok || o <= 0 || !cnaVersionOK(c.at) {
				return nil, nil, false, false
			}
			above = append(above, c.at)
		}
		return []Range{r}, above, false, true
	}
	cuts = slices.DeleteFunc(slices.Clone(cuts), func(c cnaChange) bool { // past the end the range already says so: a fixed release above it
		o, ok := cmpLead(c.at, end)
		past := end != "" && !c.affected && ok && o > 0 && trainEndRE.MatchString(strings.TrimLeft(c.at, "vV"))
		if past {
			above = append(above, c.at)
		}
		return past
	})
	if len(cuts) == 0 {
		return []Range{r}, above, false, true
	}
	slices.SortStableFunc(cuts, func(x, y cnaChange) int {
		o, _ := cmpLead(x.at, y.at)
		return o
	})
	for i, c := range cuts {
		if !cnaVersionOK(c.at) {
			return nil, nil, false, false
		}
		if o, ok := cmpLead(cuts[max(i-1, 0)].at, c.at); i > 0 && (!ok || o >= 0) {
			return nil, nil, false, false // two changes the leading numbers do not order
		}
		if o, ok := cmpLead(c.at, start); start != "" && (!ok || o <= 0) {
			return nil, nil, false, false
		}
		if o, ok := cmpLead(c.at, end); end != "" && (!ok || o >= 0) {
			return nil, nil, false, false
		}
	}
	if got, ok := fixedLines(r, cuts); ok {
		return got, above, false, true
	}
	affected := true
	for _, c := range cuts {
		switch {
		case c.affected && affected:
			return nil, nil, false, false // affected again while affected: a word the reader does not read
		case !c.affected && !affected:
			hole = true // a second fix in a row: a fix per release line
		}
		affected = c.affected
	}
	hole = hole || !affected // a fix the range does not leave before its end
	first := r
	first.EndIncl, first.EndExcl, first.Fixed = "", cuts[0].at, cuts[0].at
	if hole {
		first.VersionType = LostNotation
		return []Range{first}, above, true, true
	}
	rows = append(rows, first)
	for i := 1; i < len(cuts); i += 2 { // cuts alternate: affected at i, unaffected at i+1, or the range's end
		next := r
		next.StartIncl, next.StartExcl = cuts[i].at, ""
		if i+1 < len(cuts) {
			next.EndIncl, next.EndExcl, next.Fixed = "", cuts[i+1].at, cuts[i+1].at
		}
		rows = append(rows, next)
	}
	return rows, above, false, true
}

// highestAbove is the highest of an entry's lone unaffected versions when every one of them is above the end of every affected row
// (a fixed release per train above the last affected release: "7.21.5" and "7.23.1" above 7.20.8; the fix of an older train apart,
// trainFixes); ok is false when one is not, or when two do not compare. Only the highest can be the fix of a line (lineFixOf): a release
// past it is past every fix the entry states.
func highestAbove(lone []string, spans []cnaSpan) (string, bool) {
	top := ""
	for _, y := range lone {
		for _, sp := range spans {
			if c, ok := cmpLead(y, sp.end); sp.end == "" || !ok || c <= 0 {
				return "", false
			}
		}
		if top == "" {
			top = y
		} else if c, ok := cmpLead(y, top); !ok {
			return "", false
		} else if c > 0 {
			top = y
		}
	}
	return top, top != ""
}

// lineFixOf says which affected row a lone unaffected version y of an entry fixes, read as OSV reads "fixed": the entry lists its
// affected versions from 0 up to a last one ("0 through 6.49.18", "7.0.0 through 7.11.2") and states only y unaffected ("7.24.0"),
// or y and lower fixed releases (highestAbove), above every one of them. y is then the fix of the release line the highest row ends on, when y is on that line (its first number):
// a version at or past y on that line is not affected (Range.LineFix, read by the matcher for a partial list only). A version between
// the last affected one and y, or on another line, is not stated either way. ok is false when y is not above every row's end (it would
// be a backport or a release of an earlier line), a row has no end, an end does not compare, or y is on another line.
func lineFixOf(y string, spans []cnaSpan) (top int, ok bool) {
	if len(spans) == 0 {
		return 0, false
	}
	for i, sp := range spans {
		if sp.end == "" {
			return 0, false
		}
		if c, ok := cmpLead(y, sp.end); !ok || c <= 0 {
			return 0, false
		}
		if c, ok := cmpLead(sp.end, spans[top].end); !ok {
			return 0, false
		} else if c > 0 {
			top = i
		}
	}
	x, okY := leadNums(y)
	z, okE := leadNums(spans[top].end)
	return top, okY && okE && len(x) > 0 && len(z) > 0 && x[0] == z[0]
}

// letterReleaseRE is a release in a letter notation: numbers, then up to two lower-case letters ("1.1.1", "1.1.1zk", "3.6a").
var letterReleaseRE = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}[a-z]{0,2}$`)

// letterBranch says whether a range's two bounds with the same numbers are releases of one letter-release branch (OpenSSL's
// "1.1.1" lessThan "1.1.1zk", beside the numeric 3.x ranges of the same entry). Only the letters order them (1.1.1 < 1.1.1k <
// 1.1.1za), which the generic comparison does not read: such a version is left out alone. Before, it made the record's whole product
// unusable, and the numeric ranges beside it were lost.
//
// A product whose version scheme reads such a range keeps the rule before it (schemeReads, entryRows).
func letterBranch(start, end string) bool {
	return letterReleaseRE.MatchString(start) && letterReleaseRE.MatchString(end) && (hasLetter(start) || hasLetter(end))
}

// saysNothing and everyVersion are the version words of an "affected" entry without a range that are not versions: no version to
// compare ("n/a"), or every version of the product ("all versions").
var (
	saysNothing  = map[string]bool{"n/a": true, "na": true, "none": true, "unspecified": true, "unknown": true, "-": true, "0": true, "see references": true}
	everyVersion = map[string]bool{"*": true, "all": true, "all versions": true, "any": true, "every version": true}
)

// fromFirst says the start of a range names no release ("unspecified", "-", "any"): the range starts at the first version.
func fromFirst(start string) bool {
	w := strings.ToLower(start)
	return w == "" || saysNothing[w] || everyVersion[w]
}

// archWords are the platforms that name a processor or say "all": they do not limit which devices run the product (the entries of
// each processor give the same versions). "unknown" says the vendor did not name one (Microsoft's older records): no limit either.
// An entry that names one rarer processor only ("POWER8", "RISC-V") may be a flaw of that processor's build alone: read for every
// device it widens the product's affected versions on purpose (a finding the device's own build may not have), never narrows them.
// Any other platform (an operating system, a model) limits it, and Vedette does not guess.
var archWords = map[string]bool{
	"x64-based systems": true, "arm64-based systems": true, "32-bit systems": true, "64-bit systems": true, "x86-based systems": true,
	"x64": true, "x86": true, "x86_64": true, "x86-64": true, "amd64": true, "arm": true, "arm64": true, "aarch64": true,
	"32 bit": true, "64 bit": true, "32-bit": true, "64-bit": true, "all": true, "all platforms": true, "default": true,
	"i386": true, "i686": true, "ia64": true, "armhf": true, "armv7": true, "mips": true, "mips32": true, "mips64": true, "mipsel": true,
	"mips32 big-endian": true, "mips32 little-endian": true, "power8": true, "power9": true, "power10": true, "powerpc": true,
	"ppc64": true, "ppc64le": true, "risc-v": true, "riscv64": true, "s390x": true, "sparc": true, "sparc64": true,
	"unknown": true,
}

// anyPlatform says the platforms of an entry do not limit it (none, or only archWords). Modules (a component of the product) never
// limit it: every installation of the product has them.
func anyPlatform(ps []string) bool {
	for _, p := range ps {
		if !archWords[platformWord(p)] {
			return false
		}
	}
	return true
}

// systemWords are the platforms of a CVE record entry that name an operating system, as NVD's target_sw writes it.
var systemWords = map[string]string{
	"windows": "windows", "microsoft windows": "windows",
	"macos": "macos", "mac os": "macos", "mac os x": "macos", "macosx": "macos", "os x": "macos",
	"linux":   "linux",
	"android": "android",
	"ios":     "iphone_os", "iphone os": "iphone_os", "ipados": "iphone_os",
}

// systemTargets are the target_sw words of systemWords.
var systemTargets = map[string]bool{"windows": true, "macos": true, "linux": true, "android": true, "iphone_os": true}

// platformWord is a platform as anyPlatform and recordSystems read it: its words joined by single blanks, in lower case.
func platformWord(p string) string { return strings.ToLower(strings.Join(strings.Fields(p), " ")) }

// recordSystems are the operating systems an entry's platforms limit it to, as target_sw words, sorted and once each; none when the
// platforms do not limit it (anyPlatform), or when one of them is "unknown" (the vendor does not know: any system, beside a system
// it names too). some says a platform names only some releases or editions of its system ("Windows Server 2019", "Linux(R580)",
// "Ubuntu 24.04 LTS"; systemFamilies) or a build of the product for it (".NET 8.0 runtime installed on Linux", with vendor and product
// the entry's own names): read as the system's family, it is not the vendor's word on the family's other releases. ok is false when
// a platform is neither a processor word nor an operating system (a model, "Unix", "XenServer, VMware vSphere, … Linux KVM", "All
// platforms except for Windows"): which devices it means is not known.
func recordSystems(ps []string, vendor, product string) (systems []string, some, ok bool) {
	add := func(sys string) {
		if !slices.Contains(systems, sys) {
			systems = append(systems, sys)
		}
	}
	unknown, other := false, false
	for _, p := range ps {
		w := platformWord(p)
		switch {
		case w == "unknown":
			unknown = true
			continue
		case archWords[w]:
			continue
		}
		if sys, known := systemWords[w]; known {
			add(sys)
			continue
		}
		// ASCII before lower case: a look-alike (the Kelvin sign) folds into an ASCII letter
		if !printableASCII(strings.Join(strings.Fields(p), " ")) {
			return nil, false, false
		}
		fams, known := systemFamilies(w, vendor+" "+product)
		if !known {
			if !certainlyNoSystem(w, product) {
				return nil, false, false
			}
			other = true
			continue
		}
		for _, sys := range fams {
			add(sys)
		}
		some = true
	}
	if unknown {
		return nil, false, true
	}
	if other && len(systems) == 0 {
		return nil, false, false // no system beside the words that are none
	}
	slices.Sort(systems)
	return systems, some || other, true
}

// familyWords are the words of a platform that name an operating system's family, as target_sw words (systemWords): the system's
// own name or a distribution's. "Cisco IOS" and "Chrome OS" are not read: "cisco" and "chrome" are in neither list.
var familyWords = map[string]string{
	"windows": "windows",
	"linux":   "linux", "ubuntu": "linux", "debian": "linux", "raspbian": "linux", "rhel": "linux", "centos": "linux", "rocky": "linux",
	"almalinux": "linux", "fedora": "linux", "suse": "linux", "opensuse": "linux", "sles": "linux", "openeuler": "linux",
	"macos": "macos", "mac": "macos", "macosx": "macos",
	"android": "android",
	"ios":     "iphone_os", "ipados": "iphone_os", "iphone": "iphone_os",
}

// releaseWords are the other words a platform that names some releases or editions of a family may hold, beside numbers and
// punctuation: a release ("version 1809", "26h1", "8.1"), an edition ("server", "rt", "LTS", "(server core installation)"), a processor
// ("for x64-based systems", "power 64 le"), a branch of a driver for the family ("(R580)", "(vGPU 20)", "(cloud gaming)"), or a maker's
// name of its build ("Red Hat Enterprise Linux KVM", "Azure Linux", "Jetson Linux", "Cumulus Linux", "GNU/Linux"). A word outside both
// lists ("XenServer", "vSphere", "Local", "subsystem") makes the platform one recordSystems does not read.
var releaseWords = map[string]bool{
	"version": true, "for": true, "based": true, "systems": true, "system": true, "bit": true, "server": true, "core": true,
	"installation": true, "service": true, "pack": true, "sp": true, "edition": true, "r": true, "rt": true, "h": true, "x": true,
	"arm": true, "amd": true, "aarch": true, "power": true, "be": true, "le": true, "big": true, "little": true, "endian": true,
	"lts": true, "ltsc": true, "ltsb": true, "pro": true, "home": true, "education": true, "datacenter": true, "standard": true,
	"vgpu": true, "cloud": true, "gaming": true, "kvm": true, "enterprise": true, "red": true, "hat": true, "microsoft": true,
	"azure": true, "jetson": true, "cumulus": true, "gnu": true, "os": true,
}

// negationWords say a platform is about other systems than it names, or a part of one ("All platforms except for Windows", "Not for
// Linux", "Windows Subsystem for Linux"): such a platform is never read as the system it names.
var negationWords = map[string]bool{
	"not": true, "no": true, "non": true, "except": true, "excluding": true, "exclude": true, "without": true, "but": true,
	"other": true, "than": true, "unaffected": true, "never": true, "only": true, "subsystem": true,
}

// hostWords are the words of the runtime a product is a component of that a build for one system names beside the product's own
// (Microsoft's ".NET 8.0 runtime installed on Linux" for the package System.Security.Cryptography.Xml).
var hostWords = map[string]bool{"net": true, "runtime": true, "sdk": true}

var (
	// platformText is the characters a platform systemFamilies reads may hold (lower case): letters, digits and the marks of releases.
	platformText = regexp.MustCompile(`^[a-z0-9 .,()/_+-]{1,100}$`)
	// letterRun is one word of a platform: a run of letters ("x64-based" holds "x" and "based").
	letterRun = regexp.MustCompile(`[a-z]+`)
	// buildFor is a build of a product for one system: "<product> for <system>", "<product> installed on <system>".
	buildFor = regexp.MustCompile(`^(.+) (?:for|installed on|running on) (windows|linux|macos|mac os|mac os x|os x|android|ios|ipados)$`)
)

// systemFamilies reads a platform w (lower case, single spaces) that names some releases or editions of operating systems, or a build
// of the product for one: the families, as target_sw words. names is the entry's vendor and product: the words a build for one system
// may name before "for", "installed on" or "running on" ("Microsoft Teams for Android"), beside numbers, marks and hostWords. ok is
// false for any other platform, for one with a word of negationWords, and for one longer than 100 bytes or with another character
// than platformText's.
func systemFamilies(w, names string) (fams []string, ok bool) {
	if !platformText.MatchString(w) || slices.ContainsFunc(letterRun.FindAllString(w, -1), func(t string) bool { return negationWords[t] }) {
		return nil, false
	}
	if m := buildFor.FindStringSubmatch(w); m != nil {
		own := letterRun.FindAllString(strings.ToLower(names), -1)
		for _, t := range letterRun.FindAllString(m[1], -1) {
			// the product's own words, never a system's ("Windows Terminal for Linux" names two systems)
			if familyWords[t] != "" || !slices.Contains(own, t) && !hostWords[t] {
				return nil, false
			}
		}
		return []string{systemWords[m[2]]}, true
	}
	for _, t := range letterRun.FindAllString(w, -1) {
		if f := familyWords[t]; f != "" {
			if !slices.Contains(fams, f) {
				fams = append(fams, f)
			}
			continue
		}
		if !releaseWords[t] {
			return nil, false
		}
	}
	return fams, len(fams) > 0
}

// recordSystem is the operating system a record row is limited to (one of recordSystems' words), "" for an NVD row, a row of every
// system or one limited to models.
func recordSystem(r Range) string {
	if r.Origin == OriginNVD || len(r.Platforms) != 1 || !systemTargets[r.Platforms[0]] {
		return ""
	}
	return r.Platforms[0]
}

// The defaultStatus words of an affected entry, as feeds_cve_range.default_status keeps them (NVD's rows: "").
const (
	DefaultAffected   = "affected"   // versions the entry does not list are affected
	DefaultUnaffected = "unaffected" // versions the entry does not list are not affected
	DefaultUnknown    = "unknown"    // the entry does not say (absent, or another word)
)

// cnaDefault is a defaultStatus as stored.
func cnaDefault(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case DefaultAffected:
		return DefaultAffected
	case DefaultUnaffected:
		return DefaultUnaffected
	}
	return DefaultUnknown
}

// within says whether version v may lie in sp; a comparison it cannot make (the leading numbers are equal but the
// texts differ, or one has none) counts as inside: when in doubt, skip.
func within(v string, sp cnaSpan) bool {
	if sp.start != "" {
		if c, ok := cmpStaged(v, sp.start); ok && c < 0 {
			return false
		}
	}
	if sp.end != "" {
		c, ok := cmpStaged(v, sp.end)
		switch {
		case ok && c > 0:
			return false
		case ok && c == 0 && v == sp.end:
			return sp.incl
		}
	}
	return true
}

// cmpLead compares the leading dotted numbers of two versions ("10.2.9-h1" -> 10.2.9; a missing part is 0). ok is false
// when either starts with no number; 0 means the numbers are equal (the rest of the texts may still differ).
func cmpLead(a, b string) (int, bool) {
	x, okA := leadNums(a)
	y, okB := leadNums(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < max(len(x), len(y)); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			if p < q {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// cmpStaged is cmpLead, and orders two builds of one release by their stage ("3.13.0a1" before "3.13.0rc2" before "3.13.0").
func cmpStaged(a, b string) (int, bool) {
	c, ok := cmpLead(a, b)
	if ok && c == 0 && a != b {
		if s, ok := versionscheme.CompareStage(a, b); ok {
			return s, true
		}
	}
	return c, ok
}

func leadNums(s string) ([]int, bool) {
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') { // "v5.4.10"
		s = s[1:]
	}
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.') {
		end++
	}
	var out []int
	for _, part := range strings.Split(strings.TrimRight(s[:end], "."), ".") {
		if len(part) > 9 {
			return nil, false
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, len(out) > 0
}

// cnaVersionOK accepts a version that can be compared: printable, with a digit, no blanks, no wildcard or comparison
// ("3.x", "< 2.4", "all", "n/a" are refused), at most nvdMaxVersion bytes (the column's size).
func cnaVersionOK(s string) bool {
	if s == "" || len(s) > nvdMaxVersion || !printableASCII(s) || !strings.ContainsAny(s, "0123456789") || strings.ContainsAny(s, " *?<>=,;\"'`\\") {
		return false
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' }) {
		if strings.Trim(seg, "xX") == "" { // "x", "xxx": a wildcard, not a version
			return false
		}
	}
	return true
}

// cpeEscape quotes the characters a CPE 2.3 formatted string cannot carry plainly ("15.2(4)M3" -> "15.2\(4\)M3").
func cpeEscape(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !isAlnumByte(b) && b != '_' && b != '.' && b != '-' {
			sb.WriteByte('\\')
		}
		sb.WriteByte(b)
	}
	return sb.String()
}

func isAlnumByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// schemeReads is the version scheme of the product a record names reading a range, nil for a product without a scheme.
func schemeReads(part, vendor, product string) func(start, end string, incl bool) bool {
	p, ok := productid.ByRangeName(part, vendor, product)
	if !ok || p.Scheme == "" {
		return nil
	}
	s, ok := versionscheme.Lookup(p.Scheme)
	if !ok {
		return nil
	}
	// a range read from words (Span.Words) is not one the scheme reads: what the reader keeps of a record never depends on it
	return func(start, end string, incl bool) bool {
		var (
			sp versionscheme.Span
			ok bool
		)
		if incl {
			sp, ok = s.Span(start, "", end)
		} else {
			sp, ok = s.Span(start, end, "")
		}
		return ok && !sp.Words
	}
}

// negates says platform w is about other systems than it names, or a part of one (negationWords).
func negates(w string) bool {
	return slices.ContainsFunc(letterRun.FindAllString(w, -1), func(t string) bool { return negationWords[t] })
}

// foreignSystems are the words of operating systems no device is compared by, hardwareWords those of a platform that is a model, an
// appliance or a way of installing, and generation a model's generation ("Gen7", "gen 8").
var (
	foreignSystems = map[string]bool{
		"unix": true, "solaris": true, "sunos": true, "aix": true, "hpux": true, "ux": true, "bsd": true, "freebsd": true, "netbsd": true,
		"openbsd": true, "zos": true, "z": true, "vms": true, "openvms": true, "qnx": true, "vxworks": true, "rtos": true, "tizen": true,
		"webos": true, "chromeos": true, "chrome": true, "nonstop": true, "i": true,
	}
	hardwareWords = map[string]bool{"series": true, "appliance": true, "appliances": true, "hardware": true, "premises": true, "prem": true}
	generation    = regexp.MustCompile(`\bgen ?[0-9]`)
)

// certainlyNoSystem says platform w (platformWord) of product surely names no operating system, because something in it says so: it is
// hardware or a way of installing, a generation of a model, or named for the product itself ("cEOS-lab" of EOS). A number proves
// nothing, as systems are written with one too ("OS X 10.11", "el9", "Win10"): any text that does not say what it is may be a system.
func certainlyNoSystem(w, product string) bool {
	runs := letterRun.FindAllString(w, -1)
	if !printableASCII(w) || negates(w) || slices.ContainsFunc(runs, func(t string) bool { return familyWords[t] != "" || foreignSystems[t] }) {
		return false
	}
	own := nameKey(product)
	return slices.ContainsFunc(runs, func(t string) bool { return hardwareWords[t] }) || generation.MatchString(w) ||
		len(own) >= 3 && strings.Contains(nameKey(w), own)
}

// namesNoSystem says every platform of an entry surely names no operating system, and they are not all processors: the list is of
// models or ways of installing the product.
func namesNoSystem(ps []string, product string) bool {
	if anyPlatform(ps) {
		return false
	}
	return !slices.ContainsFunc(ps, func(p string) bool {
		w := platformWord(p)
		return !printableASCII(strings.Join(strings.Fields(p), " ")) || !archWords[w] && !certainlyNoSystem(w, product)
	})
}

// entryIndex is what the entries of one container state of each product, read once however many entries there are: each question
// about an entry's siblings is then one lookup.
type entryIndex struct {
	list     []cnaAffected
	fallback string
	// others holds the products whose entries do not all state the same versions; releases the CPE names an entry states in the
	// product's own releases (not those of a part of it). Both are filled at the first question (read).
	others   map[[3]string]bool
	releases map[[3]string]bool
}

func (x *entryIndex) read() {
	if x.others != nil {
		return
	}
	x.others, x.releases = map[[3]string]bool{}, map[[3]string]bool{}
	first := map[[3]string]cnaAffected{}
	for _, b := range x.list {
		if n, ok := cpeIdentity(b); ok && b.PackageName != "" && !ofPart(b) {
			x.releases[n] = true
		}
		part, vendor, product, _, ok := entryIdentity(b, x.fallback)
		if !ok {
			continue
		}
		k := [3]string{part, vendor, product}
		if f, seen := first[k]; !seen {
			first[k] = b
		} else if f.DefaultStatus != b.DefaultStatus || !reflect.DeepEqual(f.Versions, b.Versions) {
			x.others[k] = true
		}
	}
}

// oneStatement says every entry that names this product states the same versions: no other platforms have others.
func (x *entryIndex) oneStatement(part, vendor, product string) bool {
	x.read()
	return !x.others[[3]string{part, vendor, product}]
}

// ofPart says entry e names a package that is not the product it names: a part of it.
func ofPart(e cnaAffected) bool {
	return e.PackageName != "" && !strings.Contains(nameKey(e.PackageName), nameKey(e.Product))
}

// component says entry a, named by a CPE with a quoted name, states the versions of a part of that product (a package of it, with its
// own numbering), which another entry of the same CPE states in the product's releases: Erlang's "public_key" 1.21 beside OTP's 28.5.
func (x *entryIndex) component(a cnaAffected) bool {
	if !ofPart(a) || !slices.ContainsFunc(a.CPEs, func(c string) bool { return strings.Contains(c, `\`) }) {
		return false
	}
	n, ok := cpeIdentity(a)
	if !ok {
		return false
	}
	x.read()
	return x.releases[n]
}

// leftWhy says why entry a gave no rows (entryRows).
func leftWhy(a cnaAffected, reads func(start, end string, incl bool) bool) string {
	if systems, _, ok := recordSystems(a.Platforms, a.Vendor, a.Product); !ok || len(systems) > 0 && reads != nil {
		return LeftPlatform
	}
	changes := 0
	for _, v := range a.Versions {
		changes += len(v.Changes)
	}
	if len(a.Versions) > recordMaxVersions || changes > recordMaxVersions {
		return LeftSize
	}
	return LeftVersion
}

// statesRange says an entry states affected releases as ranges, and not that every release it does not list is affected: a list of
// hardware platforms also carries chip and model names where a version stands, which only a range tells from one.
func statesRange(a cnaAffected) bool {
	return cnaDefault(a.DefaultStatus) != DefaultAffected && slices.ContainsFunc(a.Versions, func(v cnaVersion) bool {
		end := v.LessThan
		if end == nil {
			end = v.LessThanOrEqual
		}
		return affectedVersion(v) && end != nil && cnaVersionOK(*end)
	})
}

// withoutRevisions is versions without the unaffected ones that name a source revision (a commit's hash), where the entry states a
// release range beside them: no device reports a revision, so it says nothing about any release. Without such a range they stay, as
// an entry whose unlisted versions are affected would else read as every version with no end.
func withoutRevisions(versions []cnaVersion) []cnaVersion {
	revision := func(v cnaVersion) bool {
		if strings.EqualFold(strings.TrimSpace(v.Status), "affected") {
			return false
		}
		for _, s := range []*string{&v.Version, v.LessThan, v.LessThanOrEqual} {
			if s == nil {
				continue
			}
			if t := strings.TrimSpace(*s); commitRE.MatchString(t) && strings.ContainsAny(t, "abcdef") && strings.ContainsAny(t, "0123456789") {
				return true
			}
		}
		return false
	}
	release := func(v cnaVersion) bool {
		end := v.LessThan
		if end == nil {
			end = v.LessThanOrEqual
		}
		return affectedVersion(v) && end != nil && cnaVersionOK(*end) && !commitRE.MatchString(*end)
	}
	if !slices.ContainsFunc(versions, revision) || !slices.ContainsFunc(versions, release) {
		return versions
	}
	return slices.DeleteFunc(slices.Clone(versions), revision)
}

// cpeIdentity is the one product the CPE names of an entry give: part, vendor and product, the names as NVD writes them (a quoted
// character stays quoted). Of several products it is the one the entry itself names as its product, else the vendor's own (the suite
// "qt:qt" of an entry "Qt Framework" that lists its modules too). ok is false when a name does not read or none of several is the entry's.
func cpeIdentity(a cnaAffected) (name [3]string, ok bool) {
	names, ok := cpeNames(a.CPEs)
	if !ok {
		return name, false
	}
	if len(names) > 1 {
		product := nameKey(a.Product)
		pick := func(is func(n [3]string) bool) [][3]string {
			return slices.DeleteFunc(slices.Clone(names), func(n [3]string) bool { return !is(n) })
		}
		got := pick(func(n [3]string) bool { return nameKey(n[2]) == product })
		if len(got) == 0 {
			got = pick(func(n [3]string) bool { return n[1] == n[2] && strings.HasPrefix(product, nameKey(n[2])) })
		}
		names = got
	}
	if len(names) != 1 {
		return name, false
	}
	return names[0], true
}

// cpeNames is every product the CPE names of an entry give, each once: part, vendor and product as NVD writes them. ok is false when
// one does not read, or there are more than the reader keeps.
func cpeNames(cpes []string) (names [][3]string, ok bool) {
	if len(cpes) > recordMaxVersions {
		return nil, false
	}
	seen := map[[3]string]bool{}
	for _, c := range cpes {
		p, v, pr := cpeParts(strings.TrimSpace(c))
		if p != "a" && p != "o" && p != "h" || !keptCPEName(v) || !keptCPEName(pr) {
			return nil, false
		}
		if n := [3]string{p, v, pr}; !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return names, true
}

// keptCPEName is cpeName, and a name with quoted punctuation as NVD writes it ("erlang\/otp").
func keptCPEName(s string) bool {
	var plain strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && !isAlnumByte(s[i+1]) && !strings.ContainsRune(`*?:\ `, rune(s[i+1])) {
			i++
			plain.WriteByte('_')
			continue
		}
		plain.WriteByte(s[i])
	}
	return len(s) <= recordMaxName && cpeName(plain.String())
}
