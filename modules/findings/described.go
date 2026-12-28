package findings

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// The record's own words on a train NVD lists only as exact releases. NVD's configurations of an older CVE often list the affected
// releases of a train one by one, and that list does not say what a release past its last one is (exactListProves): the CVE stays
// undecided. Its description often does say it, in the vendor's words: "Oracle Java SE 7 Update 17 and earlier", "Acme Widget 3.0.14
// and prior", or the template of Oracle's records "Supported versions that are affected are Oracle Java SE: 8u501, 11.0.32". Sometimes
// it says more than the list: NVD's CPEs for CVE-2013-2423 stop at 7 Update 15 while its description states 7 Update 17 and earlier.
//
// Read conservatively (describedJudge), for a line whose version is past the last release its train's exact rows list:
//   - an "<product> <release> and earlier" statement (also "and prior", "or earlier", "or prior") of the line's product and train whose
//     release N is at or past that last listed one: a version up to N is affected. "N and earlier" is the last affected release, not a
//     fix: a version past N is not affected only where the vendor's own advisory states the fix, which for Oracle's Java SE is the
//     next release of the train (Oracle's Critical Patch Update ships the fixed release of every train, and the next update's release
//     notes carry its security baseline). The closing gate reads that as a fix past N, stated by Oracle and carried by NVD's description.
//     For any other product a version past N stays undecided: a description written at disclosure may name the newest release while
//     the fix came later, or never;
//   - a "Supported versions that are affected are <product>: <releases>" list: the version it names is affected; it says nothing of
//     another release;
//   - nothing else: no statement, one of another product, one limited to a platform ("3.0.14 and earlier on Linux": the line's
//     platform is not read here), statements of the train that disagree, a release that does not read, a
//     release below the last listed one (the description and the list disagree), or a product of several builds whose statement does
//     not name the line's build ("Oracle Java SE" is not Temurin): undecided, as before.
// The product is matched by its catalogue names as whole words ("<vendor> <product>", or the product name that starts with the vendor's),
// and a statement's release is bound to the product named right before it, or before the list of "and earlier" items it continues.

// Described is one statement of a CVE's description about the releases of one product: the words naming the product (the text right
// before the release, at most describedLead bytes), the release as written, and whether it is "<release> and earlier" (Earlier) or one
// release of a list of affected ones.
type Described struct {
	Product, Release string
	Earlier          bool
	// Platform: the statement is limited to a platform ("3.0.14 and earlier on Linux"); it is never read.
	Platform bool
	lower    string // Product in lower case
}

// describedLead is how much of the text before a release is kept to name its product.
const describedLead = 80

var (
	// a release as descriptions write it: "7 Update 17", "5.0 update 33", "1.4.2_37", "8u45", "3.0.14", "21.0.0.226"
	describedRelRE = `(\d{1,4}(?:\.\d{1,9}){0,4}(?:_\d{1,4})?(?:\s+[Uu]pdate\s+\d{1,4}|u\d{1,4})?)`
	describedItem  = regexp.MustCompile(`(?:^|[\s(])(?:[Vv]ersions?\s+)?` + describedRelRE + `\s+(?:and|or)\s+(?:earlier|prior)\b`)
	// an item that continues a list of "and earlier" items: only a separator before it
	describedNext      = regexp.MustCompile(`^(?:\s*,\s*(?:and\s+)?|\s+and\s+)$`)
	describedRange     = regexp.MustCompile(`^\s+(?:to|than)\b`)
	describedOn        = regexp.MustCompile(`^(?:\s+versions?)?\s+(?:on|for|running on|when running on)\s`)
	describedAffected  = regexp.MustCompile(`(?i)supported versions that are affected are\s+(.{1,400}?)(?:\.\s|\.$|$)`)
	describedListSplit = regexp.MustCompile(`\s*,\s*(?:and\s+)?|\s+and\s+`)
	describedClean     = regexp.MustCompile(`^` + describedRelRE + `$`)
	describedUpdate    = regexp.MustCompile(`^(\d{1,2})(?:\.0)?\s+[Uu]pdate\s+(\d{1,4})$`)
)

// DescribedStatements reads the statements of a CVE's description (Described); none when it states no release in these forms.
func DescribedStatements(desc string) []Described {
	desc = strings.Join(strings.Fields(desc), " ")
	if desc == "" || len(desc) > 8000 {
		return nil
	}
	var out []Described
	lead, prevEnd := "", -1
	for _, m := range describedItem.FindAllStringSubmatchIndex(desc, -1) {
		if describedRange.MatchString(desc[m[1]:]) {
			prevEnd = -1 // "3.0.10 and prior to 3.0.20", "or earlier than": a range, not the last affected release
			continue
		}
		start := m[0]
		if start < len(desc) && (desc[start] == ' ' || desc[start] == '(') {
			start++
		}
		if prevEnd < 0 || !describedNext.MatchString(desc[prevEnd:start]) {
			lead = desc[max(0, start-describedLead):start] // a new statement: the words right before it name the product
		}
		out = append(out, Described{Product: strings.TrimSpace(lead), Release: desc[m[2]:m[3]], Earlier: true, lower: strings.ToLower(strings.TrimSpace(lead)),
			Platform: describedOn.MatchString(desc[m[1]:])})
		prevEnd = m[1]
	}
	for _, m := range describedAffected.FindAllStringSubmatch(desc, -1) {
		for part := range strings.SplitSeq(m[1], ";") {
			product, list, ok := strings.Cut(part, ":")
			if !ok {
				continue
			}
			for _, rel := range describedListSplit.Split(strings.TrimSpace(list), -1) {
				if describedClean.MatchString(rel) { // "8u501-perf" is another edition's release: not read
					out = append(out, Described{Product: strings.TrimSpace(product), Release: rel, lower: strings.ToLower(strings.TrimSpace(product))})
				}
			}
		}
	}
	return out
}

// describedRead is describedJudge's answer: the verdict (Yes or No), the statement it rests on, the release NVD lists last for the
// train, and the release the statement names in the scheme the verdict was read in (scheme: a core/versionscheme name, or SchemeGeneric).
type describedRead struct {
	verdict       Tri
	stmt          Described
	last, release string
	scheme, ver   string // the scheme and the line's version as it was compared
}

func (d describedRead) decides() bool { return d.verdict == Yes || d.verdict == No }

// describedJudge reads v's description statements for line s at its version (see above). The line's version must be past the last
// release the exact rows of its train list; a version they cover is theirs to decide.
func describedJudge(s Software, in swInfo, v Vuln) describedRead {
	if len(v.Described) == 0 || !versionKnown(in.ver) || in.pkgBuilt() || distroBuilt(in) {
		return describedRead{} // a distribution's build: its own data decides it, NVD's upstream words never do
	}
	// a statement names the line only with the line's own product name in it ("Java SE", "Widget"): the rest of the reading (the
	// catalogue lookup) is not needed for the many entries none of whose statements does
	own := strings.ToLower(strings.TrimSpace(s.Product))
	if own == "" || !slices.ContainsFunc(v.Described, func(d Described) bool { return strings.Contains(d.lower, own) }) {
		return describedRead{}
	}
	p, catalogued := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	names := describedNames(s, p, catalogued)
	var stmts []Described
	for _, st := range v.Described {
		if describedNamesLine(st.lower, names, p.Distribution) {
			stmts = append(stmts, st)
		}
	}
	if len(stmts) == 0 {
		return describedRead{}
	}
	if catalogued && p.Scheme == versionscheme.Java.Name {
		return describedJava(s, in, v, p, stmts)
	}
	if catalogued && p.Scheme != "" {
		return describedRead{} // another vendor scheme: its rows are the vendor's (schemeJudge)
	}
	return describedGeneric(s, in, v, stmts)
}

// describedNames are the phrases that name the line's product in a description, lower case: "<vendor> <product>" of each of its
// catalogue names, and a product name that starts with its vendor's first word ("OpenJDK"); for a line the catalogue does not know, its
// own vendor and product.
func describedNames(s Software, p productid.Product, catalogued bool) []string {
	pairs := [][2]string{{s.Vendor, s.Product}}
	if catalogued {
		pairs = [][2]string{{p.Vendor, p.Product}}
		for _, a := range p.Also {
			if v, pr, ok := strings.Cut(a, "|"); ok {
				pairs = append(pairs, [2]string{v, pr})
			}
		}
	}
	var out []string
	for _, pr := range pairs {
		v, prod := strings.ToLower(strings.TrimSpace(pr[0])), strings.ToLower(strings.TrimSpace(pr[1]))
		if v == "" || prod == "" {
			continue
		}
		out = append(out, v+" "+prod)
		if f := strings.Fields(v); strings.HasPrefix(prod+" ", f[0]+" ") || prod == f[0] {
			out = append(out, prod)
		}
	}
	return out
}

// describedNamesLine says the words before a statement's release end with one of the line's names, as whole words, and name the
// line's build when its product has several (dist, the catalogue's distribution: "Oracle" of Oracle's Java).
func describedNamesLine(lead string, names []string, dist string) bool {
	l := strings.TrimRight(lead, " ")
	l = strings.TrimSuffix(strings.TrimSuffix(l, " versions"), " version")
	for _, n := range names {
		if l != n && !strings.HasSuffix(l, " "+n) && !strings.HasSuffix(l, "("+n) {
			continue
		}
		return dist == "" || slices.Contains(strings.Fields(n), strings.ToLower(dist))
	}
	return false
}

// describedJava reads the statements in the Java scheme, against the newest release NVD's Oracle rows list for the version's train.
func describedJava(s Software, in swInfo, v Vuln, p productid.Product, stmts []Described) describedRead {
	installed, ok := versionscheme.Java.Installed(p.Canonical(in.ver), statedBuild(s))
	if !ok {
		return describedRead{}
	}
	var last *versionscheme.Version
	for _, sp := range oracleTrains(v) {
		if sp.End != nil && sp.End.Train == installed.Train {
			e := *sp.End
			last = &e
		}
	}
	if last == nil {
		return describedRead{} // the rows do not list the train
	}
	if c, ok := versionscheme.Compare(installed, *last); !ok || c <= 0 {
		return describedRead{} // the list covers it
	}
	read := func(rel string) (versionscheme.Version, bool) {
		if m := describedUpdate.FindStringSubmatch(rel); m != nil {
			rel = m[1] + "u" + m[2] // "7 Update 17" is 7u17
		}
		if !strings.ContainsAny(rel, "u_") && strings.Count(rel, ".") < 2 {
			return versionscheme.Version{}, false // "11.0", "8": a train, not one release
		}
		return versionscheme.Java.Parse(rel)
	}
	cmpTo := func(rel string) (int, bool) {
		n, ok := read(rel)
		if !ok || n.LineStart {
			return 0, false
		}
		if n.Train != installed.Train {
			return 0, false
		}
		return versionscheme.Compare(installed, n)
	}
	sameTrain := func(rel string) bool {
		n, ok := read(rel)
		return ok && n.Train == installed.Train
	}
	lastCmp := func(rel string) (int, bool) {
		n, _ := read(rel)
		return versionscheme.Compare(n, *last)
	}
	eq := func(a, b string) bool {
		x, okA := read(a)
		y, okB := read(b)
		c, ok := versionscheme.Compare(x, y)
		return okA && okB && ok && c == 0
	}
	if !javaRowsExact(v, installed.Train) {
		return describedRead{}
	}
	out := describedDecide(stmts, func(rel string) bool { _, ok := read(rel); return ok }, sameTrain, cmpTo, lastCmp, eq)
	if out.verdict == No && !oracleAssigned(v) {
		return describedRead{} // the fix is Oracle's word: a record another CNA assigned (MITRE's, VulnCheck's) states none
	}
	if out.decides() {
		n, _ := read(out.stmt.Release)
		out.last, out.release, out.scheme, out.ver = releaseName(*last), n.Label, versionscheme.Java.Name, installed.Label
	}
	return out
}

// describedGeneric reads the statements in the generic order, against the last release the line's exact rows list for the version's
// train (major.minor); every row of the train must be one release the order reads.
func describedGeneric(s Software, in swInfo, v Vuln, stmts []Described) describedRead {
	vt := majorMinor(in.ver)
	if vt == nil {
		return describedRead{}
	}
	last := ""
	for _, af := range rowEntries(s, in, v) {
		rel, upd, exact := exactRow(af)
		if !exact {
			end := cmpOr(cmpOr(af.Range.EndExcl, af.Range.EndIncl), cmpOr(af.Range.StartIncl, af.Range.StartExcl))
			if t := majorMinor(end); t == nil || *t == *vt {
				return describedRead{} // a range in the train (or one whose train is not told): not an exact list
			}
			continue
		}
		t := majorMinor(rel)
		if t == nil || *t != *vt {
			continue
		}
		if upd {
			return describedRead{}
		}
		if c, ok := compareBound(rel, last); last == "" || ok && c > 0 {
			last = rel
		} else if !ok {
			return describedRead{}
		}
	}
	if last == "" {
		return describedRead{}
	}
	if c, ok := compareInstalled(in.ver, last); !ok || c <= 0 {
		return describedRead{}
	}
	// a release of two numbers ("3.0 and earlier", Cisco's "9.16 or earlier") may be the whole train: only one of three or more is read
	reads := func(rel string) bool {
		return versionKnown(rel) && majorMinor(rel) != nil && strings.Count(rel, ".") >= 2
	}
	sameTrain := func(rel string) bool { t := majorMinor(rel); return t != nil && *t == *vt }
	cmpTo := func(rel string) (int, bool) { return compareInstalled(in.ver, rel) }
	lastCmp := func(rel string) (int, bool) { return compareBound(rel, last) }
	eq := func(a, b string) bool { c, ok := compareBound(a, b); return ok && c == 0 }
	out := describedDecide(stmts, reads, sameTrain, cmpTo, lastCmp, eq)
	if out.verdict == No {
		return describedRead{} // the last affected release is no fix: only a vendor's own advisory states one (Oracle's, above)
	}
	if out.decides() {
		out.last, out.release, out.scheme, out.ver = last, out.stmt.Release, SchemeGeneric, in.ver
	}
	return out
}

// describedDecide is the verdict of the statements of the line's product (stmts) on its version: reads says a release reads in the
// scheme, sameTrain that it is of the version's train, cmpTo orders the version with it, lastCmp orders it with the last release the
// rows list, eq says two releases are one.
func describedDecide(stmts []Described, reads, sameTrain func(string) bool, cmpTo, lastCmp func(string) (int, bool), eq func(a, b string) bool) describedRead {
	var earlier, hit *Described
	for i := range stmts {
		st := &stmts[i]
		if st.Platform {
			return describedRead{} // limited to a platform the line's is not compared with
		}
		if !reads(st.Release) {
			if st.Earlier {
				return describedRead{} // a statement of the product whose train cannot be told
			}
			continue
		}
		if !sameTrain(st.Release) {
			continue
		}
		if !st.Earlier {
			if c, ok := cmpTo(st.Release); ok && c == 0 {
				hit = st
			}
			continue
		}
		if earlier != nil {
			if !eq(earlier.Release, st.Release) {
				return describedRead{} // two statements of the train that disagree
			}
			continue
		}
		earlier = st
	}
	if earlier == nil {
		if hit != nil {
			return describedRead{verdict: Yes, stmt: *hit}
		}
		return describedRead{}
	}
	if c, ok := lastCmp(earlier.Release); !ok || c < 0 {
		return describedRead{} // the description's last affected release is below one NVD lists: they disagree
	}
	c, ok := cmpTo(earlier.Release)
	switch {
	case !ok:
		return describedRead{}
	case c <= 0:
		return describedRead{verdict: Yes, stmt: *earlier}
	case hit != nil:
		return describedRead{} // listed affected, yet past the last affected release: they disagree
	}
	return describedRead{verdict: No, stmt: *earlier}
}

// oracleAssigned says every Oracle JDK and JRE row of v is from a record Oracle assigned (Affected.VendorCNA): its description is
// Oracle's own advisory text.
func oracleAssigned(v Vuln) bool {
	n := 0
	for _, af := range v.Affected {
		if strings.Contains(af.CPE, ":oracle:jdk:") || strings.Contains(af.CPE, ":oracle:jre:") {
			if !af.VendorCNA {
				return false
			}
			n++
		}
	}
	return n > 0
}

// javaRowsExact says every Oracle JDK and JRE row of v that may be about Java train train is one release the scheme reads: a range, a
// row of the whole train ("1.8.0:*") or one that does not read may cover what the listed releases leave out.
func javaRowsExact(v Vuln, train string) bool {
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		vn, okV := c.Vendor.Literal()
		pn, okP := c.Product.Literal()
		if !okV || !okP || productid.Norm(vn) != "oracle" || pn != "jdk" && pn != "jre" {
			continue
		}
		if !af.Range.IsZero() {
			return false
		}
		ver, ok := c.Version.Literal()
		if !ok {
			return false // every version
		}
		upd := "*"
		switch {
		case c.Update.Kind == NA:
			upd = "-"
		case c.Update.Kind != Any:
			upd, _ = c.Update.Literal()
		}
		if _, ok := versionscheme.Java.CPERelease(ver, upd); ok {
			continue
		}
		if t, ok := versionscheme.Java.Parse(strings.SplitN(strings.TrimPrefix(ver, "1."), ".", 2)[0]); !ok || t.Train == train {
			return false // a row of the train (or of no train the scheme tells) that is no one release
		}
	}
	return true
}

// describedQuote is the statement as the note quotes it.
func describedQuote(d Described) string {
	words := strings.Fields(d.Product)
	if len(words) > 4 {
		words = words[len(words)-4:]
	}
	q := strings.Join(append(words, d.Release), " ")
	if d.Earlier {
		q += " and earlier"
	}
	return q
}

// describedNotAffectedNote is the note of a version past the last affected release NVD's description states.
func describedNotAffectedNote(a Asset, s Software, v Vuln, d describedRead) string {
	return fmt.Sprintf("Not affected: NVD's description of %s states \"%s\", and %s runs %s %s, a later release (NVD's list of affected releases of this release train ends at %s). Vedette closed this by itself and reopens it if a later match says the device is affected.",
		v.CVE, clean(describedQuote(d.stmt)), clean(a.Name), clean(s.Display), clean(d.ver), clean(d.last))
}

// describedAffectedNote is the evidence of a finding NVD's description decides past the releases its list names.
func describedAffectedNote(a Asset, s Software, v Vuln, d describedRead) string {
	return fmt.Sprintf("%s runs %s %s. NVD's list of affected releases of this release train ends at %s, but its description of %s states \"%s\", which includes this release"+suspectedClause,
		clean(a.Name), clean(s.Display), clean(d.ver), clean(d.last), v.CVE, clean(describedQuote(d.stmt)))
}

// shadowDescribed is the closing gate's reading of a "not affected" from NVD's description (Oracle's Java SE only): the fix Oracle states,
// from the release after the last affected one its words in the description name, in the Java scheme.
func shadowDescribed(v Vuln, in swInfo, d describedRead) *gateShadow {
	if !in.shadow {
		return nil
	}
	p := Proof{Kind: ProofFixedAt, CVE: v.CVE, Says: SaysNotAffected, Producer: prodDescribed, Quote: describedQuote(d.stmt),
		Src: ProofSource{Format: FormatNVDText, Publisher: "Oracle", Ref: v.CVE},
		Scope: Scope{Product: ownProduct(in), Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: d.scheme, Ranges: []Span{{From: d.release, FromExcl: true}}}}}
	return &gateShadow{producer: prodDescribed, proofs: []Proof{p}, ver: d.ver, scheme: d.scheme}
}
