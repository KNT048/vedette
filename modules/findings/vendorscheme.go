package findings

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Vendor rows. A vendor that states its affected and fixed releases in its own notation (VMware's ESXi builds per update, Citrix's
// NetScaler builds per release line, the kernel's fixed release per stable branch) is read through the version scheme of the product
// (core/versionscheme, declared in the product catalogue): the device's version is placed in its release train and compared with
// the vendor's fixed release of that train, the way the vendor's own advisory reads (and Tenable's per-advisory checks do). When the
// vendor's rows name the device's release line and the scheme places the device's version, the vendor's word decides, before NVD's
// generic ranges (which list ESXi's releases one by one and miss the patch releases between them). Otherwise the generic comparison
// decides, as before. Nothing is guessed: a version the scheme cannot place leaves the decision to the generic comparison.

// schemeRead is what the vendor's rows say about one software line.
type schemeRead struct {
	installed versionscheme.Version
	verdict   versionscheme.Verdict
	// raised: affected by a row read from words or a wildcard alone (statements.raise): no fixed release is named, and the range is
	// bounded (it ends before the release the words name, or at the end of the line the wildcard names)
	raised bool
	stated bool // not affected by what the vendor states (a range it says is unaffected, its model-limited ranges): vendorStatements
	// before is set when the version is older than the first release the vendor lists as affected (olderThanEveryStart): not affected,
	// the flaw came in with that release. nil otherwise.
	before  *versionscheme.Version
	origin  string // who stated the rows (RangeCNA, RangeADP)
	vendor  string // the product's vendor as the catalogue names it ("VMware")
	product string // the product as the catalogue names it ("VMware ESXi")
	// elsewhere is set when the vendor's own record lists the product as affected only on other hardware than the device's model
	// (otherHardware): the hardware it names. nil otherwise.
	elsewhere []string
	// hardware is the device's model elsewhere was read against when it is one the closing gate may take as the device's
	// (elsewhereModel: Junos, stated in Vedette's own SNMP answer) and every hardware named is of other letters (otherFamily); ""
	// otherwise: the gate then proves nothing, and the finding is held for a person.
	hardware string
	// For the closing gate (shadowScheme), on a "not affected": the scheme the rows were read in, the affected spans with the rows they
	// came from, and the vendor's statements of the product.
	scheme   *versionscheme.Scheme
	spans    []versionscheme.Span
	spanRows []SchemedRange
	st       statements
}

// buildRE reads the build a device states beside its version ("VMware ESXi 8.0 Update 3 (build 24022510)").
var buildRE = regexp.MustCompile(`\(build ([0-9]{5,9})\)`)

// readName is the name the line's source read (Software.ReadName), or Display when the row carries none: what facts stated in a name
// are parsed from, so a person's name for the line never hides the build its device states.
func (s Software) readName() string { return cmpOr(s.ReadName, s.Display) }

// statedBuild is the build the line's own reading states ("VMware ESXi 8.0 Update 3 (build 24022510)": the device's statement keeps it
// in the line's name), "" when none. Only the line is read, never the device's OS line, so every reader of a row (the matcher, the fix,
// Reachability, which has no device) places it the same way.
func statedBuild(s Software) string {
	if m := buildRE.FindStringSubmatch(s.readName()); m != nil {
		return m[1]
	}
	return ""
}

// schemedSpans is the spans of v's vendor rows that name the line's product, with the product's scheme; nil when none. A
// distribution's package is never read by a vendor scheme (the distribution's own data decides it), nor a row a distribution may
// have built on a device that runs one (an Ubuntu kernel reports 6.8.0 while it carries fixes of later stable releases).
// The vendor's rows that only support "not affected" (SchemedRange.Unaffected, ModelOnly) are not among them: vendorRows gives those.
func schemedSpans(a Asset, s Software, in swInfo, v Vuln) (*versionscheme.Scheme, []versionscheme.Span, string, productid.Product) {
	scheme, spans, origin, p, _ := vendorRows(a, s, in, v)
	return scheme, spans, origin, p
}

// statements are the vendor's rows of one product that only support "not affected": the ranges it states unaffected and its affected
// ranges limited to some models, with their scheme and origin.
type statements struct {
	scheme             *versionscheme.Scheme
	unaffected, models []versionscheme.Span
	origin             string
	unread             bool // an affected row of the product did not read in its scheme (SchemedRange.Unread)
	// elsewhere is the hardware of the vendor's own model-limited rows that are not about the device (otherHardware): left out of
	// models, they say the product is affected on that hardware only.
	elsewhere []string
	// modelsTold: every row in models is the vendor's own record that states its unlisted versions unaffected (SchemedRange.Complete).
	modelsTold bool
	// spansTold and modelTold say, for each affected span vendorRows returns and each span of models, that its row is the vendor's own
	// record stating every version it does not list unaffected (SchemedRange.Complete): what lets a list of exact releases close
	// (trainCleared).
	spansTold, modelTold []bool
	// listedOnly: the spans are NVD's exact releases of a train read as "every release of the train up to it" (oracleTrains): they say
	// a release up to it is affected, never that a later one is not (the list does not say which of the two readings it means).
	listedOnly bool
	// raise are the spans of the rows read from words or a wildcard (versionscheme.Span.Words: Junos's "22.2*", "12.3 prior to 12.3R11"),
	// which are also unread rows (SchemedRange.Unread): they only ever say a release inside one is affected, with no fixed release, and
	// prove nothing of a release outside them. They are no span of vendorRows, so no gate reads them, and the product's other rows
	// decide what they decided while such a row did not read.
	raise []versionscheme.Span
	// The rows behind unaffected and models, in their order (their origin and record, for the closing gate).
	unaffectedRows, modelRows []SchemedRange
	// elsewhereRows are the model-limited rows of other hardware behind elsewhere.
	elsewhereRows []SchemedRange
	// dropped: an affected row of the product was left out (fipsWithoutTheWord): the rows read are not the record's whole list.
	dropped bool
	// unreadLines are the release lines the unread rows name (SchemedRange.UnreadLine), nil for a row whose line is not known.
	unreadLines []*versionscheme.Version
	// setAside is the hardware of the rows the reader could not keep that were set aside for the device's SNMP model (setAsideModel):
	// the verdict's note says so, since it rests on that model too.
	setAside      []string
	setAsideModel string
}

// vendorRows is schemedSpans with the vendor's statements of the same product (statements).
func vendorRows(a Asset, s Software, in swInfo, v Vuln) (*versionscheme.Scheme, []versionscheme.Span, string, productid.Product, statements) {
	scheme, spans, _, origin, p, st := vendorRowsOf(a, s, in, v)
	return scheme, spans, origin, p, st
}

// cnaHardware is v's vendor rows (rows) as the matcher reads them for a device of this model: a third party's rows add versions, never
// hardware. When the CNA's affected rows of product p all name the hardware they hold on, and say so as the vendor's whole word
// (Complete: Juniper's own record of CVE-2024-30410, every row EX4300), an ADP's affected row of p that names no hardware (CISA's rows
// of the same CVE) holds on that hardware too: it is read as one of the CNA's rows of that hardware. Only where the model is other
// hardware than all of it (otherHardware), on a device's own firmware (deviceFirmware): the row then joins the CNA's rows of other
// hardware (statements.elsewhere: the "only on other hardware" note, or the closing gate's proof on a model the device states over
// SNMP) instead of opening the finding as a row for every device. On hardware the CNA names, where a CNA row names none, or where the
// CNA has no row of p, nothing changes: a wrong match is cheaper than a missed one, and NVD's rows are never narrowed by hardware
// (otherHardwareOverNVD). Nor for a model that is no one chassis (a Virtual Chassis, a stack, a series, more than one model word:
// its members may be the hardware listed), nor, for the match (note false), for an exploited CVE on a model neither the device's
// own SNMP answer (trustedModel) nor a person states: an LLDP model may be any host's word, so the ADP's rows open it as before; the
// hardware note (note true) still reads the record's limit there, and says the finding is kept because it is exploited.
// rows is returned as it is when nothing changes, else a copy (a cached entry's slice is shared).
func cnaHardware(a Asset, s Software, v Vuln, p productid.Product, rows []SchemedRange, note bool) []SchemedRange {
	model := a.Model
	if stackRE.MatchString(model) || len(deviceModels(model)) != 1 {
		return rows
	}
	if !note && v.exploited() && a.ModelCorrection == "" && trustedModel(a, s) == "" {
		return rows
	}
	of := func(r SchemedRange) bool {
		return r.Product == p.Key && r.Scheme != nil && r.Scheme.Name == p.Scheme && !r.Unaffected
	}
	var hw []string
	told, adp := false, false
	for _, r := range rows {
		if !of(r) {
			continue
		}
		switch r.Origin {
		case RangeCNA:
			if len(r.Platforms) == 0 || !r.Unread && (!r.ModelOnly || !r.Complete) {
				return rows // a CNA row for every device, or a limit that is not the vendor's whole word
			}
			told = told || !r.Unread
			for _, h := range r.Platforms {
				if !slices.Contains(hw, h) {
					hw = append(hw, h)
				}
			}
		case RangeADP:
			adp = adp || len(r.Platforms) == 0
		}
	}
	if !told || !adp || !deviceFirmware(p) || !otherHardware(model, hw) {
		return rows
	}
	out := slices.Clone(rows)
	for i, r := range out {
		if !of(r) || r.Origin != RangeADP || len(r.Platforms) > 0 {
			continue
		}
		out[i].Platforms = slices.Clone(hw)
		if !r.Unread { // a row that reads: one of the CNA's complete model-limited rows (an unread one keeps being unread, of that hardware)
			out[i].ModelOnly, out[i].Complete = true, true
		}
	}
	return out
}

// vendorRowsOf is vendorRows with the row each span was read from (an NVD exact release read as its train: a row of v's origin).
func vendorRowsOf(a Asset, s Software, in swInfo, v Vuln) (*versionscheme.Scheme, []versionscheme.Span, []SchemedRange, string, productid.Product, statements) {
	return vendorRowsFor(a, s, in, v, false)
}

// vendorRowsFor is vendorRowsOf for the match (note false) or for the hardware note (note true: cnaHardware).
func vendorRowsFor(a Asset, s Software, in swInfo, v Vuln, note bool) (*versionscheme.Scheme, []versionscheme.Span, []SchemedRange, string, productid.Product, statements) {
	if len(v.Schemed) == 0 && len(v.Affected) == 0 || in.pkgBuilt() || distroBuilt(in) && linuxDistro(cmpOr(a.OS, in.osName)) != "" {
		return nil, nil, nil, "", productid.Product{}, statements{}
	}
	if len(v.Schemed) == 0 && !oracleNamed(v) { // the common case: nothing a scheme reads, no product lookup
		return nil, nil, nil, "", productid.Product{}, statements{}
	}
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	if !ok || p.Scheme == "" {
		return nil, nil, nil, "", productid.Product{}, statements{}
	}
	var spans []versionscheme.Span
	var rows []SchemedRange
	var scheme *versionscheme.Scheme
	st := statements{modelsTold: true}
	origin := ""
	for _, r := range cnaHardware(a, s, v, p, v.Schemed, note) {
		if r.Product != p.Key || r.Scheme == nil || r.Scheme.Name != p.Scheme {
			continue
		}
		if r.Unread {
			if hw := trustedModel(a, s); hw != "" && !v.exploited() && r.Scheme != nil && r.Scheme.Name == versionscheme.Junos.Name && len(r.Platforms) > 0 &&
				deviceFirmware(p) && otherHardware(hw, r.Platforms) && otherFamily(hw, r.Platforms) {
				// a row the reader could not keep, of hardware of other letters than the device's model (by its own SNMP answer): not
				// about it. otherHardware too: a model word of other letters may be a part the device carries ("MPC10E")
				for _, h := range r.Platforms {
					if !slices.Contains(st.setAside, h) {
						st.setAside = append(st.setAside, h)
					}
				}
				st.setAsideModel = hw
				continue
			}
			if r.Span.Words { // a row set aside for other hardware (above) never raises; any other unread row that also raises (feeds RangeScheme: a range read from words)
				st.raise = append(st.raise, r.Span)
				if st.scheme == nil {
					st.scheme = r.Scheme
				}
				if origin == "" || r.Origin == RangeCNA {
					origin = r.Origin
				}
			}
			st.unread, st.unreadLines = true, append(st.unreadLines, r.UnreadLine)
			continue
		}
		if fipsWithoutTheWord(r) {
			st.dropped = true
			continue
		}
		if r.ModelOnly && r.Complete && deviceFirmware(p) && otherHardware(a.Model, r.Platforms) {
			st.scheme = r.Scheme
			st.elsewhereRows = append(st.elsewhereRows, r)
			for _, h := range r.Platforms {
				if !slices.Contains(st.elsewhere, h) {
					st.elsewhere = append(st.elsewhere, h)
				}
			}
			if st.origin == "" || r.Origin == RangeCNA {
				st.origin = r.Origin
			}
			continue
		}
		if r.Unaffected || r.ModelOnly {
			if r.Unaffected {
				st.unaffected, st.unaffectedRows = append(st.unaffected, r.Span), append(st.unaffectedRows, r)
			} else {
				st.models, st.modelTold, st.modelRows = append(st.models, r.Span), append(st.modelTold, r.Complete), append(st.modelRows, r)
				st.modelsTold = st.modelsTold && r.Complete
			}
			if st.scheme = r.Scheme; st.origin == "" || r.Origin == RangeCNA {
				st.origin = r.Origin
			}
			continue
		}
		spans, scheme, st.spansTold, rows = append(spans, r.Span), r.Scheme, append(st.spansTold, r.Complete), append(rows, r)
		if origin == "" || r.Origin == RangeCNA {
			origin = r.Origin
		}
	}
	if p.Scheme == versionscheme.Java.Name {
		if tr := oracleTrains(v); len(tr) > 0 && scheme == nil {
			spans, scheme, origin = tr, versionscheme.Java, v.rangeOrigin()
			st.spansTold, st.listedOnly = make([]bool, len(tr)), true
			rows = make([]SchemedRange, len(tr))
			for i := range rows {
				rows[i] = SchemedRange{Product: p.Key, Scheme: versionscheme.Java, Span: tr[i], Origin: origin}
			}
		}
	}
	return scheme, spans, rows, origin, p, st
}

// oracleNamed says an NVD row of v names Oracle's Java SE (cpe:2.3:a:oracle:jdk or jre), read without parsing the whole name: as
// ParseCPEs read it while v's rows are the ones it read.
func oracleNamed(v Vuln) bool {
	if len(v.Affected) == 0 {
		return false
	}
	if len(v.oracleRows) == len(v.Affected) && &v.oracleRows[0] == &v.Affected[0] {
		return v.oracle
	}
	return oracleScan(v.Affected)
}

// oracleScan is oracleNamed of rows, read from their names.
func oracleScan(rows []Affected) bool {
	return slices.ContainsFunc(rows, func(af Affected) bool {
		return strings.Contains(af.CPE, ":oracle:jdk:") || strings.Contains(af.CPE, ":oracle:jre:")
	})
}

// oracleTrains reads Oracle's way of stating Java SE's affected versions: its critical patch update lists the newest affected release
// of each supported train ("Oracle Java SE: 8u411, 17.0.11, 21.0.3"; before 2016 "Java SE 7 Update 21 and earlier"), which NVD writes
// as exact versions (cpe:2.3:a:oracle:jdk:17.0.11, cpe:2.3:a:oracle:jre:1.8.0:update411, read by the Java scheme's CPERelease). Every
// earlier release of a listed train is affected too, so the newest listed release of each train is the span from the start of its
// train to it, included (an older one listed beside it, Java SE Embedded's 8u33 beside 8u45, is inside that span); a train Oracle
// does not list is not read here, nor a range, a row of a whole train ("1.8.0:*") or a row that does not read. The spans only ever say
// "affected" (statements.listedOnly): NVD's exact rows do not say a later release of the train is not affected (NVD's list can also
// stop before the newest release Oracle states).
func oracleTrains(v Vuln) (spans []versionscheme.Span) {
	newest := map[string]versionscheme.Version{}
	var trains []string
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
		ver, okVer := c.Version.Literal()
		upd := "*"
		switch {
		case c.Update.Kind == NA:
			upd = "-"
		case c.Update.Kind != Any:
			upd, _ = c.Update.Literal()
		}
		end, ok := versionscheme.Java.CPERelease(ver, upd)
		if !af.Range.IsZero() || !okVer || !ok {
			continue // a range, a whole train ("11.0", "1.8.0:*") or a row that does not read: not one release
		}
		if n, seen := newest[end.Train]; !seen {
			trains = append(trains, end.Train)
			newest[end.Train] = end
		} else if d, ok := versionscheme.Compare(end, n); ok && d > 0 {
			newest[end.Train] = end
		}
	}
	for _, t := range trains {
		end := newest[t]
		start := versionscheme.Version{Line: end.Line, Variant: end.Variant, LineStart: true, Train: end.Train, Label: end.Train, Display: end.Train}
		spans = append(spans, versionscheme.Span{Start: &start, End: &end, EndIncl: true})
	}
	return spans
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// schemeJudge reads the vendor's rows of v for software line s of device a: ok is true when they name the line's product, the scheme
// places the line's version (with the build the device states) and the rows name its release line, and the verdict is not "not
// comparable". The verdict is then the vendor's: affected (with the fixed release of the device's train, when the vendor states one)
// or not affected.
func schemeJudge(a Asset, s Software, in swInfo, v Vuln) (schemeRead, bool) {
	scheme, spans, rows, origin, p, st := vendorRowsOf(a, s, in, v)
	read := scheme
	if read == nil {
		read = st.scheme
	}
	if read == nil {
		return schemeRead{}, false
	}
	installed, ok := read.Installed(p.Canonical(in.ver), statedBuild(s))
	if !ok {
		return schemeRead{}, false
	}
	out := schemeRead{installed: installed, origin: origin, vendor: p.Vendor, product: cmpOr(p.Display, s.Display), scheme: read, spans: spans,
		spanRows: rows, st: st}
	// A row read from words raises only where no exact or unaffected row of the record speaks for the device's line: the vendor's
	// release notation outranks words. Where such rows exist the words row stays unread, and the rows below decide as they did.
	if inside(installed, st.raise) && !namesLine(spans, installed) && !namesLine(st.unaffected, installed) {
		out.verdict, out.raised = versionscheme.Verdict{State: versionscheme.Affected}, true
		return out, true
	}
	if scheme != nil && namesLine(spans, installed) {
		verdict := versionscheme.Judge(installed, spans)
		switch {
		case verdict.State == versionscheme.Affected:
			out.verdict = verdict
			return out, true
		case verdict.State == versionscheme.NotAffected && !st.listedOnly && trainCleared(installed, spans, st.spansTold) && !inside(installed, st.models):
			out.verdict = verdict
			return out, true
		}
		// not comparable, or "not affected" by release order only (the vendor's rows are silent on the device's own train: VMware's
		// U3 row missing while NVD lists 8.0 update_3; on a disagreement the affected side wins, so NVD's ranges decide), or only by a
		// list of exact releases that does not say what an unlisted release is (trainCleared), or inside a model-limited range: only
		// the vendor's statements below may still say "not affected"
	}
	// only Junos OS's numbering is read for where a branch starts (branchStart): another scheme's first release of a line is a build
	// number that reads as a release inside it, so the rule would close an older line the rows say nothing about
	// with no row for every device, the vendor's own model-limited rows say where the flaw came in on the hardware they name, and the
	// rest of the product is unaffected by the same record (modelsTold): a release older than each of their starts is not affected
	starts := spans
	if len(spans) == 0 && st.modelsTold {
		starts = st.models
	}
	if read == versionscheme.Junos && !st.unread && !namesLine(spans, installed) && !inside(installed, st.models) {
		if first, ok := olderThanEveryStart(installed, starts); ok && !nvdCovers(in, v) {
			out.verdict, out.before = versionscheme.Verdict{State: versionscheme.NotAffected}, first
			return out, true
		}
	}
	if notAffectedByStatements(installed, spans, st) && !nvdCovers(in, v) {
		out.verdict, out.stated, out.origin = versionscheme.Verdict{State: versionscheme.NotAffected}, true, cmpOr(st.origin, origin)
		return out, true
	}
	// every row of the vendor's own record is for other hardware than the device's model: the product is affected there only
	if len(st.elsewhere) > 0 && len(spans) == 0 && len(st.models) == 0 && !st.unread && (!nvdCovers(in, v) || otherHardwareOverNVD(a, s, in, v, st)) {
		out.verdict, out.elsewhere, out.origin = versionscheme.Verdict{State: versionscheme.NotAffected}, st.elsewhere, cmpOr(st.origin, origin)
		if hw := elsewhereModel(a, s, st); hw != "" && otherFamily(hw, st.elsewhere) { // the closing gate's: only hardware of other letters
			out.hardware = hw
		}
		return out, true
	}
	return schemeRead{}, false
}

// notAffectedByStatements says the vendor's statements prove installed not affected: it is inside a range the vendor states
// unaffected (for every device: feeds keeps no other) and inside none of the vendor's affected ranges, of every device or of some models; or it is outside
// every affected range, in a train one of them ends in, when some are model-limited (the vendor's word on the train, as schemeJudge
// reads its rows). Never "affected": a model-limited range does not say this device's model has the flaw.
// schemeJudge reads it only when no NVD row covers the version (nvdCovers).
func notAffectedByStatements(installed versionscheme.Version, spans []versionscheme.Span, st statements) bool {
	if inside(installed, spans) || inside(installed, st.models) {
		return false
	}
	if inside(installed, st.unaffected) {
		return true
	}
	if len(st.models) == 0 {
		return false
	}
	all := append(slices.Clone(spans), st.models...)
	told := append(slices.Clone(st.spansTold), st.modelTold...)
	return namesLine(all, installed) && trainCleared(installed, all, told)
}

// olderThanEveryStart says the version is older than the first release every one of the vendor's affected ranges starts at, and that
// first release is one inside its branch (Juniper's "23.2 versions from 23.2R2-S1 before 23.2R2-S5"): the vendor states where the flaw
// came in, so an older release is not affected. It returns that first release. Not when a range has no start ("all versions before
// 21.4R3-S9" reaches every older release: affected), when a start does not compare with the version (another variant), or when the
// first start is the start or first release of a branch ("24.2 before 24.2R2-S3"): a vendor lists only the branches it supports, so
// silence about an older branch is no statement (the line stays a question, olderLine).
func olderThanEveryStart(installed versionscheme.Version, spans []versionscheme.Span) (*versionscheme.Version, bool) {
	if len(spans) == 0 {
		return nil, false
	}
	var first *versionscheme.Version
	for _, sp := range spans {
		if sp.Start == nil {
			return nil, false
		}
		if oneRelease(sp) {
			return nil, false // one release (perhaps the newest affected update of a train), not where the flaw came in
		}
		c, ok := versionscheme.Compare(installed, *sp.Start)
		if !ok || c >= 0 {
			return nil, false
		}
		if first == nil {
			first = sp.Start
		} else if c, ok := versionscheme.Compare(*sp.Start, *first); ok && c < 0 {
			first = sp.Start
		}
	}
	if branchStart(*first) {
		return nil, false
	}
	return first, true
}

// branchStart says a range start is the start of a release branch or its first release ("24.2", "24.2R1", or a respin of it,
// "24.2R1.12"), not a release inside the branch where a flaw came in ("23.2R2-S1"). It reads Junos OS's builds: R<n>, S<m>, respin
// (the last number: the same release rebuilt).
func branchStart(v versionscheme.Version) bool {
	if v.LineStart {
		return true
	}
	if v.Rank != 0 || len(v.Build) == 0 {
		return v.Rank == 0 && len(v.Build) == 0
	}
	if v.Build[0] > 1 {
		return false
	}
	for _, b := range v.Build[1:max(1, len(v.Build)-1)] {
		if b != 0 {
			return false
		}
	}
	return true
}

// elsewhereModel is the device's model a vendor's record of other hardware may decide on (trustedModel), when the rows are Junos OS's
// (the one scheme whose vendor records name hardware so: Juniper's) and every one of them is of other hardware than it; "" otherwise.
func elsewhereModel(a Asset, s Software, st statements) string {
	hw := trustedModel(a, s)
	if hw == "" || st.scheme == nil || st.scheme.Name != versionscheme.Junos.Name || len(st.elsewhereRows) == 0 {
		return ""
	}
	for _, r := range st.elsewhereRows {
		if !otherHardware(hw, r.Platforms) {
			return ""
		}
	}
	return hw
}

// otherHardwareOverNVD says the vendor's own record of other hardware (st.elsewhere) decides although NVD's rows cover the version:
// NVD writes an OS affected on some hardware as the OS AND that hardware, and every row of it that covers the version names its
// hardware (read by a reader that keeps it: Affected.HardwareRead), none of which may be the device's model (hardwareMayBe), the model
// being one the device states in Vedette's own SNMP answer (elsewhereModel), and every hardware the record lists of other letters
// than it (otherFamily: the closing gate's own condition, so a pair the matcher stops detecting is one the gate closes). A row read
// before the reader kept the hardware, or one whose hardware may be the device's, still decides, and so does a record of the model's
// letters ("EX4100 Series" for an EX4200: a person decides). Never for an exploited CVE: it stays a finding, and a person decides.
func otherHardwareOverNVD(a Asset, s Software, in swInfo, v Vuln, st statements) bool {
	hw := elsewhereModel(a, s, st)
	if hw == "" || v.exploited() || !otherFamily(hw, st.elsewhere) {
		return false
	}
	w := v
	w.Affected = slices.DeleteFunc(slices.Clone(v.Affected), func(af Affected) bool {
		return af.HardwareRead && len(af.Hardware) > 0 && !hardwareMayBe(hw, af.Hardware)
	})
	return len(w.Affected) < len(v.Affected) && !nvdCovers(in, w)
}

// nvdCovers says one of NVD's affected rows (a range or an exact release) covers the line's version (decide: Yes). On a
// disagreement the affected side wins: the vendor's statements never close what NVD lists as affected, NVD's rows decide it.
func nvdCovers(in swInfo, v Vuln) bool {
	t, _, _, _ := decide(in, v, keyIDs(v))
	return t == Yes
}

// inside says installed is inside one of spans, each read alone (versionscheme.Judge on one span: its bounds, in release order).
func inside(installed versionscheme.Version, spans []versionscheme.Span) bool {
	return slices.ContainsFunc(spans, func(sp versionscheme.Span) bool {
		return versionscheme.Judge(installed, []versionscheme.Span{sp}).State == versionscheme.Affected
	})
}

// fipsWithoutTheWord says a NetScaler row ends at a plain 13.1 build of the 37 series ("13.1 lessThan 13.1-37.235"): Citrix's FIPS and
// NDcPP builds of 13.1 are that series (13.1-37.235 FIPS), while the plain line left it in 2022, so a recent row written so is the
// FIPS build without its word. Neither line can be told from it: the row is left out (versionscheme.Conflicts covers the case where a
// plain row of the same CVE ends elsewhere in 13.1), so it names no fix and decides nothing; NVD's ranges decide.
func fipsWithoutTheWord(r SchemedRange) bool {
	e := r.Span.End
	return r.Scheme.Name == versionscheme.NetScaler.Name && e != nil && e.Variant == "" && len(e.Line) == 2 && e.Line[0] == 13 && e.Line[1] == 1 &&
		len(e.Build) > 0 && e.Build[0] == 37
}

// trainCleared says the vendor's rows prove installed not affected by their word on its own release train: no span contains it, a
// span ends in its train (endsInTrain), and the proof does not rest on a list of exact releases the record leaves open. A row that is
// one release (oneRelease: "21.0.12", "8u501") is read two ways by vendors, and the record does not say which: the exact releases
// affected, or the newest affected release of the train (every earlier release of the train is affected too). A release of the train
// is closed only where both readings say "not affected":
//   - below a listed release of its train: only when the record states every unlisted version unaffected (told: defaultStatus
//     "unaffected" from the product's own CNA, SchemedRange.Complete) and shows it is an exact list, by listing two releases of the
//     train or a range of it beside the release;
//   - past every listed release of its train: when a range of the train ends at or before it (the vendor's stated fixed release), or
//     the record states every unlisted version unaffected;
//   - a train with only ranges: as their ends say (the vendor's fixed release of the train).
//
// told[i] is the word of spans[i]'s row on unlisted versions; a missing entry is false.
func trainCleared(installed versionscheme.Version, spans []versionscheme.Span, told []bool) bool {
	if !endsInTrain(spans, installed) || versionscheme.Judge(installed, spans).State != versionscheme.NotAffected {
		return false
	}
	var exact []versionscheme.Version // the distinct releases listed alone: one release in two rows (two models, two entries) is one
	bounded, ended, above, allTold := false, false, false, true
	for i, sp := range spans {
		if sp.End == nil || sp.End.LineStart || sp.End.Variant != installed.Variant || sp.End.Train != installed.Train {
			continue
		}
		c, ok := versionscheme.Compare(*sp.End, installed)
		if !oneRelease(sp) {
			bounded, ended = true, ended || ok && c <= 0 // ended: the range's end (a stated fixed release) is at or before installed
			continue
		}
		if !slices.ContainsFunc(exact, func(x versionscheme.Version) bool { d, ok := versionscheme.Compare(x, *sp.End); return ok && d == 0 }) {
			exact = append(exact, *sp.End)
		}
		allTold = allTold && i < len(told) && told[i]
		if !ok || c > 0 {
			above = true
		}
	}
	switch {
	case above:
		return allTold && (len(exact) >= 2 || bounded)
	case len(exact) == 0:
		return bounded
	}
	return allTold || ended
}

// oneRelease says a span is one release: its start and its included end are the same release.
func oneRelease(sp versionscheme.Span) bool {
	if sp.Start == nil || sp.End == nil || !sp.EndIncl {
		return false
	}
	c, ok := versionscheme.Compare(*sp.Start, *sp.End)
	return ok && c == 0
}

// endsInTrain says a span ends in v's own release train: the vendor states the fixed release of that very train, so a release past it
// is not affected by the vendor's word.
func endsInTrain(spans []versionscheme.Span, v versionscheme.Version) bool {
	return slices.ContainsFunc(spans, func(sp versionscheme.Span) bool {
		return sp.End != nil && !sp.End.LineStart && sp.End.Variant == v.Variant && sp.End.Train == v.Train
	})
}

// namesLine says a span starts or ends in the release line of v (same numbers, same variant), or starts before it (or has no start)
// and ends in a later line ("0 lessThan 21.2R3-S9" covers 20.4; the kernel's "2.6.12" lessThan "6.1.191" covers 5.0): the vendor
// speaks about that line, so its silence about a train of it means "not affected". A line no span reaches is left to the generic
// comparison.
func namesLine(spans []versionscheme.Span, v versionscheme.Version) bool {
	same := func(x *versionscheme.Version) bool {
		if x == nil || x.Variant != v.Variant || len(x.Line) != len(v.Line) {
			return false
		}
		for i := range x.Line {
			if x.Line[i] != v.Line[i] {
				return false
			}
		}
		return true
	}
	before := func(end *versionscheme.Version) bool { // a range from the first release on reaches the earlier lines too
		if end == nil || end.Variant != v.Variant {
			return false
		}
		for i := range min(len(end.Line), len(v.Line)) {
			if v.Line[i] != end.Line[i] {
				return v.Line[i] < end.Line[i]
			}
		}
		return false
	}
	after := func(start *versionscheme.Version) bool { // a range from an earlier line on reaches the later lines up to its end
		if start == nil || start.Variant != v.Variant {
			return false
		}
		for i := range min(len(start.Line), len(v.Line)) {
			if v.Line[i] != start.Line[i] {
				return v.Line[i] > start.Line[i]
			}
		}
		return false
	}
	for _, sp := range spans {
		if same(sp.Start) || same(sp.End) || (sp.Start == nil || after(sp.Start)) && before(sp.End) {
			return true
		}
	}
	return false
}

// schemeNames says v's vendor rows decide the line (schemeJudge reads them for its version): the match pass reads the entry for the
// row, as it does a row NVD's list names (viaNVD). Rows a scheme cannot place the line's version in leave the row to NVD's list.
func schemeNames(a Asset, s Software, in swInfo, v Vuln) bool {
	_, ok := schemeJudge(a, s, in, v)
	return ok
}

// schemeDecision is judge's reading of the vendor's rows: the tri-state, the range to name in the evidence (its end is the vendor's
// fixed release of the device's train), and the note of a proof.
func schemeDecision(a Asset, v Vuln, r schemeRead) (Tri, VersionRange, string) {
	t, within, note := schemeDecided(a, v, r)
	if t == No && len(r.st.setAside) > 0 { // the verdict rests on the device's model too: the history says so
		who := cmpNonEmpty(clean(r.vendor), "The vendor")
		said := fmt.Sprintf(" A row of %s's record that Vedette could not read, for %s only, was set aside: %s states its model %s in answer to Vedette's SNMP read.",
			who, clean(orList(r.st.setAside)), clean(a.Name), clean(r.st.setAsideModel))
		if i := strings.Index(note, " Vedette closed this by itself"); i >= 0 { // before the tail the closing note leaves out (proofReason)
			note = note[:i] + said + note[i:]
		} else {
			note += said
		}
	}
	return t, within, note
}

// schemeDecided is schemeDecision but for the rows set aside for the device's model.
func schemeDecided(a Asset, v Vuln, r schemeRead) (Tri, VersionRange, string) {
	release := releaseName(r.installed)
	who := clean(r.vendor)
	if who == "" {
		who = "The vendor"
	}
	switch r.verdict.State {
	case versionscheme.Affected:
		var within VersionRange
		if r.verdict.Fix != nil {
			within.EndExcl = releaseName(*r.verdict.Fix)
		}
		return Yes, within, ""
	case versionscheme.NotAffected:
		if r.before != nil {
			// who listed the ranges: the vendor's own record, or NVD when its rows are the ones read in the scheme
			lister, first := who, "the vendor lists"
			if r.origin == RangeNVD {
				lister, first = "NVD", "NVD lists"
			}
			return No, VersionRange{}, fmt.Sprintf("Not affected: %s lists the releases of %s that have %s starting from %s, and %s runs %s %s, older than the first affected release %s (%s). Vedette closed this by itself and reopens it if a later match says the device is affected.",
				lister, clean(r.product), v.CVE, clean(releaseName(*r.before)), clean(a.Name), clean(r.product), clean(release), first, clean(releaseName(*r.before)))
		}
		if len(r.elsewhere) > 0 {
			says := fmt.Sprintf("Vedette lists the model of %s as %s", clean(a.Name), clean(a.Model)) // whatever its source: a person, LLDP, a scan
			if r.hardware != "" {
				says = fmt.Sprintf("%s states its model %s in answer to Vedette's SNMP read", clean(a.Name), clean(r.hardware))
			}
			return No, VersionRange{}, fmt.Sprintf("Not affected: %s lists %s as affected by %s only on %s, and %s. Vedette closed this by itself and reopens it if a later match says the device is affected.",
				who, clean(r.product), v.CVE, clean(orList(r.elsewhere)), says)
		}
		if r.stated {
			return No, VersionRange{}, fmt.Sprintf("Not affected: %s states which releases of %s have %s, and %s runs %s %s, which is not one of them. Vedette closed this by itself and reopens it if a later match says the device is affected.",
				who, clean(r.product), v.CVE, clean(a.Name), clean(r.product), clean(release))
		}
		return No, VersionRange{}, fmt.Sprintf("Not affected: %s states the fixed release of each release train for %s, and %s runs %s %s, which is not affected. Vedette closed this by itself and reopens it if a later match says the device is affected.",
			who, v.CVE, clean(a.Name), clean(r.product), clean(release))
	}
	return Unknown, VersionRange{}, ""
}

// releaseName is a release as the vendor names it, with its build when the name does not say it ("8.0 U3d (build 24585383)").
func releaseName(v versionscheme.Version) string {
	if v.Display != "" {
		return v.Display
	}
	return v.Label
}

// schemeAffectedNote is the evidence of a finding the vendor's rows decide: the release the device runs and the vendor's fixed release
// of its train ("esx01 runs VMware ESXi 8.0 U2 (build 22380479). VMware fixed CVE-2025-22225 in 8.0 U2d (build 24585300) for this
// release train; ...").
func schemeAffectedNote(a Asset, s Software, in swInfo, v Vuln, within VersionRange) string {
	r, _ := schemeJudge(a, s, in, v)
	who := clean(r.vendor)
	if who == "" {
		who = "The vendor"
	}
	runs := fmt.Sprintf("%s runs %s %s", clean(a.Name), clean(r.product), clean(releaseName(r.installed)))
	if s.Source == "agent" {
		runs = fmt.Sprintf("The agent on %s reports %s %s installed", clean(a.Name), clean(r.product), clean(releaseName(r.installed)))
	}
	if within.EndExcl == "" {
		return fmt.Sprintf("%s. %s lists this release as affected by %s and states no fixed release for it yet"+suspectedClause, runs, who, v.CVE)
	}
	if f := r.verdict.Fix; f != nil && f.Train != r.installed.Train { // the nearest fix is in a later train: this train has none
		return fmt.Sprintf("%s. %s lists no fixed release of %s for this device's release train (%s); the nearest fixed release is %s, in release train %s, so this device has the flaw until it moves to that release or a later one.",
			runs, who, v.CVE, clean(r.installed.Train), clean(within.EndExcl), clean(f.Train))
	}
	return fmt.Sprintf("%s. %s fixed %s in %s for this release train, so this device has the flaw until it installs that release or a later one.", runs, who, v.CVE, clean(within.EndExcl))
}
