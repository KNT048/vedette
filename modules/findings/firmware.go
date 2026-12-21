package findings

import (
	"slices"
	"strings"
	"sync"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// The firmware a device announces about itself and no row of network-os.json reads ("Grandstream GXP1610 firmware 1.0.4.152") is a line of
// the device like any other (inventory writes it: productid ReadOwnFirmware, the maker's firmware with no model in its name), and every CVE
// that names that device is compared with it, for every maker, by one rule and no row per product:
//   - the model is the one the device's record gives at match time, when a statement of the device reads as that model's firmware
//     (productid DeriveStatement: a text that names another model, "HPE iLO 4" on a ProLiant server, is not); a model that changes
//     changes what is compared, never the line, so no finding closes because a source named another model;
//   - the line counts as the device's own word when the statement it was read from is the device's: on its maker's card (a frame names
//     any MAC; productid Statement.OnCard), or its answer to Vedette's own SNMP read (firmwareStated; inventory INV-44, INV-4c);
//   - a row names the device when its vendor is the line's maker (productid SameMaker, a reviewed class such as hp and hpe), its part is
//     an operating system or firmware (o) or a CVE record's (any), never hardware (h) or an application, and its product is the model
//     itself as NVD's "<model>_firmware" or a CVE record's "<model>" (productid MatchModel): an NVD family written as grammar
//     ("ds-2cd2021g1-i\(w\)") is the models it spells; a series or a pattern the model may belong to is not the model (a question, never
//     a finding), and a model that holds another's characters is nothing;
//   - NVD's list of the hardware the row runs on, when feeds read it, must hold the model, and a range is compared only when the version
//     and each bound are written in one notation (versionscheme SameShape); else the row says nothing to any reader (fwUnread);
//   - a row of every version is no finding unless the CVE is on an exploited list.

// fwName is the names of a derived firmware line: its maker, its model and the maker's spellings.
type fwName struct {
	maker, model string
	spell        map[string]bool // normalised spellings of the maker (productid MakerSpellings)
	vendors      sync.Map        // raw vendor name -> whether it is the maker (vendorIs): a scope asks it of every product of the catalogue
}

// ownFirmware says line s is the firmware a device states about itself that no row of network-os.json reads, as inventory writes it
// (productid ReadOwnFirmware): the maker's brand and its firmware product ("grandstream", "grandstream firmware"), no CPE, read from the
// device's statement (an announcement, its SNMP answer or its answer to the box's question; a person's correction of it keeps that
// source as the one it replaces).
func ownFirmware(s Software) bool {
	src := s.Source
	if src == "manual" {
		src = s.ReportedSource
	}
	return s.CPE == "" && (src == "passive" || src == "snmp" || src == "ask") && productid.IsOwnFirmware(s.Vendor, s.Product)
}

// firmwareName is the names of line s of device a when s is the firmware the device states about itself (ownFirmware): its maker and
// the model the device's record gives now, when a statement of the device reads as that model's firmware (productid DeriveStatement: a
// model of a sane length, a text that names no other model). The line holds no model, so a model that changes changes what is
// compared, never the line. nil for every other line, and for a firmware line no statement of the record's model reads: it is compared
// with nothing, and nothing closes from it.
func firmwareName(a Asset, s Software) *fwName {
	if a.Model == "" || !ownFirmware(s) {
		return nil
	}
	if !modelStated(a, s) {
		return nil
	}
	f := &fwName{maker: s.Vendor, model: strings.TrimSpace(a.Model), spell: map[string]bool{}}
	for _, sp := range productid.MakerSpellings(s.Vendor) {
		f.spell[sp] = true
	}
	if len(f.spell) == 0 {
		return nil
	}
	return f
}

// modelStated says a statement of device a (its SNMP answer or an announcement) reads as the firmware of line s for the model its record
// gives (productid DeriveStatement, the line's product).
func modelStated(a Asset, s Software) bool {
	reads := func(text string) bool {
		st, ok := productid.DeriveStatement(s.Vendor, a.Model, text)
		return ok && strings.EqualFold(st.Product.Product, strings.TrimSpace(s.Product))
	}
	return a.SNMPOS != "" && reads(a.SNMPOS) || slices.ContainsFunc(a.StatedOS, func(st Announcement) bool { return reads(st.OS) }) ||
		slices.ContainsFunc(a.AskedOS, func(st Announcement) bool { return reads(st.OS) })
}

// firmwareStated says whether line s is the very firmware device a states about itself: a statement the device made that reads as s
// (same maker, the record's model, same version): its answer to Vedette's own SNMP read, its answer to the box's firmware read
// (AskedOS), or an announcement on the card of its maker. Each is the device's word: the line is stated, never a trusted reading.
func firmwareStated(a Asset, s Software) bool {
	if firmwareName(a, s) == nil {
		return false
	}
	ver := strings.ToLower(strings.TrimSpace(s.Version))
	if ver == "" {
		return false
	}
	reads := func(text string) (productid.Statement, bool) {
		st, ok := productid.DeriveStatement(s.Vendor, a.Model, text)
		return st, ok && strings.EqualFold(st.Product.Product, strings.TrimSpace(s.Product)) && strings.ToLower(st.Version) == ver
	}
	if a.SNMPOS != "" {
		if _, ok := reads(a.SNMPOS); ok {
			return true
		}
	}
	for _, st := range a.StatedOS {
		if d, ok := reads(st.OS); ok && d.OnCard(a.MAC) {
			return true
		}
	}
	for _, st := range a.AskedOS { // its answer to the box's question at its own address and card (inventory INV-71): no card check
		if _, ok := reads(st.OS); ok {
			return true
		}
	}
	return false
}

// firmwareIDs is the names a derived firmware line is known by: one identity that every row naming the device matches (fwName.applies).
func firmwareIDs(a Asset, s Software) []identity {
	if f := firmwareName(a, s); f != nil {
		return []identity{{fw: f}}
	}
	return nil
}

// firmwareVendors are the spellings of the maker's vendor name of a derived firmware line, normalised: the entries that name any of
// them are candidates for the line.
func firmwareVendors(s Software) []string {
	if !ownFirmware(s) {
		return nil
	}
	return productid.MakerSpellings(s.Vendor)
}

// vendorIs says whether a row's raw vendor name is the maker's.
func (f *fwName) vendorIs(vendor string) bool {
	if vendor == "" {
		return false
	}
	if v, ok := f.vendors.Load(vendor); ok {
		return v.(bool)
	}
	is := f.spell[productid.Norm(vendor)] || productid.SameMaker(f.maker, vendor)
	f.vendors.Store(vendor, is)
	return is
}

// applies says whether configuration c is about the device: match when it names the model itself, known false when it names a series
// or a pattern the model may belong to (the row may be about the device, and no more is known).
func (f *fwName) applies(c CPE) (match, known bool) {
	if c.Part.Kind != Any && c.Part.Kind != Value {
		return false, true
	}
	if c.Part.Kind == Value && c.Part.Value != "o" {
		return false, true // hardware and applications are not the device's firmware
	}
	if c.Vendor.Kind != Value || c.Product.Kind != Value {
		return false, true
	}
	if v, ok := c.Vendor.Literal(); !ok || !f.vendorIs(v) {
		return false, true
	}
	v, _ := c.Vendor.Literal()
	switch productid.MatchModelOf(v, f.model, c.Product.Value) { // the model's grammar, or the short name NVD's dictionary gives it
	case productid.ModelExact:
		return true, true
	case productid.ModelSeries:
		return false, false
	}
	return false, true
}

// fwOf is the derived firmware name among a line's identities, nil when it has none.
func fwOf(ids []identity) *fwName {
	for _, i := range ids {
		if i.fw != nil {
			return i.fw
		}
	}
	return nil
}

// firmwareRow judges NVD or record row af (parsed c) for a derived firmware line; ok is false when the line is not one or the row does not
// name its model (the generic rules read it). A row the line's version cannot be compared with by shape, one whose hardware list does
// not hold the model, and a row of every version that no exploited list names are Unknown: no finding is drawn from them.
func (in swInfo) firmwareRow(c CPE, af Affected, ver string, sib *siblings) (Tri, bool) {
	f := fwOf(in.ids)
	if f == nil {
		return No, false
	}
	if own, _ := f.applies(c); !own {
		return No, false
	}
	if f.unread(c, af, ver) {
		return Unknown, true
	}
	r := af.Range
	// a row of every version: NVD's (no range, any version) or a CVE record's (from 0, no end)
	everyFrom0 := r.StartExcl == "" && r.EndIncl == "" && r.EndExcl == "" && zeroStart(r.StartIncl) // "0", "0.0": every version
	if (r.IsZero() && c.Version.Kind == Any || everyFrom0) && (sib == nil || sib.v == nil || !sib.v.listed()) {
		return Unknown, true
	}
	if r.IsZero() {
		return No, false
	}
	if _, noted := notedScheme(c, r, ver); noted || readable(ver, r) { // the maker's notation (notation.go) or the generic comparison decides
		return No, false
	}
	return in.shapedRange(ver, r) // a notation the generic comparison does not read, in one shape: its numbers, with equal codes
}

// unread says row af (parsed c), which names the model of f, cannot be read against the line's version ver: NVD's list of the hardware
// it runs on, when feeds read it, does not hold the model, or a bound (or the one version the row names) is written in another notation
// than ver (versionscheme.SameShape).
func (f *fwName) unread(c CPE, af Affected, ver string) bool {
	if af.HardwareRead && len(af.Hardware) > 0 && !slices.ContainsFunc(af.Hardware, f.hardwareHolds) {
		return true
	}
	return otherNotation(c, af, ver)
}

// otherNotation says a bound of row af (parsed c), or the one version it names, is written in another notation than ver
// (versionscheme.SameShape) and no notation of the row's maker reads them both (notedReads): the row cannot be read against the line,
// though it may be about it.
func otherNotation(c CPE, af Affected, ver string) bool {
	r := af.Range
	if notedReads(c, r, ver) { // the maker's notation reads both (notation.go): one notation, whatever the shapes
		return false
	}
	if r.IsZero() {
		lit, ok := c.Version.Literal()
		return c.Version.Kind == Value && ok && !versionscheme.SameShape(ver, lit)
	}
	for i, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if i < 2 && zeroStart(b) {
			continue // a start of 0: the CVE format's first version of every notation, no bound written in one
		}
		if b != "" && !versionscheme.SameShape(ver, b) {
			return true
		}
	}
	return false
}

// fwNotationUnread says row af (parsed c) names the line's derived firmware, NVD's hardware list (when read) holds its model, and the row
// is written in another notation than the line (otherNotation): a row that may be about the device and cannot be read, so the closing
// gate takes no proof from the other rows beside it. A row whose hardware list leaves the model out is about other hardware, not this.
func (in swInfo) fwNotationUnread(c CPE, af Affected) bool {
	f := fwOf(in.ids)
	if f == nil {
		return false
	}
	if own, _ := f.applies(c); !own {
		return false
	}
	if af.HardwareRead && len(af.Hardware) > 0 && !slices.ContainsFunc(af.Hardware, f.hardwareHolds) {
		return false
	}
	return otherNotation(c, af, in.ver)
}

// zeroStart says start bound b is 0 written in any number of groups ("0", "0.0", "0.0.0"): the CVE format's "from the first version",
// which is a bound of no notation, so the line's own notation needs no agreeing with it.
func zeroStart(b string) bool {
	b = strings.TrimSpace(b)
	return strings.Contains(b, "0") && strings.Trim(b, "0.") == "" && !strings.HasPrefix(b, ".") && !strings.HasSuffix(b, ".")
}

// fwUnread says row af (parsed c) names the line's derived firmware (fwName.applies) and cannot be read against its version
// (fwName.unread). Such a row may be about the device, and nothing more is known: entryFor and owns refuse it, so no reader, the
// closing gate's proofs included, draws anything from a row the matcher does not read.
func (in swInfo) fwUnread(c CPE, af Affected) bool {
	f := fwOf(in.ids)
	if f == nil {
		return false
	}
	if own, _ := f.applies(c); !own {
		return false
	}
	return f.unread(c, af, in.ver)
}

// owns is appliesTo of row af (parsed c) for the line's own names, a row only a kind fold names as foldReach reads it (ownsNamed), except a
// row of its derived firmware it cannot be read against (fwUnread): that row is not known to be about it or not.
func (in swInfo) owns(c CPE, af Affected) (own, known bool) {
	if in.fwUnread(c, af) {
		return false, false
	}
	return in.ownsNamed(c, af)
}

// readable says the generic version comparison reads the version and every bound of r.
func readable(ver string, r VersionRange) bool {
	for _, b := range []string{ver, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b != "" && !versionKnown(b) {
			return false
		}
	}
	return true
}

// shapedRange says whether ver is inside r by the notation both are written in (versionscheme.CompareShaped): Yes inside, No outside, Unknown
// when a bound is of another train or code. Only a row the generic comparison does not read reaches it.
func (in swInfo) shapedRange(ver string, r VersionRange) (Tri, bool) {
	inside := true
	for i, b := range []struct {
		v  string
		ok func(int) bool
	}{
		{r.StartIncl, func(c int) bool { return c >= 0 }}, {r.StartExcl, func(c int) bool { return c > 0 }},
		{r.EndIncl, func(c int) bool { return c <= 0 }}, {r.EndExcl, func(c int) bool { return c < 0 }},
	} {
		if b.v == "" || i < 2 && zeroStart(b.v) { // a start of 0 is the first version of every notation
			continue
		}
		c, ok := versionscheme.CompareShaped(ver, b.v)
		if !ok {
			return Unknown, true
		}
		inside = inside && b.ok(c)
	}
	if inside {
		return Yes, true
	}
	return No, true
}

// hardwareHolds says whether an entry of NVD's hardware list ("grandstream:gxp1610", "*" for more than feeds keeps) is the model.
func (f *fwName) hardwareHolds(entry string) bool {
	if entry == "*" {
		return true
	}
	v, p, ok := strings.Cut(entry, ":")
	return ok && f.vendorIs(v) && productid.MatchModelOf(v, f.model, p) == productid.ModelExact
}

// scopeNames is the firmware lines of a scope (MatchScope.fw) by maker: which catalogue products the devices' firmware may be. A site
// of many devices of a few models costs per maker and model, not per device: each maker's verdict on a catalogue vendor is read once
// (one fwName's memo, vendorIs), and each model once.
type scopeNames map[string]*scopeMaker

// scopeMaker is one maker's firmware lines of a scope: a name of the maker (its spellings and the memo of vendor verdicts) and the
// distinct models (by ModelToken).
type scopeMaker struct {
	f      *fwName
	models map[string]string // ModelToken -> model
}

// add puts firmware name f in the scope.
func (sn scopeNames) add(f *fwName) {
	m := sn[f.maker]
	if m == nil {
		m = &scopeMaker{f: f, models: map[string]string{}}
		sn[f.maker] = m
	}
	if tok := productid.ModelToken(f.model); tok != "" {
		if _, ok := m.models[tok]; !ok {
			m.models[tok] = f.model
		}
	}
}

// keeps says whether the catalogue product a range names (a CPE's vendor and product as stored, or a record's) is one of the devices'
// firmware lines' models.
func (sn scopeNames) keeps(vendor, product string) bool {
	if len(sn) == 0 {
		return false
	}
	vendor = strings.ReplaceAll(vendor, `\`, "")
	for _, m := range sn {
		if !m.f.vendorIs(vendor) {
			continue
		}
		for _, model := range m.models {
			if productid.MatchModelOf(vendor, model, product) != productid.ModelNone {
				return true
			}
		}
	}
	return false
}

// fwApplies is appliesTo for a configuration that names its vendor or product with ANY, NA or a wildcard: only the device's own firmware
// names are read from it (a row "ds-2cd*" may be about a device's model: not known), every other identity is unknown as before.
func fwApplies(c CPE, ids []identity) (match, known bool) {
	for _, i := range ids {
		if i.fw == nil {
			continue
		}
		if m, k := i.fw.applies(c); m {
			return true, true
		} else if !k {
			return false, false
		}
	}
	return false, false
}

// withMakerCandidates adds, for each derived firmware line of sws, the entries whose NVD or record rows name a vendor that is the line's
// maker under another spelling than the line's own (productid SameMaker: "prosoft-technology" for "prosoft", "hpe" for "hp"): the
// candidates nvdCandidatesOf finds are the entries that write the vendor exactly as the line does.
func withMakerCandidates(sws []Software, vulns []Vuln, out []map[int]bool) []map[int]bool {
	for i, s := range sws {
		if len(firmwareVendors(s)) == 0 {
			continue
		}
		same := map[string]bool{} // the verdict per distinct vendor spelling
		for vi, v := range vulns {
			for _, vn := range entryVendors(v) {
				ok, seen := same[vn]
				if !seen {
					ok = productid.SameMaker(s.Vendor, vn)
					same[vn] = ok
				}
				if ok {
					if out[i] == nil {
						out[i] = map[int]bool{}
					}
					out[i][vi] = true
					break
				}
			}
		}
	}
	return out
}

// vendorsOf are the vendors of the set that are the maker of firmware line f (cached for the pass's set).
func (m *matchSet) vendorsOf(f *fwName) []string {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	if m.fwVendors == nil {
		m.fwVendors = map[string][]string{}
	}
	if l, ok := m.fwVendors[f.maker]; ok {
		return l
	}
	var l []string
	for vn := range m.byVendor {
		if f.vendorIs(vn) {
			l = append(l, vn)
		}
	}
	slices.Sort(l)
	m.fwVendors[f.maker] = l
	return l
}

// withKindKEV gives the own-firmware lines of a device the exploited-list names the curated catalogue gives the maker's devices of the
// device's kind (productid.KindKEV), as a person's pick of such a catalogue product would: a line the device states about itself names
// no product an exploited list knows, and NVD lists a flaw of a maker's whole product line for some models only. They are matched as a
// pick's keys are (keyedTo), with the same unconfirmed wording when NVD lists other models; the exact model's rows still decide first,
// and only exploited-list names are added, never an ordinary CVE's range. The device is copied; its stored lines are not changed.
func withKindKEV(a Asset) Asset {
	if a.Kind == "" {
		return a
	}
	var rows []Software
	for i, s := range a.Software {
		if len(s.KevKeys) > 0 || !ownFirmware(s) {
			continue
		}
		keys := productid.KindKEV(s.Vendor, a.Kind)
		if len(keys) == 0 {
			continue
		}
		if rows == nil {
			rows = slices.Clone(a.Software)
		}
		rows[i].KevKeys = keys
	}
	if rows != nil {
		a.Software = rows
	}
	return a
}
