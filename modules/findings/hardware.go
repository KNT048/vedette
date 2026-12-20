package findings

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Hardware a CVE record limits a row to. A vendor's record of a device's operating system names the hardware an affected range
// holds on (CVE JSON 5 affected[].platforms: "QRX Series", "MZ Series with SPC3", "ZX4100", "ZX4300-MP (Multigigabit)"). The device
// states its model ("ZX4200-48T"). The names are read by their shape only, never from a list of products: a family is letters
// followed by "Series"; a model is letters and a number ("ZX4100"), a numbered series a model number followed by "Series" ("QRX 5000
// Series", "MZ10k Series": k for thousands). A round number alone ("ZX4000") may name a series too, unless the same list names other
// models inside it one by one ("ZX4100", "ZX4400" beside it): then it is one model. A device's model belongs to a family with its
// letters, to a model with its letters and number, to a series with its letters and a number that starts with the series' digits
// before its trailing zeros. Letters one inside the other ("vQRX" and "QRX") are not told apart. Letters are a name's only when they
// hold two capitals at least ("QRX", "vQRX"; not "All Series"), and "all" in any case is never a name ("ALL Series"). A model word without "Series" whose letters are none of the device's
// ("MPC10E" beside a ZX480) may be a part the device carries (a line card, a module), not other hardware, so it never rules the device
// out, and neither does a part named after the hardware it fits ("ZX2K-MPC11E"). x stands for any digit ("ZX92xx"). A parenthesis or a
// "with" qualifier is read only when it names no hardware outside the platform (remarkOf). A device that states a word of letters and
// digits that is not read ("Q9K-C93180YC", "ZX10K3") has no known model. Anything else ("Linux", "Cloud", "Tablet 17", a name with a blank before its number and no "Series") is not
// read, and a row naming such a platform may be the device's.

// hardwareName is a family or a model as a record or a device names it: letters, and a number ("" for a family).
type hardwareName struct {
	letters, number string
	series          bool // "Series" follows the number: every model whose number starts with its digits
}

var (
	// deviceModelRE is a model word of what a device states ("Acme Networks ZX4200-48T": ZX, 4200). A number written with k
	// ("ZX10K3") is not read.
	deviceModelRE = regexp.MustCompile(`^([A-Za-z]{1,12})-?([0-9]{2,6})(?:[^0-9kK]|$)`)
	familyNameRE  = regexp.MustCompile(`^[A-Za-z]{1,12}$`)
	// modelNameRE is a model or numbered series word: letters, an optional hyphen, a number (k for thousands), the rest of the word.
	modelNameRE = regexp.MustCompile(`^([A-Za-z]{1,12})-?([0-9]{1,6})([kK]?)([A-Za-z0-9-]*)$`)
	// moreModelsRE is another model number after a hyphen in the rest of a model word ("QRX5400-5600-5800"): a list of models, not one
	// model's variant ("-48T", "-128C").
	moreModelsRE = regexp.MustCompile(`-[0-9]{3,}(?:-|$)`)
	// partRE is a part's own name in the rest of a model word ("ZX2K-MPC11E": a line card that fits the ZX2K), not a variant suffix
	// ("-48T", "-40XS", "-MP").
	partRE = regexp.MustCompile(`-[A-Za-z]{2,}[0-9]`)
	// anyDigitRE is x for any digit after a model number ("ZX92xx": the ZX9200 series).
	anyDigitRE = regexp.MustCompile(`^[xX]+(?:-|$)`)
	// spacedSeriesRE is a numbered series written with a blank ("QRX 5000"), read only before "Series".
	spacedSeriesRE = regexp.MustCompile(`^([A-Za-z]{1,12}) ([0-9]{1,6})([kK]?)$`)
	parenRE        = regexp.MustCompile(`\s*\(([^()]{0,80})\)\s*$`)
	capitalsRE     = regexp.MustCompile(`[A-Z].*[A-Z]`)
	// seriesRE is "Series" at the end of a platform, or followed by one "with" qualifier ("with SPC3"): any other text after it may
	// name more hardware ("QRX Series and NX250"), so such a platform is not read.
	seriesRE = regexp.MustCompile(`\s+Series(?:\s+with\s+([A-Za-z0-9-]{1,40}))?$`)
)

// deviceModels are the model words a device states, read as hardware names ("Chassis AB12 ZX4200": AB12 and ZX4200; at most 16):
// any of them may be the device's model. None when it states no word with a number, or a word of letters and digits that is not read
// ("Q9K-C93180YC", "ZX10K3"): that word may be its model.
func deviceModels(model string) []hardwareName {
	var out []hardwareName
	for _, w := range strings.FieldsFunc(model, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' }) {
		m := deviceModelRE.FindStringSubmatch(w)
		if m == nil {
			if strings.ContainsFunc(w, unicode.IsLetter) && strings.ContainsFunc(w, unicode.IsDigit) {
				return nil
			}
			continue
		}
		out = append(out, hardwareName{letters: strings.ToLower(m[1]), number: strings.TrimLeft(m[2], "0")})
		if len(out) == 16 {
			break
		}
	}
	return out
}

// platformHardware reads one platform of a record row as a family or a model; ok is false for a name of another shape.
func platformHardware(p string) (hardwareName, bool) {
	p = strings.Join(strings.Fields(p), " ")
	var remark string
	if m := parenRE.FindStringSubmatchIndex(p); m != nil {
		remark, p = p[m[2]:m[3]], p[:m[0]]
	}
	h, with, ok := platformShape(p)
	if !ok || !capitalsRE.MatchString(h.letters) || strings.EqualFold(h.letters, "all") ||
		!remarkOf(h, remark, true) || !remarkOf(h, with, false) {
		return hardwareName{}, false
	}
	h.letters = strings.ToLower(h.letters)
	return h, true
}

// remarkOf says a parenthesis or a "with" qualifier of a platform names no hardware outside it ("(Multigigabit)", "(QRX300)" after
// "QRX Series", "with SPC3"): every model word in it is the platform's own ("(also ZX4600)" after "ZX4300" is not). A parenthesis
// (paren) may list more, so in it a word of capitals is a family ("(and NX)", "(SPC3)") that must be the platform's own too, and so
// must "Series"; a "with" qualifier names the part the platform carries ("with SPC3", "with QRX-SPC3").
func remarkOf(h hardwareName, remark string, paren bool) bool {
	if paren && strings.Contains(strings.ToLower(remark), "series") {
		return false
	}
	for _, w := range strings.FieldsFunc(remark, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' }) {
		if o, _, ok := platformShape(w); ok && o.number != "" {
			inside := h.number == "" || o.number == h.number || h.series && strings.HasPrefix(o.number, strings.TrimRight(h.number, "0"))
			if !strings.EqualFold(o.letters, h.letters) || !inside {
				return false
			}
		} else if paren && capitalsRE.MatchString(w) {
			letters := strings.ToLower(strings.FieldsFunc(w, func(r rune) bool { return !unicode.IsLetter(r) })[0])
			if h.number != "" || !related(hardwareName{letters: letters}, hardwareName{letters: strings.ToLower(h.letters)}) {
				return false
			}
		}
	}
	return true
}

// platformShape reads a platform without its parenthesis as a family or a model, its letters as written, and the word of a "with"
// qualifier after "Series".
func platformShape(p string) (h hardwareName, with string, ok bool) {
	series := false
	if loc := seriesRE.FindStringSubmatchIndex(p); loc != nil {
		if loc[2] >= 0 {
			with = p[loc[2]:loc[3]]
		}
		series, p = true, p[:loc[0]]
	}
	if series && familyNameRE.MatchString(p) {
		return hardwareName{letters: p}, with, true
	}
	m := modelNameRE.FindStringSubmatch(p)
	if m == nil && series {
		m = spacedSeriesRE.FindStringSubmatch(p)
	}
	if m == nil || len(m) > 4 && (moreModelsRE.MatchString(m[4]) || partRE.MatchString(m[4])) {
		return hardwareName{}, "", false
	}
	if len(m) > 4 && anyDigitRE.MatchString(m[4]) {
		series = true
	}
	number := strings.TrimLeft(m[2], "0")
	if m[3] != "" {
		number += "000"
	} else if len(m[2]) < 2 {
		return hardwareName{}, "", false
	}
	if number == "" {
		return hardwareName{}, "", false
	}
	return hardwareName{letters: m[1], number: number, series: series}, with, true
}

// otherHardware says every platform a record row is limited to names hardware the device's model is not: the row is not about the
// device. False when the model is not known, a platform is not read (hardware rules above), or any platform may be the device's.
func otherHardware(model string, platforms []string) bool {
	devs := deviceModels(model)
	if len(devs) == 0 || len(platforms) == 0 {
		return false
	}
	names := make([]hardwareName, 0, len(platforms))
	for _, p := range platforms {
		h, ok := platformHardware(p)
		if !ok || h.number != "" && !h.series && !slices.ContainsFunc(devs, func(dev hardwareName) bool { return related(dev, h) }) {
			return false // not read, or a model word of other letters: it may name a part the device carries
		}
		names = append(names, h)
	}
	return !slices.ContainsFunc(devs, func(dev hardwareName) bool {
		return slices.ContainsFunc(names, func(h hardwareName) bool { return mayBe(dev, h, names) })
	})
}

// related says the letters of the device's model and of hardware h may be one line: equal, or one inside the other.
func related(dev, h hardwareName) bool {
	return strings.Contains(dev.letters, h.letters) || strings.Contains(h.letters, dev.letters)
}

// mayBe says the device's model may be hardware h of the list names.
func mayBe(dev, h hardwareName, names []hardwareName) bool {
	if dev.letters != h.letters {
		return related(dev, h)
	}
	if h.number == "" || dev.number == h.number {
		return true
	}
	digits := strings.TrimRight(h.number, "0")
	if !h.series && (len(digits) == len(h.number) || listsInside(h, digits, names)) {
		return false // one model
	}
	return strings.HasPrefix(dev.number, digits)
}

// listsInside says names lists another model of h's letters whose number starts with digits: h is one model of a list, not a series.
func listsInside(h hardwareName, digits string, names []hardwareName) bool {
	return slices.ContainsFunc(names, func(o hardwareName) bool {
		return o.letters == h.letters && o.number != "" && o.number != h.number && strings.HasPrefix(o.number, digits)
	})
}

// deviceFirmware says a product is an operating system or firmware (an NVD name of part o or h): a record's hardware of its rows is
// the hardware the device itself is, so the device's model can be read against it. An application's platforms say where it is
// installed, never what the device is.
func deviceFirmware(p productid.Product) bool {
	return slices.ContainsFunc(p.CPEs, func(c productid.CPEName) bool { return c.Part == "o" || c.Part == "h" })
}

// sameAnswer is how far apart two observations of one SNMP answer of the device may be dated (its OS and its model are read in one
// walk of the device).
const sameAnswer = 2 * time.Minute

// stackRE matches a model that names a Virtual Chassis, a Virtual Chassis Fabric or a stack ("EX4200-VC", "Virtual Chassis"): its
// members may be of other models than the one it states.
var stackRE = regexp.MustCompile(`(?i)(^|[^a-z0-9])vcf?([^a-z0-9]|$)|virtual[ -]?chassis|\bstack`)

// trustedModel is the device's model a vendor's record of other hardware may decide on for its OS line s: the model the device
// stated in answer to Vedette's own SNMP read of its address (Asset.SNMPModel), in the same answer as its OS (SNMPOS, dated within
// sameAnswer), that OS stating the line's version, with no person's OS correction standing, and naming one chassis (a Virtual
// Chassis or a stack, or more than one model word: no model). A model an LLDP frame, an mDNS or an SSDP answer states (passive) is
// never one: any host on the wire can send it. "" when there is none.
func trustedModel(a Asset, s Software) string {
	d := a.SNMPModelAt.Sub(a.SNMPOSAt)
	switch {
	case a.SNMPModel == "" || a.SNMPOS == "" || a.SNMPModelAt.IsZero() || a.SNMPOSAt.IsZero() || !deviceSays(a):
		return ""
	case !a.modelFresh: // an answer older than SNMPFresh at the match's time (a replaced device that stopped answering), or no time
		return ""
	case d > sameAnswer || d < -sameAnswer: // not read in the same answer
		return ""
	case !statesVersion(a.SNMPOS, s.Version): // the line is not the version that answer states
		return ""
	case stackRE.MatchString(a.SNMPModel) || len(deviceModels(a.SNMPModel)) != 1:
		return ""
	case hybridModel(deviceModels(a.SNMPModel)[0]):
		return ""
	}
	return a.SNMPModel
}

// atNow is a as a match at now reads it: whether Vedette's own SNMP answer stating its model is recent enough (snmpFresh) for
// trustedModel. A device that stopped answering for longer is read as stating no model a record of other hardware may decide on: its
// findings of such records open again.
func (a Asset) atNow(now time.Time) Asset {
	a.modelFresh = !now.IsZero() && snmpFresh(a.SNMPModelAt, now) // a read at no time trusts no answer, whatever its age
	return a
}

// The Junos lines built on one another's hardware, a short list kept by hand with its reason (the names say nothing of it): the
// EX9200 and EX9250 carry the MX Series' Trio line cards (MPC), and the EX4600 and EX4650 are built on QFX5100 and QFX5120 hardware.
// A model of the EX side never rules out a record of other hardware (hybridModel); a model of the other side is never ruled out by a
// record naming the EX side, or the EX Series as a whole (twinLines).

// hybridModel says the device's model, as read (deviceModels), is an EX9200, EX9250, EX4600 or EX4650.
func hybridModel(dev hardwareName) bool {
	return dev.letters == "ex" && len(dev.number) == 4 && (strings.HasPrefix(dev.number, "92") || strings.HasPrefix(dev.number, "46"))
}

// twinLines says a record's hardware h may hold on the device's model dev through the hardware the lines share: dev a QFX5100 or
// QFX5120 and h the EX Series or a model or series that may be an EX4600 or EX4650; dev an MX and h the EX Series or one that may be
// an EX9200 or EX9250.
func twinLines(dev, h hardwareName) bool {
	exLine := func(prefix string) bool {
		lead := strings.TrimRight(h.number, "0") // a series' digits before its trailing zeros ("EX4000": 4, every EX4xxx)
		return h.letters == "ex" && (h.number == "" || strings.HasPrefix(h.number, prefix) || strings.HasPrefix(prefix, lead))
	}
	switch {
	case dev.letters == "qfx" && strings.HasPrefix(dev.number, "51"):
		return exLine("46")
	case dev.letters == "mx":
		return exLine("92")
	}
	return false
}

// statesVersion says an SNMP system description states version v as one word of it ("JUNOS 15.1R7.9", "kernel JUNOS 15.1R7.9,
// Build date"), not inside another ("5.1" in "15.1R7.9").
func statesVersion(desc, v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(desc, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '-' && r != '_'
	}), func(w string) bool { return strings.EqualFold(strings.TrimRight(w, ".-_"), v) })
}

// hardwareMayBe says one of the hardware NVD names for a row ("juniper:srx300", "juniper:ex4200-vc"; feeds Affected.Hardware) may be
// the device's model: same letters and number, a series of it (a round number that is no model of the list: mayBe), or letters one
// inside the other. A name that does not read as a model ("juniper:mx-spc3", "juniper:mpc1_q") may be the device's when its leading
// letters may be; more than the reader kept ("*") may be any device.
func hardwareMayBe(model string, hw []string) bool {
	devs := deviceModels(model)
	if len(devs) == 0 {
		return true
	}
	var names []hardwareName
	for _, x := range hw {
		_, name, _ := strings.Cut(x, ":")
		if x == "*" || name == "" {
			return true
		}
		if n := deviceModels(strings.ToUpper(name)); len(n) > 0 {
			names = append(names, n...)
			continue
		}
		letters := strings.ToLower(leadingLetters.FindString(name))
		if letters == "" || slices.ContainsFunc(devs, func(dev hardwareName) bool { return related(dev, hardwareName{letters: letters}) }) {
			return true
		}
	}
	for _, dev := range devs {
		if slices.ContainsFunc(names, func(h hardwareName) bool { return mayBe(dev, h, names) }) {
			return true
		}
	}
	return false
}

// leadingLetters are the letters a hardware name starts with ("mx" of "mx-spc3", "mpc" of "mpc1_q").
var leadingLetters = regexp.MustCompile(`^[A-Za-z]+`)

// otherFamily says every platform names hardware of other letters than the device's model ("SRX Series", "MX10k Series", "QFX10000
// Series" for an EX4200-48T): no reading of a series, a number or a list makes it the device. Hardware of its own letters ("EX4100
// Series") may be the device's family by another reading, or the vendor may not list an older model of it, so it is not; nor is
// hardware of a line built on the device's own (twinLines: an EX4600 for a QFX5100).
func otherFamily(model string, platforms []string) bool {
	devs := deviceModels(model)
	if len(devs) == 0 || len(platforms) == 0 {
		return false
	}
	for _, p := range platforms {
		h, ok := platformHardware(p)
		if !ok || slices.ContainsFunc(devs, func(dev hardwareName) bool { return related(dev, h) || twinLines(dev, h) }) {
			return false
		}
	}
	return true
}

// Why Vedette keeps open a finding whose CVE the vendor's own record lists only on other hardware than the model the device states
// (HardwareNote.Kept), the first that holds in this order. The first four say the device may be affected (the first two before the
// exploitation: they are never an offer to close); the rest say only the model does not prove it is not. A person's "Not relevant" is offered in bulk only for KeptUnverified, KeptSameSeries and KeptNVDUnread, one
// finding at a time for KeptExploited, KeptExploitSignal and KeptHybrid, and not at all for KeptShared and KeptNVDMayCover.
const (
	KeptShared        = "shared_hardware" // a line listed shares the model's hardware (twinListed: EX4600 and QFX5100, EX9200 and MX)
	KeptNVDMayCover   = "nvd_may_cover"   // a row NVD read with its hardware covers the version on every device or on hardware the model may be
	KeptExploited     = "exploited"       // on an exploited list (or, as the API says it, the finding is exploited or under attack here)
	KeptExploitSignal = "exploit_signal"  // a public exploit or another exploitation signal names the CVE (Vuln.Signalled)
	KeptHybrid        = "hybrid_model"    // the model's line is built on another line's hardware (hybridModel), the hardware listed is not it
	KeptUnverified    = "unverified"      // the model is not one of a recent SNMP answer of one chassis stating the version (trustedModel)
	KeptSameSeries    = "same_series"     // some hardware listed has the model's letters ("EX4100 Series" for an EX4200-48T): not told apart by name
	KeptNVDUnread     = "nvd_unread"      // NVD's rows of the version were read before the reader kept their hardware: the next walk decides
)

// HardwareNote is Evidence.Hardware: the vendor's own CVE record lists the CVE for the device's OS only on hardware the model the
// device states is not (otherHardware), and Vedette keeps the finding open (Kept says why). The finding page and the lists say so and
// may offer a person's "Not relevant" with that evidence; it is a person's handling, never a proof (INV-16p). Junos OS only.
type HardwareNote struct {
	Vendor string   // who lists it: the product's vendor as the catalogue names it ("Juniper"), at most maxNoteName bytes
	Listed []string // the hardware the record lists the CVE on ("SRX Series"), at most maxNoteHardware names
	Model  string   // the model the device states ("EX4200-48T")
	Kept   string   // one of the Kept reasons
	Person string   `json:"-"` // who set the model, when a person did (Asset.ModelCorrection)
}

// maxNoteHardware is how many hardware names a HardwareNote keeps; maxNoteName is how many bytes of each.
const maxNoteHardware, maxNoteName = 32, 200

// hardwareNoteOf is the HardwareNote of a pair of Junos OS line s the matcher detects, or the closing gate holds (hardware_unproved):
// every row of the vendor's own record for the product is limited to other hardware than the model the device states (statements:
// elsewhere), none for every device or about the model, no row dropped, and any row the reader could not keep is of other hardware
// too. nil otherwise, and on a device that states no model.
func hardwareNoteOf(a Asset, s Software, in swInfo, v Vuln) *HardwareNote {
	if a.Model == "" || !slices.ContainsFunc(v.Schemed, func(r SchemedRange) bool {
		return r.ModelOnly && r.Scheme != nil && r.Scheme.Name == versionscheme.Junos.Name
	}) {
		return nil
	}
	_, spans, _, _, p, st := vendorRowsFor(a, s, in, v, true)
	if len(st.elsewhereRows) == 0 || st.elsewhereRows[0].Scheme.Name != versionscheme.Junos.Name || len(spans) > 0 || len(st.models) > 0 || st.dropped {
		return nil
	}
	for _, r := range cnaHardware(a, s, v, p, v.Schemed, true) { // a row the reader could not keep may be about the model unless it names other hardware too
		if st.unread && r.Unread && r.Product == p.Key && r.Scheme != nil && r.Scheme.Name == p.Scheme && !otherHardware(a.Model, r.Platforms) {
			return nil
		}
	}
	n := &HardwareNote{Vendor: clipBytes(clean(p.Vendor), maxNoteName), Model: clipBytes(clean(a.Model), maxNoteName), Person: clipBytes(clean(a.ModelCorrection), 300)}
	for _, h := range st.elsewhere[:min(len(st.elsewhere), maxNoteHardware)] {
		n.Listed = append(n.Listed, clipBytes(clean(h), maxNoteName))
	}
	switch hw := trustedModel(a, s); {
	case twinListed(a.Model, st.elsewhere): // a reason never to offer Not relevant comes first: the status says it is exploited
		n.Kept = KeptShared
	case nvdMayCover(a.Model, in, v):
		n.Kept = KeptNVDMayCover
	case v.listed():
		n.Kept = KeptExploited
	case v.Signalled:
		n.Kept = KeptExploitSignal
	case slices.ContainsFunc(deviceModels(a.Model), hybridModel):
		n.Kept = KeptHybrid
	case hw == "" || !strings.EqualFold(hw, a.Model):
		n.Kept = KeptUnverified
	case !otherFamily(a.Model, st.elsewhere):
		n.Kept = KeptSameSeries
	default:
		n.Kept = KeptNVDUnread
	}
	return n
}

// twinListed says a platform listed is of a line that shares the model's hardware, either way: the model a QFX5100, QFX5120 or MX and
// the platform its EX twin or the EX Series (twinLines), or the model an EX4600 or EX4650 and the platform the QFX5100 or QFX5120 line
// (or the QFX Series), or an EX9200 or EX9250 and the MX Series.
func twinListed(model string, platforms []string) bool {
	devs := deviceModels(model)
	return slices.ContainsFunc(platforms, func(p string) bool {
		h, ok := platformHardware(p)
		return ok && slices.ContainsFunc(devs, func(dev hardwareName) bool { return twinLines(dev, h) || hybridTwin(dev, h) })
	})
}

// hybridTwin says hardware h is of the line an EX4600, EX4650, EX9200 or EX9250 (dev) is built on: the QFX5100 and QFX5120 (or the QFX
// Series) for the first two, the MX Series for the others.
func hybridTwin(dev, h hardwareName) bool {
	if !hybridModel(dev) {
		return false
	}
	lead := strings.TrimRight(h.number, "0")
	switch {
	case strings.HasPrefix(dev.number, "46"):
		return h.letters == "qfx" && (h.number == "" || strings.HasPrefix(h.number, "51") || strings.HasPrefix("51", lead))
	default: // 92xx
		return h.letters == "mx"
	}
}

// nvdMayCover says a row of NVD's that was read with its hardware covers the version on every device (it names none) or on hardware
// the model may be (hardwareMayBe): NVD lists the device as affected.
func nvdMayCover(model string, in swInfo, v Vuln) bool {
	w := v
	w.Affected = slices.DeleteFunc(slices.Clone(v.Affected), func(af Affected) bool {
		return !af.HardwareRead || len(af.Hardware) > 0 && !hardwareMayBe(model, af.Hardware)
	})
	return len(w.Affected) > 0 && nvdCovers(in, w)
}

// hardwareWhy is the note of a hold of a finding with a hardware note (the held event says it): what the vendor lists, the model the
// device states, why it stays open, and what a person may do about it.
func hardwareWhy(n *HardwareNote, v Vuln, display string) string {
	if n == nil {
		return ""
	}
	why := "Vedette does not take that as proof"
	switch n.Kept {
	case KeptExploited:
		why = "the CVE is exploited, so Vedette never rules it out on a model"
	case KeptExploitSignal:
		why = "a public exploit or another exploitation signal names the CVE, so Vedette never rules it out on a model"
	case KeptShared:
		why = "a line listed shares that model's hardware, so the device may be affected"
	case KeptNVDMayCover:
		why = "NVD lists this version as affected on every device or on hardware this model may be, so the device may be affected"
	case KeptHybrid:
		why = "that model's line is built on another line's hardware, so Vedette does not rule hardware out by its name"
	case KeptUnverified:
		why = "Vedette takes a model as proof only from a recent SNMP answer of one chassis that also states this OS version, and this one is not"
	case KeptSameSeries:
		why = "some hardware listed has the same letters, and Vedette does not tell such names apart"
	case KeptNVDUnread:
		why = "NVD's rows of this version were read before Vedette kept their hardware, and the next full read of NVD decides"
	}
	ask := " If the device is not one of them, mark it not relevant."
	if n.Kept == KeptShared || n.Kept == KeptNVDMayCover {
		ask = ""
	}
	person := ""
	if n.Person != "" {
		person = " " + n.Person + "."
	}
	return fmt.Sprintf("%s lists %s for %s only on %s. The device states its model %s; %s.%s%s",
		cmpNonEmpty(n.Vendor, "The vendor"), v.CVE, display, orList(n.Listed), n.Model, why, person, ask)
}
