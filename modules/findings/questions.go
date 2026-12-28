package findings

import (
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// UncheckedReason says why an exploited CVE of software the device has could not be checked (#910 phase 1, contract.ts
// UncheckedReason). Precedence, first that applies: no NVD data, no NVD versions, NVD names other products, versions that do not
// compare.
type UncheckedReason string

// The four reasons, in precedence order (contract.ts UncheckedReason), then the two of a platform-limited CVE only a person's answer
// decides (MatchResult.Asked), which come from the platform rules, not uncheckedReason.
const (
	UncheckedNoNVDData     UncheckedReason = "no_nvd_data"     // NVD has no CPE configuration for the CVE yet (audit class 1)
	UncheckedNoNVDVersions UncheckedReason = "no_nvd_versions" // NVD names products but no affected version (audit class 2)
	UncheckedNotNamed      UncheckedReason = "not_named"       // NVD's list names none of the row's names (audit class 5, "3k")
	UncheckedNotComparable UncheckedReason = "not_comparable"  // the row's version cannot be compared with NVD's
	// UncheckedPlatformUnknown: the CVE affects only some platforms or builds and nothing says which this row is.
	UncheckedPlatformUnknown UncheckedReason = "platform_unknown"
	// UncheckedPackageUnknown: the platform is the one of the distribution's fixed list, and the package release is not known.
	UncheckedPackageUnknown UncheckedReason = "package_unknown"
	// The rows matchOne leaves with nothing that the reasons above do not list (askRow): without a question the pair would be
	// undecided and shown nowhere.
	UncheckedNoVersion      UncheckedReason = "no_version"      // the row has no version, and no "add the version" item lists the CVE
	UncheckedNetworkVersion UncheckedReason = "network_version" // only a version read from the network, for a CVE on no exploited list
	UncheckedDistroSilent   UncheckedReason = "distro_silent"   // a distribution's package its distribution's data has no word on
	// UncheckedWindowsPatch: a Windows line with its build and no update revision (winBuildOnly), which decides no Windows CVE.
	UncheckedWindowsPatch UncheckedReason = "windows_patch_level"
)

// Unchecked is one exploited CVE of one software row of the device that gave no finding, no "add the version" item and no
// proof either way (#910 phase 1, MatchResult.Unchecked).
type Unchecked struct {
	CVE        string
	SoftwareID string // osSoftwareID for the network OS a device states without a software row (NotComparable)
	Software   string // the row's display, as on the device page
	Version    string // the row's version as stored, "" when none
	Source     string // Software.Source: "manual" lets a person retype the version (action add_version)
	Reason     UncheckedReason
	// Answer: package_unknown only, the release a person gave that Vedette could not read as one; "" otherwise.
	Answer string
	// NVDPending: no_nvd_data while NVD has not answered for the CVE (Vuln.NVDAnswered false: a new box, the NVD feed off or failing):
	// Vedette is waiting for NVD's data, NVD has not said it has none (review r2 M1 of #939).
	NVDPending bool
	// Listed: no_nvd_versions only, the entries that name the row give versions, just none that decides this one (only exact versions,
	// only a start, or a partial CVE.org list); false when they give none (explainUnchecked). The question then says so, never "gives
	// no affected versions".
	Listed bool
	// Line is set when the vendor's own rows (Vuln.Schemed) name fixed releases only on release lines later than the row's and say
	// nothing about the row's own line ("7.2.1" of DSM 7.2.1-69057-5): the row's release line, and fixes the fixed releases those rows
	// state (olderLine). Such rows of one line are one question (QuestionOlderLine). "" otherwise.
	Line  string
	fixes []versionscheme.Version
	// at is the reading of the device it is about, as its index in the matcher's rows plus one; 0 when not known. A line holds several
	// readings, and only those of the same installation share their evidence (sameInstallation).
	at int
	// lineUnlisted: no_nvd_versions of a version on a release line the rows do not speak for, while they start later lines above it
	// (unlistedLine): undecided as ranges_start_at_branch_only.
	lineUnlisted bool
	// Attribute: not_comparable only, the build attribute NVD pins that decides it and the box could not derive (blockingAttribute):
	// AttrEdition, AttrArchitecture or AttrPlatform, or AttrUnlistedLine for a Mozilla ESR line the CVE's ESR rows do not list. The
	// question then asks for it, not for the version. "" otherwise.
	Attribute string
	// undecided is the machine-readable reason no verdict was reached and the rows that were read (explainUnchecked); nil before it.
	undecided *Undecided
	// aiNumbering: not_comparable of a line the AI identified, whose version is inside the chosen product's range but not of its
	// numbering (devMatch.aiGuard): undecided for the version's numbering, with the chosen product's rows.
	aiNumbering bool
	// silence: distro_silent only, why the distribution's data has no word on the package (distroSilence: one of DistroSilences).
	silence string
	// distro: with silence, the distribution's build the question waits for (QuestionDetail.Distro); nil otherwise.
	distro *DistroWait
	// answers: platform_unknown, and not_comparable of Attribute AttrPlatform, the answers with what each decides
	// (platformAnswersFor); nil otherwise.
	answers []UncheckedAnswer
	// every: the row has no version Vedette can read and the entry's rows list every version of the product as affected (Match.every):
	// no version is missing from the rows, only whether the product runs here, which a person confirms (an affected answer) or a version
	// typed on the line decides. Undecided every_version.
	every bool
	// identity: every, the product the AI or the package's metadata chose for the line, which the match rests on (Evidence.Identity);
	// nil otherwise. Kept on the question (QuestionDetail.Identity).
	identity *IdentityNote
	// windows: windows_patch_level only, the build and the releases the line may be (QuestionDetail.Windows); nil otherwise.
	windows *WindowsPatchWait
}

// explainUnchecked adds to each unchecked row with no version data its question needs (no_nvd_data, no_nvd_versions) what the reason
// alone does not say: whether the entries naming the row list versions of it at all (Listed), and whether the vendor's own rows name
// fixes only on later release lines than the row's (Line, olderLine); and to a not_comparable row the build attribute that decides it
// when that, not the version, is what is missing (Attribute). Only the device's rows are read (the network OS a device states
// without a row is not: its versions do not order).
func (d *devMatch) explainUnchecked(us []Unchecked, vulns []Vuln) {
	if len(us) == 0 {
		return
	}
	row := make(map[string]int, len(d.sws))
	for i, s := range d.sws {
		if _, ok := row[s.ID]; !ok { // the first row of an id is its effective reading
			row[s.ID] = i
		}
	}
	byCVE := make(map[string]Vuln, len(vulns))
	for _, v := range vulns {
		if _, ok := byCVE[v.CVE]; !ok {
			byCVE[v.CVE] = v
		}
	}
	for k := range us {
		u := &us[k]
		if u.Reason == UncheckedWindowsPatch { // the update revision decides, whatever the rows say
			u.undecided = undecidedOf(*u, nil)
			continue
		}
		i, okR := row[u.SoftwareID]
		v, okV := byCVE[u.CVE]
		if !okR || !okV {
			u.undecided = undecidedOf(*u, nil)
			continue
		}
		s, in := d.sws[i], d.infos[i]
		if u.aiNumbering { // the chosen product's rows held it: they are the rows read
			u.undecided = undecidedOf(*u, rowEntries(s, in, v))
			continue
		}
		if d.own != nil && d.own[i] != nil { // a row the AI identified is unchecked only as its own names read it (aiGuard)
			in = d.own[i].info
		}
		own := rowEntries(s, in, v)
		if u.every { // no attribute, line or notation decides it: whether the product runs here does
			u.undecided = undecidedOf(*u, own)
			continue
		}
		switch u.Reason {
		case UncheckedNotComparable:
			u.Attribute = blockingAttribute(in, v, keyIDs(v))
			if u.Attribute == AttrPlatform { // the systems NVD's and the CVE record's rows pin, each answer with what it decides
				if scope, every := nvdPlatformScope(in, v, keyIDs(v)); !every {
					u.answers = platformAnswersFor(d.a, s, in, v, keyIDs(v), scope, nil, d.now)
				}
			}
		case UncheckedNoNVDData, UncheckedNoNVDVersions:
			if u.Reason == UncheckedNoNVDVersions {
				u.Listed = slices.ContainsFunc(own, versionEvidence)
			}
			u.Line, u.fixes = olderLine(d.a, s, in, v)
		}
		u.undecided = undecidedOf(*u, own)
		switch {
		case u.undecided.Reason == UndecidedNotNamed:
			if env := platformOnly(in, v); len(env) > 0 {
				u.undecided.Reason = UndecidedPlatformOnly
				for _, af := range env[:min(len(env), undecidedRows)] {
					u.undecided.Ranges = append(u.undecided.Ranges, rowText(af))
				}
			}
		case (u.undecided.Reason == UndecidedExactOnly || u.undecided.Reason == UndecidedRangesDoNotCover ||
			u.undecided.Reason == UndecidedSchemeMismatch) && listedNoFix(own, in.ver):
			// the rows list this very release as affected and state no fix on its train: the record's word that it is affected, with
			// no update to name (with a fix known on the train, cnaExactDecided opens a finding for an upstream build), whatever
			// ranges of other trains or exact releases above it the rows also hold (laterExactInTrain below would say exact only)
			u.undecided.Reason = UndecidedListedNoFix
		case u.undecided.Reason == UndecidedExactOnly && olderThanEveryExact(own, in.ver):
			u.undecided.Reason = UndecidedEOLUnlisted
		case u.undecided.Reason == UndecidedExactOnly && laterThanEveryListed(own, in.ver) &&
			slices.ContainsFunc(own, func(af Affected) bool { return !af.VendorCNA }):
			// a third party's list (its tested build); the vendor's own enumeration stays exact_releases_only, since without its word
			// on unlisted versions it does not say a later release is not affected either (a fix known rules such a release out: pastAffected)
			u.undecided.Reason = UndecidedThirdPartyBuild
		case (u.undecided.Reason == UndecidedSchemeMismatch || u.undecided.Reason == UndecidedRangesDoNotCover) && laterExactInTrain(own, in.ver):
			// a release of the version's own train is listed exactly above it: the list, not the version's notation, leaves it open
			u.undecided.Reason = UndecidedExactOnly
		case u.undecided.Reason == UndecidedSchemeMismatch && !notationDiffers(own, in.ver) && !winVersionRE.MatchString(strings.TrimSpace(in.ver)):
			// the version reads and is written as the rows are: a row that does not compare is the record's, and typing the version
			// again changes nothing (a Windows build keeps its label: its release, not its notation, is read there)
			u.undecided.Reason = UndecidedRangesDoNotCover
		}
	}
}

// platformOnly reads NVD's CPE configurations of an operating-system row the CVE's rows do not name: when every row is an
// application (part "a": none is an operating system, hardware or a row without a part, as the CVE record's are) and NVD's "running
// on" condition of some of them names an operating system of the row's vendor, the CVE affects software that runs on the system, not
// the system itself. It returns those rows (the evidence); nil otherwise. The rows' versions are not read: an application row of the
// device is matched by them as always.
func platformOnly(in swInfo, v Vuln) []Affected {
	if !in.hasCPE || in.cpe.Part.Kind != Value || in.cpe.Part.Value != "o" || in.cpe.Vendor.Kind != Value || len(v.Affected) == 0 {
		return nil
	}
	vendor := strings.ToLower(in.cpe.Vendor.Value)
	var env []Affected
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind != Value || c.Part.Value != "a" {
			return nil
		}
		if slices.ContainsFunc(af.Platforms, func(p string) bool {
			pv, _, ok := strings.Cut(p, ":")
			return ok && strings.EqualFold(pv, vendor)
		}) {
			env = append(env, af)
		}
	}
	return env
}

// undecidedOf is the machine-readable reason of an unchecked row, with the rows of the CVE that name it (own) as they were read.
func undecidedOf(u Unchecked, own []Affected) *Undecided {
	out := &Undecided{}
	switch {
	case u.Reason == UncheckedWindowsPatch:
		out.Reason = UndecidedWindowsPatch
	case u.every: // the rows list every version: only whether the product runs here is missing
		out.Reason = UndecidedEveryVersion
	case u.Reason == UncheckedDistroSilent && u.silence == CauseVersionNeeded: // an agent's package row without its release or source
		out.Reason = UndecidedPackage
	case u.Reason == UncheckedDistroSilent:
		out.Reason = u.silence
	case u.Reason == UncheckedNoVersion:
		out.Reason = UndecidedNoVersion
	case u.Reason == UncheckedNetworkVersion:
		out.Reason = UndecidedNetworkVersion
	case u.Reason == UncheckedPlatformUnknown:
		out.Reason = UndecidedPlatform
	case u.Reason == UncheckedPackageUnknown:
		out.Reason = UndecidedPackage
	case u.Reason == UncheckedNotComparable && u.Attribute != "":
		out.Reason = UndecidedAttribute
	case u.Reason == UncheckedNotComparable:
		out.Reason = UndecidedSchemeMismatch
	case u.NVDPending:
		out.Reason = UndecidedNVDPending
	case u.Line != "" || u.lineUnlisted:
		out.Reason = UndecidedBranchOnly
	case u.Reason == UncheckedNotNamed:
		out.Reason = UndecidedNotNamed
	case !u.Listed:
		out.Reason = UndecidedNoRanges
	case !slices.ContainsFunc(own, func(af Affected) bool { return !af.Range.IsZero() }):
		out.Reason = UndecidedExactOnly
	default:
		out.Reason = UndecidedRangesDoNotCover
	}
	for _, af := range own {
		if len(out.Ranges) == undecidedRows {
			break
		}
		out.Ranges = append(out.Ranges, rowText(af))
	}
	return out
}

// notationDiffers says the version and the rows naming the line (own) are written in two notations: the version does not read, a row
// is in another scheme (schemeClash: "2016" against "16.0.1"), or a bound is of the version's own train. Only then is the CVE's
// undecided reason the version's notation; a bound of another train or a word is the record's own literal, which typing the version
// again does not change.
func notationDiffers(own []Affected, ver string) bool {
	if !versionKnown(ver) {
		return true
	}
	for _, af := range own {
		r := af.Range
		if c, err := af.cpe(); err == nil && r.IsZero() {
			if lit, ok := c.Version.Literal(); ok {
				r = VersionRange{StartIncl: lit, EndIncl: lit}
			}
		}
		if schemeClash(r, ver) {
			return true
		}
		for _, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
			if b == "" {
				continue
			}
			if sameTrain(ver, b, b) {
				return true // a bound of the version's own train, which may be the same release written another way ("1.9.17p2.1")
			}
		}
	}
	return false
}

// rowText is one row of a CVE's list as an audit reads it: its CPE and its bounds ("cpe:2.3:o:juniper:junos:15.1:r1:… [, )").
func rowText(af Affected) string {
	r := af.Range
	if r.IsZero() {
		return af.CPE
	}
	start, end := "[", ")"
	lo, hi := r.StartIncl, r.EndExcl
	if r.StartExcl != "" {
		start, lo = "(", r.StartExcl
	}
	if r.EndIncl != "" {
		end, hi = "]", r.EndIncl
	}
	return af.CPE + " " + start + lo + ", " + hi + end
}

// listedNoFix says a row of own lists ver itself as one release (exactRowAt; compareBound, the build included) and no row of own states a
// fix above ver on its train (LineFix or a range's excluded end of the same major.minor, as cnaExactDecided reads it). False when ver
// has no train. A lost row says nothing.
func listedNoFix(own []Affected, ver string) bool {
	train := majorMinor(ver)
	if train == nil {
		return false
	}
	listed := false
	for _, af := range own {
		c, err := af.cpe()
		if err != nil || af.Lost {
			continue
		}
		for _, fix := range []string{af.LineFix, af.Range.EndExcl} {
			if f := majorMinor(fix); f != nil && *f == *train {
				if o, ok := notedRowOrder(c, fix, ver); ok && o > 0 {
					return false
				}
			}
		}
		lit := af.Range.StartIncl
		if af.Range.IsZero() {
			lit, _ = c.Version.Literal()
		}
		if lit != "" && exactRowAt(c, af, lit) {
			if o, ok := notedRowOrder(c, ver, lit); ok && o == 0 {
				listed = true
			}
		}
	}
	return listed
}

// olderThanEveryExact says every exact release the rows list is of a later release line than ver (NVD lists only supported lines; an
// end-of-life line is often not evaluated). False when a row does not place against the version.
func olderThanEveryExact(own []Affected, ver string) bool {
	if len(own) == 0 {
		return false
	}
	for _, af := range own {
		c, err := af.cpe()
		if err != nil {
			return false
		}
		lit, ok := c.Version.Literal()
		if !ok {
			return false
		}
		o, ok := lineOrder(c, lit, ver) // < 0: the version's line is older than the listed release's
		if !ok || o >= 0 {
			return false
		}
	}
	return true
}

// olderLine says the vendor's own rows of v for the row's product (Vuln.Schemed: Synology's fixed DSM releases, VMware's ESXi builds)
// name only release lines later than the row's: line is the row's release line as the scheme names it ("7.2.1") and fixes the fixed
// releases the rows state. "" when there are no such rows, the scheme does not place the row's version, a row reaches the row's line
// (the vendor speaks about it: schemeJudge decides), or a row does not start on a later line. The vendor then says nothing about the
// row's line: a fix on a later line shows neither that this one is affected nor that it is not (a vendor fixes an older line for
// selected flaws only, in other advisories), so there is no verdict and the row stays a question, which says so. It decides nothing.
func olderLine(a Asset, s Software, in swInfo, v Vuln) (string, []versionscheme.Version) {
	if len(v.Schemed) == 0 {
		return "", nil
	}
	scheme, spans, _, p := schemedSpans(a, s, in, v)
	if scheme == nil || len(spans) == 0 {
		return "", nil
	}
	installed, ok := scheme.Installed(p.Canonical(in.ver), statedBuild(s))
	if !ok || installed.LineStart || namesLine(spans, installed) {
		return "", nil
	}
	here := versionscheme.LineStart(installed)
	var fixes []versionscheme.Version
	for _, sp := range spans {
		if sp.Start == nil { // a span from the first release on reaches every earlier line (namesLine): it ends on an earlier one here
			return "", nil
		}
		if c, ok := versionscheme.Compare(here, versionscheme.LineStart(*sp.Start)); !ok || c >= 0 {
			return "", nil
		}
		if e := sp.End; e != nil && !sp.EndIncl && !e.LineStart && len(e.Build) > 0 { // not a line's empty row ("7.3.1" before "7.3.1")
			fixes = append(fixes, *e)
		}
	}
	return here.Label, fixes
}

// newestPerLine is the newest of fixes on each release line, oldest line first, as people read them ("7.3.2-86009 Update 5").
func newestPerLine(fixes []versionscheme.Version) []string {
	var best []versionscheme.Version
	for _, f := range fixes {
		i := slices.IndexFunc(best, func(b versionscheme.Version) bool {
			c, ok := versionscheme.Compare(versionscheme.LineStart(b), versionscheme.LineStart(f))
			return ok && c == 0
		})
		switch {
		case i < 0:
			best = append(best, f)
		default:
			if c, ok := versionscheme.Compare(f, best[i]); ok && c > 0 {
				best[i] = f
			}
		}
	}
	slices.SortStableFunc(best, func(x, y versionscheme.Version) int {
		c, _ := versionscheme.Compare(x, y)
		return c
	})
	out := make([]string, len(best))
	for i, b := range best {
		out[i] = b.Display
	}
	return out
}

// uncheckedRow says whether row s, read against v with outcome out (matchOne), is one the device has but Vedette could not check,
// and why. Only two kinds of rows count, so the list never names an entry for software the device does not have:
//   - a row CISA's key names (keyedTo, never a vendor's "Multiple Products": there NVD's list of other products says it is not this
//     one) whose match is a No that proves nothing: NVD's ranges are for the entry's name, not for the row's;
//   - a row only NVD's list names (#910, viaNVD) by its own CPE, name or alias (rowEntries: for a Windows release row its own
//     release, not a sibling), with a version given, that gave neither a version match with a fix nor a proof: NVD lists only
//     exact versions, no end or no version, or the version does not compare. Not a row whose distribution decides (its own
//     word, or none, as for an Android entry that also lists the Linux kernel), not an Edge Legacy row, not a Juniper model CISA
//     leaves out.
//
// Nor does a row whose version the matcher never compares with the entry: a CVE on no exploited list against a version read from the
// network (a banner, the passive sensor; offListReading). Answering a question about the ranges would change nothing there, so it
// is not asked; the version is compared once the device's agent reports it or a person confirms it.
//
// A row whose version is later than every version the rows state affected, a fix of it known, is ruled out before it is listed
// (quieted, pastAffected, INV-14y): not a verdict, nothing closes, nothing is "not affected".
//
// A product match the age rule drops and the network OS a device states without an order (NotComparable) are listed by
// MatchAsset itself.
// A new way for an entry to reach a row here goes into speakRows too (match.go).
func uncheckedRow(a Asset, s Software, in swInfo, v Vuln, named bool, m Match, out outcome) (UncheckedReason, bool) {
	switch {
	case out == outRuledOut: // only a keyed row is ruled out (viaNVD says nothing instead)
		// a vendor's "Multiple Products" reaches every row of the vendor by its key: only one NVD's list names counts (r1 L4)
		if m.Evidence.Summary != "" || isMultiProduct(v.Product) && len(rowEntries(s, in, v)) == 0 {
			return "", false
		}
	case out == outNone && named && in.given: // cheapest tests first: this runs for every row NVD's vendors may name
		if !v.listed() && !offListReading(s, in, v) { // matchOne never compares this row with a CVE on no list: no answer changes that
			return "", false
		}
		// a keyed row with no outcome, or a distribution's build whose distribution's word alone judges it (askRow asks about it)
		if edgeLegacyRow(s, in) || distroBuilt(in) && !upstreamJudges(in, v) || keyedTo(s, in, v) {
			return "", false
		}
		if _, ok := distroVerdict(in, v); ok {
			return "", false
		}
		if _, o := otherSeries(a.Model, v); o || len(rowEntries(s, in, v)) == 0 {
			return "", false
		}
	default:
		return "", false
	}
	if m.lineUnlisted { // the rows list versions, only of later release lines than the row's (unlistedLine)
		return UncheckedNoNVDVersions, true
	}
	return uncheckedReason(s, in, v, false)
}

// askRow says whether row s, which entry v reaches by its key or by NVD's list (keyed, named) and which matchOne left with no outcome that
// uncheckedRow lists, is one the device runs that Vedette did not decide, and why: without it the pair would be undecided and shown
// nowhere. It only asks; it never decides.
//   - distro_silent: a distribution's package (pkgBuilt) whose distribution's word alone judges it (not upstreamJudges) and whose
//     distribution's data the box keeps has no word on it for v; silence says why (distroSilence: another package, other releases,
//     another build, no row of the CVE, no data of the distribution, or no package release: CauseVersionNeeded). The vendor's advisory
//     does not speak for the distribution's build, so no check reads it (checkable). A CVE only the distribution lists for the
//     package (distroSpeaks: being triaged, a fix about another kernel series) is asked too: no CVE record names the product, but the
//     distribution's own statement relates the pair.
//   - no_version: a row with no version that v's NVD list names, and that no "add the version" item lists (v is not keyed to it);
//   - network_version: a version read from the network (not trustedReading) for a CVE on no exploited list, which matchOne never
//     compares (a guess, a distribution's backported build answering with its upstream version): the device's agent or a person
//     states the version that decides it.
//
// Not when NVD's list names the row only in entries rowEntries sets apart (an Edge Legacy entry on a Chromium Edge, a row about
// no version beside versioned rows of the product): such a record is about another product line, and the pair is not related.
// A new way for an entry to reach a row here goes into speakRows too (match.go).
func askRow(a Asset, s Software, in swInfo, v Vuln, keyed, named bool) (UncheckedReason, string, bool) {
	if s.Guess {
		return "", "", false
	}
	if in.pkgBuilt() && !upstreamJudges(in, v) {
		if _, ok := distroVerdict(in, v); ok || !keyed && len(rowEntries(s, in, v)) == 0 && !distroSpeaks(in, v) {
			return "", "", false
		}
		switch c := distroSilence(in, v); c {
		case "", DistroNoFixYet: // a release a person gave, or the distribution decided "affected, no fix yet"
			return "", "", false
		default:
			return UncheckedDistroSilent, c, true
		}
	}
	if !named || keyed || edgeLegacyRow(s, in) || in.given && (v.listed() || trustedReading(s)) {
		return "", "", false
	}
	if _, o := otherSeries(a.Model, v); o || len(rowEntries(s, in, v)) == 0 {
		return "", "", false
	}
	if !in.given {
		return UncheckedNoVersion, "", true
	}
	return UncheckedNetworkVersion, "", true
}

// laterThanEveryListed says every entry of own is one exact version, with no range, that ver is later than or of another release line
// than, and ver is not older than every one of them (explainUnchecked's reading of a third party's tested builds; the rule that rules
// a version past every affected one out is pastEveryAffected).
func laterThanEveryListed(own []Affected, ver string) bool {
	if len(own) == 0 || !versionKnown(ver) {
		return false
	}
	anchored := false // an entry the row is later than, or of an older line than the row's: the row is not older than every one
	for _, af := range own {
		c, err := af.cpe()
		if err != nil || !af.Range.IsZero() {
			return false
		}
		lit, ok := c.Version.Literal()
		if !ok {
			return false
		}
		if laterThan(c, lit, ver) {
			anchored = true
			continue
		}
		o, ok := lineOrder(c, lit, ver)
		if !ok || o == 0 {
			return false
		}
		anchored = anchored || o > 0
	}
	return anchored
}

// uncheckedReason is the reason of an unchecked row, first that applies:
//   - no_nvd_data: Vedette has no NVD entry for it: NVD answered with none, or has not answered yet (#939:
//     a new exploited CVE matched by name is listed at once; this replaces #920's "no row before NVD answered");
//   - no_nvd_versions: no entry gives a version (audit class 2);
//   - not_comparable: a Windows row of a build core/winrel does not know, when NVD lists Windows rows (winUnknownBuild);
//   - not_named: none names the row (audit class 5 and "3k", and #919's nvd_other_product);
//   - no_nvd_versions: those that name it give no version, or no range that decides (only exact versions, only a start, or a
//     partial CVE.org list);
//   - not_comparable: an entry naming it has a range with an end and the row's version did not compare with it, or the row is a
//     network OS whose version has no order (scheme): only then can typing the version as the vendor writes it help. When the
//     version scheme the catalogue declares for the product reads the version as written (Junos "15.1R7.9", schemeReads), typing it
//     again changes nothing: it is no_nvd_versions instead (the entries name the product, none decides this release), which a
//     person answers per CVE.
func uncheckedReason(s Software, in swInfo, v Vuln, scheme bool) (UncheckedReason, bool) {
	if len(v.Affected) == 0 { // before NVD answered too: Vedette has no NVD data for it yet, and says so at once (review r1 H2 of #939)
		return UncheckedNoNVDData, true
	}
	if !slices.ContainsFunc(v.Affected, versionEvidence) {
		return UncheckedNoNVDVersions, true
	}
	if _, ok := winUnknownBuild(s, in); ok && slices.ContainsFunc(v.Affected, func(af Affected) bool { // NVD lists Windows, and the build is not in the table
		c, err := af.cpe()
		return err == nil && winNamesWindows(c)
	}) {
		return UncheckedNotComparable, true
	}
	own := rowEntries(s, in, v)
	switch {
	case len(own) == 0:
		return UncheckedNotNamed, true
	case !slices.ContainsFunc(own, versionEvidence):
		return UncheckedNoNVDVersions, true
	case scheme || !versionKnown(in.ver):
		if schemeReads(s, in) {
			return UncheckedNoNVDVersions, true // see below
		}
		return UncheckedNotComparable, true
	case v.RangesFrom == RangesCVEOrgPartial || !slices.ContainsFunc(own, func(af Affected) bool { return endBound(af.Range) }):
		return UncheckedNoNVDVersions, true
	case schemeReads(s, in): // a range with an end did not decide a release the product's scheme reads: none of the entries decides it
		return UncheckedNoNVDVersions, true
	case exactBesideComparableRanges(own, in.ver): // a list of exact releases left it open (exactListProves), not the notation
		return UncheckedNoNVDVersions, true
	}
	return UncheckedNotComparable, true
}

// exactBesideComparableRanges says own has a row that is one release (exactRow) of ver's own train and every bound of its other rows
// compares with ver:
// what left the version undecided is the list of exact releases, not a notation typing the version again could fix. Not when the
// version is a listed release with more after it (a rebuild, a qualifier).
func exactBesideComparableRanges(own []Affected, ver string) bool {
	exact := false
	for _, af := range own {
		if rel, _, ok := exactRow(af); ok {
			if len(ver) > len(rel) && strings.HasPrefix(strings.ToLower(ver), strings.ToLower(rel)) {
				return false // a rebuild or a qualifier of the listed release ("17.9.4a" of "17.9.4"): its notation decides
			}
			if rt, vt := majorMinor(rel), majorMinor(ver); rt != nil && vt != nil && *rt == *vt {
				exact = true // a release of the version's own train: what leaves it open (another train's says nothing here)
			}
			continue
		}
		r := af.Range
		for _, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
			if _, ok := compareBound(ver, b); b != "" && !ok {
				return false
			}
		}
	}
	return exact
}

// schemeReads says the version scheme the catalogue declares for the row's product reads its version as the vendor writes it.
func schemeReads(s Software, in swInfo) bool {
	p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE)
	if !ok || p.Scheme == "" || !versionGiven(in.ver) {
		return false
	}
	sc, ok := versionscheme.Lookup(p.Scheme)
	if !ok {
		return false
	}
	_, ok = sc.Installed(p.Canonical(in.ver), statedBuild(s)) // after the product's version_map: Windows' "8.0.4910.10" is 8u491
	return ok
}

// versionEvidence says whether an NVD entry gives a version: a range bound, or a version in its CPE.
func versionEvidence(af Affected) bool {
	if r := af.Range; r.StartIncl != "" || r.StartExcl != "" || r.EndIncl != "" || r.EndExcl != "" {
		return true
	}
	c, err := af.cpe()
	if err != nil {
		return false
	}
	_, ok := c.Version.Literal()
	return ok
}

// rowEntries are the entries of NVD's list for v that name the row itself (its CPE, name or alias, appliesTo), leaving out, for a
// Chromium-based Edge, the Edge Legacy entries: microsoft:edge with no version or one below 79, or, for a CVE published
// before the Chromium-based Edge, microsoft:edge with no version given at all (CVE-2017-0037 "Edge and Internet Explorer").
func rowEntries(s Software, in swInfo, v Vuln) []Affected {
	chromium := false
	if n, ok := edgeMajor(in.ver); ok && n >= chromiumEdgeFirst && productid.Norm(s.Vendor) == "microsoft" && strings.HasPrefix(productid.Norm(s.Product), "edge") {
		chromium = true
	}
	var out []Affected
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _ := in.owns(c, af); !own || chromium && edgeLegacyOf(c, af, v) || naVersionApart(c, in.ver, v.Affected) {
			continue
		}
		out = append(out, af)
	}
	return out
}

func uncheckedOf(s Software, v Vuln, r UncheckedReason) Unchecked {
	return Unchecked{CVE: v.CVE, SoftwareID: s.ID, Software: clean(s.Display), Version: clean(s.Version), Source: s.Source, Reason: r,
		NVDPending: r == UncheckedNoNVDData && !v.NVDAnswered}
}

// UncheckedQuestion is contract.ts UncheckedQuestion: the question of a platform-limited CVE and the answers that settle it.
// Every answer is a correction of inventory (INV-41), so the next match decides.
type UncheckedQuestion struct {
	Text string `json:"text"`
	// Error says the last answer could not be read ("Vedette could not read the release you entered …"), nil otherwise.
	Error   *string           `json:"error,omitempty"`
	Command *string           `json:"command"` // what to run on the device to read the answer ("apk info -e -v openssh-server"), nil when none
	Answers []UncheckedAnswer `json:"answers"`
}

// UncheckedAnswer is one answer. Platform set → one click says the system the software line runs on (PATCH
// /inventory/devices/{asset_id}/software/{software_id} {platform}: a correction of the line, never of the device's OS); Ask
// "pkg_version" → the person types the package release of the row (the same call, {pkg_version}). Outcome and Says are what Vedette
// decides once it is given, computed before the click (platformAnswersFor); Chosen is the answer what the box trusts about the line's
// system names, with that Evidence: it still takes the person's click.
type UncheckedAnswer struct {
	Label    string          `json:"label"`
	Platform *PlatformAnswer `json:"platform,omitempty"`
	Ask      []string        `json:"ask,omitempty"`     // "pkg_version": what the person types
	Outcome  string          `json:"outcome,omitempty"` // one of AnswerOutcomes; "" when not computed
	Says     string          `json:"says,omitempty"`    // the outcome in words
	Chosen   bool            `json:"chosen,omitempty"`
	Evidence string          `json:"evidence,omitempty"` // Chosen: what the box read that names it
}

// edgeLegacyOf says an NVD entry is about Edge Legacy (rowEntries).
func edgeLegacyOf(c CPE, af Affected, v Vuln) bool {
	if edgeLegacyEntry(c, af.Range) {
		return true
	}
	p, _ := c.Product.Literal()
	pre := !v.Published.IsZero() && v.Published.Before(chromiumEdgeGA) || v.Published.IsZero() && cveYear(v.CVE) > 0 && cveYear(v.CVE) < 2020
	return productid.Norm(p) == "edge" && !versionEvidence(af) && pre
}
