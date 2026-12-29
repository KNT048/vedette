package findings

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
	"github.com/knt048/vedette/core/winrel"
)

// What the closing gate reads from the matcher. Each step of the matcher that ends a pair as "not affected" (outNotAffected) or
// "ruled out" (outRuledOut) can also say what the gate reads from it (gateShadow): the proofs the step's data states, with their scope,
// and the blockers. A finding the match no longer detects closes only when Gate, asked with what its pair's steps state, proves it
// not affected, or for a reason that is not data (gateGoneOf); else it is held open with the gate's cause. Those steps are read again
// for that one pair (gateStepsOf), so a match records nothing by default. With the report on (ShadowGate), every step records, and the
// coverage of a pass keeps the gate's answer beside its own counts (pairState.gate, covers.gate: in memory only).

// The producers: the matcher step a shadow comes from.
const (
	prodDistroFixed     = "distro_fixed"              // the distribution's fixed package release
	prodDistroNot       = "distro_not_affected"       // the distribution's word that its package is not affected
	prodDistroAfterFix  = "distro_released_after_fix" // the release was published after every fix the distribution's data lists
	prodPlatformFixed   = "platform_distro_fixed"     // the platform list's step that reads the distribution's fix
	prodEdgeLegacy      = "edge_legacy"               // an Edge Legacy CVE on Chromium Edge (an identity rule: held, never a proof)
	prodLineFixed       = "line_fixed"                // a vendor's line statement: fixed, last affected or introduced
	prodLineUnaffected  = "line_unaffected"           // a vendor's line statement: the line is not affected
	prodLineConvention  = "line_convention"           // a line source's convention for lines it does not list
	prodLineNotShipped  = "line_not_shipped"          // a line source places the CVE in parts the line's build, or the device, does not have
	prodLineOtherSystem = "line_other_system"         // a line source limits the CVE to systems the device's agent does not report
	prodSchemeFixed     = "scheme_fixed"              // the vendor's rows read in its scheme: past the fix of the train
	prodSchemeBefore    = "scheme_before"             // older than the first release the rows list
	prodSchemeStated    = "scheme_stated"             // the vendor's statements of unaffected releases
	prodSchemeElsewhere = "scheme_elsewhere"          // listed only on other hardware
	prodRanges          = "ranges"                    // NVD's or the CVE record's ranges, row by row
	prodPastRecordFix   = "past_record_fix"           // past a fix a partial record states for the train
	prodWindowsRelease  = "windows_release"           // the Windows release's own monthly update data
	prodWindowsSibling  = "windows_sibling"           // read with the rows of another Windows release on the same build
	prodWindowsShipped  = "windows_shipped_after_fix" // the Windows release first shipped after the fix of every release the entry lists
	prodEveryReading    = "every_reading"             // every reading of the record gave the verdict
	prodOtherSeries     = "other_series"              // the exploited list names other Juniper series
	prodOthersOnly      = "others_only"               // NVD lists other products only
	prodRuledOutNoProof = "ruled_out_no_proof"        // outside every row with nothing that proves it
	prodLineAfterFix    = "line_released_after_fix"   // the version's release line was first released after the fix the rows state
	prodSameLineFix     = "same_line_fix"             // past a fix the rows state on the version's own release line, as the release-line data names it
	prodGoneNoLine      = "gone_no_line"              // a finding on no line that is not detected any more
	prodCommunity       = "community"                 // the line's readings of the shared research feed (communityShadow): never a closer
	prodDescribed       = "nvd_description"           // past the last affected release NVD's description states for the train
	gateWouldIdentity   = "identity"                  // the step is an identity rule: not a decision about this product
)

// gateShadow is what the gate reads from one matcher step: the producer, the proofs and blockers, and what the step established about
// the installation (product names the identity rules matched to the line, the release line and the version as the step's source
// numbers them).
type gateShadow struct {
	producer string
	proofs   []Proof
	blockers []Blocker
	identity bool
	// named: the products the rows of a "Multiple Products" entry name, none of them the line's (othersNamed); "" otherwise. No proof:
	// the gate holds the pair with cause others_named, and a finding of it that is no longer detected is held with them named.
	named    string
	products []ProductRef
	line     string
	ver      string
	// scheme is the scheme ver is written in, "" for the generic one (a vendor's notation: a core/versionscheme name).
	scheme string
	// stop is the cause the gate names when nothing the step states proves the pair (a step whose data states no proof of this
	// installation: a sibling release's rows, a convention for lines a source does not list, hardware read from a model's name); "" for
	// no_proof.
	stop GateCause
}

// ShadowGate switches the closing gate's report on or off for the next passes: with it on, the pass keeps the gate's answers in memory
// beside its counts, and for every finding that went away (for measurement runs). Off by default. Each closing step of a pass's match
// records what the gate would read from it either way: the coverage counts a pair "not affected" only when the gate proves it
// (coverOf). The gate's decision on a finding that went away reads its pair again (gateStepsOf). A pass reads the setting once, when it
// starts, and the device match stamp holds it: the first pass after a switch matches every device again, so its report never mixes the
// two settings.
func (s *Service) ShadowGate(on bool) { s.gateShadow.Store(on) }

// shadowGate makes every row of the device match record the gate's shadow.
func (d *devMatch) shadowGate() {
	for i := range d.infos {
		d.infos[i].shadow = true
	}
	for _, r := range d.own {
		if r != nil {
			r.info.shadow = true
		}
	}
}

// The shadows of the steps that state nothing are the same for every pair.
var stopShadows = func() map[string]*gateShadow {
	m := map[string]*gateShadow{}
	for _, p := range []string{prodOtherSeries, prodOthersOnly, prodRuledOutNoProof, prodEveryReading} {
		m[p] = &gateShadow{producer: p}
	}
	m[prodEdgeLegacy] = &gateShadow{producer: prodEdgeLegacy, identity: true}
	for p, c := range silenceCauses { // the rules of what the match no longer opens: no proof, their own cause (silence.go)
		m[p] = &gateShadow{producer: p, stop: c}
	}
	return m
}()

// shadowStop is a step the gate takes no proof from: whatever it decides, the gate leaves the pair undecided (no_proof). nil when the
// row records no shadow.
func shadowStop(in swInfo, producer string) *gateShadow {
	if !in.shadow {
		return nil
	}
	return stopShadows[producer]
}

// shadowOthersNamed is the step of a "Multiple Products" entry whose rows name only the products named, none of them the line's
// (othersNamed): no proof, the gate names them (CauseOthersNamed); nil when the row records no shadow.
func shadowOthersNamed(in swInfo, named string) *gateShadow {
	if !in.shadow {
		return nil
	}
	return &gateShadow{producer: prodOthersOnly, named: named}
}

// distroID is the distribution whose data judges a packaged row and the device's release as it names it ("" when none).
func distroID(in swInfo) (string, string) {
	if in.pkgDistro == nil {
		return "", ""
	}
	return in.pkgDistro.id, in.pkgRel
}

func distroScheme(distro string) string {
	switch distro {
	case "alpine":
		return SchemeAPK
	case DistroRHEL:
		return SchemeRPM
	}
	return SchemeDeb
}

// shadowDistro is the distribution's answer d (fixed release, not affected, or a release published after every fix) as a proof, scoped
// to exactly what the distribution's data states: its source package (as the data names it), the distribution's own build of the
// release the row is about in the pockets the row speaks for (rowBuilds), and the versions (from the fixed release on, or every one).
// The rows of the same release and package that state otherwise about the installation's build are blockers: a triage (the
// distribution is still assessing it), and an "affected, no fix yet" beside a fixed release (the distribution's files disagree).
func shadowDistro(in swInfo, v Vuln, d distroAnswer) *gateShadow {
	if !in.shadow {
		return nil
	}
	distro, _ := distroID(in)
	// the row that decided, as a statement of the release it is about (a release published after every fix: the device's release, of
	// which the data states nothing)
	status := "fixed"
	if d.kind == distroNotAffected {
		status = "not_affected"
	}
	decided := DistroFix{Distro: distro, Release: cmp.Or(d.from, d.release), Package: d.pkg, Status: status, Pro: d.pro, Fixed: d.fixed}
	// the rows about the installation's package: its source package's, or when its streams' rows decided it (streamJudge) theirs, and a
	// kernel's release's own beside them
	about := func(f DistroFix) bool { return f.Package == d.pkg }
	if streamSpeaks(in, v) {
		keys := streamKeys(in)
		about = func(f DistroFix) bool {
			return slices.Contains(keys, f.Package) || kernelSource(d.pkg) && f.Package == d.pkg
		}
	}
	if d.stream != "" { // a stream's word: about its own builds (rowBuilds), never Ubuntu Pro's ESM pocket
		decided.Package, decided.Pro = streamPackage(d.pkg, d.stream), false
	}
	p := Proof{CVE: v.CVE, Says: SaysNotAffected, Src: ProofSource{Format: FormatDistroTracker, Publisher: d.name, Ref: DistroSource(d.name)},
		Scope: Scope{Product: ProductRef{Vendor: distro, Product: d.pkg}, Origin: OriginSet{Builds: rowBuilds(decided, v.Distro)}, Platform: PlatformSet{Any: true}}}
	switch d.kind {
	case distroNotAffected:
		p.Kind, p.Producer, p.Scope.Versions = ProofStatedUnaffected, prodDistroNot, VersionSet{Every: true}
	case distroReleasedAfter: // the release's own build, main archive or Ubuntu Pro's, at or above every fix the data names
		p.Kind, p.Producer, p.Note = ProofReleasedAfterFix, prodDistroAfterFix, ReasonReleasedAfterFix
		p.Scope.Versions = VersionSet{Scheme: distroScheme(distro), Ranges: []Span{{From: d.fixed}}}
	default:
		p.Kind, p.Producer = ProofFixedAt, prodDistroFixed
		p.Scope.Versions = VersionSet{Scheme: distroScheme(distro), Ranges: []Span{{From: d.fixed}}}
	}
	g := &gateShadow{producer: p.Producer, proofs: []Proof{p}}
	build := packageBuild(in.build(), cmp.Or(strings.TrimSpace(in.buildVer()), strings.TrimSpace(in.personPkg)))
	for _, f := range v.Distro {
		// a stated "not affected" outranks Ubuntu's OSV record without a fixed event (which mixes "needed", "deferred" and "needs
		// triage": chooseInRelease), so only a fixed release has an "affected, no fix yet" beside it that disagrees; Red Hat's "under
		// investigation" never does (disagreeing: a fixed release of the package is the later word)
		if f.Distro != distro || !about(f) || f.Release != d.release || f.Status != distroTriage && (f.Status != "open" || d.kind == distroNotAffected) ||
			f.Status == distroTriage && distro == DistroRHEL {
			continue
		}
		if t, _ := (OriginSet{Builds: rowBuilds(f, v.Distro)}).contains(build); t != Yes || publicBelowProFix(decided, f) ||
			!rpmStatementSpeaksFor(f, strings.TrimSpace(in.pkgVer), in.pkgOrigin) {
			continue // about a pocket the installation is not of, about the public archive's builds below the Pro fix, or Red Hat's word
			// on the release's package beside a module stream's build or a build the family did not make
		}
		c := CauseRecordClash
		if f.Status == distroTriage {
			c = CauseDistroTriage
		}
		g.blockers = append(g.blockers, Blocker{CVE: v.CVE, Cause: c, Producer: p.Producer})
	}
	return g
}

// pocketESM is the Ubuntu Pro (Expanded Security Maintenance) pocket of a release.
const pocketESM = "esm"

// rowBuilds are the builds a distribution's row f (one of rows, the distribution's rows of one CVE) speaks for: the distribution's own
// build of f's release, and on Ubuntu the pockets of it the row is about. A fixed release or a "not affected" of the release itself is
// about its Pro pocket's builds too: an ESM upload is a later upload of the release's package (Ubuntu's version order places it after
// the release's update it was built on, and its tracker states one status per release, with the Pro pocket as where a fix is
// published), so a fix or a "not affected" of the release holds there; an "affected" or a triage of the release is about its main
// archive (a fix may come in the Pro pocket only). A row of Ubuntu Pro (esm-apps, esm-infra) is about the Pro pocket, and, unless it
// is a fixed release, about the main archive's build too when the release states nothing of its own about the package: Canonical
// tracks a universe package of an LTS release only in its Pro pocket, so its "not affected" (a statement about the release's code) or
// "affected" is the release's only word on it; a fixed release of the Pro pocket is an ESM upload, and a later public upload that
// sorts above it need not carry its patch, unless the release is past its standard support and the fix is numbered as the
// release's own update (proFixEveryBuild). Debian and Alpine have no such pocket.
func rowBuilds(f DistroFix, rows []DistroFix) []Origin {
	b := Origin{Kind: OriginDistro, Distro: f.Distro, Release: f.Release}
	if f.Distro != "ubuntu" {
		return []Origin{b}
	}
	if pkg, s, ok := streamOfKey(f.Package); ok { // a row of one of Ubuntu Pro's streams: its own builds only (ubuntustream.go)
		if !kernelSource(pkg) {
			b.Pocket = streamPocket[s] // a userland build of the stream carries its mark (packageBuild)
		}
		return []Origin{b} // a kernel's mark is its name: the proof's product (the stream's kernel source) scopes it
	}
	esm := b
	esm.Pocket = pocketESM
	switch {
	case proFixEveryBuild(f):
		return []Origin{b, esm}
	case f.Pro && slices.ContainsFunc(rows, func(r DistroFix) bool {
		return !r.Pro && r.Distro == f.Distro && r.Release == f.Release && r.Package == f.Package
	}):
		return []Origin{esm}
	case f.Pro && f.Status == "fixed": // a fixed release of the Pro pocket: an ESM upload's lineage, not a public upload's
		return []Origin{esm}
	case f.Pro, f.Status == "fixed", f.Status == "not_affected":
		return []Origin{b, esm}
	}
	return []Origin{b}
}

// proFixEveryBuild says row f is a fixed release of Ubuntu Pro that speaks for every own build of its release at or above it, the
// main archive's included: the release is past its standard support (distro-info's end, at the time the match runs), when Canonical
// numbers its ESM updates as the release's own ("5.4.0-216.236", "2.4.1-0ubuntu0.20.04.5": no ESM mark) and the public archive takes
// no more uploads, so a build at or above the fix can only be that ESM update. A fix with the ESM mark ("+esm1", "~esm1") is an ESM
// upload a later public upload may sort above, and on a release still in standard support a public upload may sort above any Pro
// fix: those speak for the Pro pocket only (an installation read as the main archive's build stays without that word).
func proFixEveryBuild(f DistroFix) bool {
	return f.Pro && f.Status == "fixed" && f.Distro == "ubuntu" && f.Fixed != "" && !ubuntuESMRE.MatchString(debver.Revision(f.Fixed)) &&
		standardSupportEnded(f.Distro, f.Release, supportClock())
}

// ubuntuESMRE is the mark of an Ubuntu Pro (ESM) upload in a revision: "+esm3" after the release's last update, "~esm1" for a package
// with no update of its own.
var ubuntuESMRE = regexp.MustCompile(`[+~]esm[0-9]+`)

// packageBuild is the build of distribution origin o that package release ver is: of the release its revision is marked for
// (markedRelease: a build left from the release the device was upgraded from is that release's), and on Ubuntu of the release's Pro
// pocket when its revision carries the ESM mark, or of its FIPS streams' pocket when it carries their mark (fipsBuild: no row of the
// release's own speaks for it, ubuntustream.go). Any other origin is o.
func packageBuild(o Origin, ver string) Origin {
	if o.Kind != OriginDistro {
		return o
	}
	o.Release = markedRelease(o.Distro, o.Release, ver)
	if o.Distro == "ubuntu" {
		switch rev := debver.Revision(ver); {
		case fipsBuild(rev):
			o.Pocket = familyPocket[familyFIPS]
		case ubuntuESMRE.MatchString(rev):
			o.Pocket = pocketESM
		}
	}
	return o
}

// ownProduct is the first name the line is identified by (never one an AI chose, nor a kind fold of one); zero when none.
func ownProduct(in swInfo) ProductRef {
	for _, id := range in.ids {
		if !id.weak && !id.fold {
			return ProductRef{Vendor: id.vendor, Product: id.product}
		}
	}
	return ProductRef{}
}

// asRead is a proof whose version scope is the installation's version as the step read it (its own check of the version is taken as
// it is: the producer's own scope is not modelled yet), for the product the line is identified by, upstream builds only.
func asRead(producer string, k ProofKind, f Format, v Vuln, in swInfo, ver string) Proof {
	vs := VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: ver, To: ver, ToIncl: true}}}
	switch k {
	case ProofBeforeIntroduced:
		vs.Ranges = []Span{{To: ver, ToIncl: true}}
	case ProofStatedUnaffected, ProofOtherHardware, ProofOtherPlatform:
		vs = VersionSet{Every: true}
	}
	return Proof{Kind: k, CVE: v.CVE, Says: SaysNotAffected, Producer: producer, Src: ProofSource{Format: f},
		Scope: Scope{Product: ownProduct(in), Origin: OriginSet{Upstream: true}, Versions: vs, Platform: PlatformSet{Any: true}}}
}

// shadowPlatformFixed is the platform list's distribution step: the distribution's fix of its branch that proved it (ps), as the
// distribution's data states it: its package (the platform list names which one the product is: an identity step, recorded as a name
// of the line), that branch's own build, from the fixed release on.
func shadowPlatformFixed(v Vuln, in swInfo, ps platformState) *gateShadow {
	if !in.shadow {
		return nil
	}
	pkg := ProductRef{Vendor: ps.distro, Product: ps.pkg}
	p := Proof{Kind: ProofFixedAt, CVE: v.CVE, Says: SaysNotAffected, Producer: prodPlatformFixed,
		Src: ProofSource{Format: FormatDistroTracker, Publisher: platformName(ps.distro)},
		Scope: Scope{Product: pkg, Origin: OriginSet{Builds: rowBuilds(DistroFix{Distro: ps.distro, Release: ps.branch, Status: "fixed"}, nil)}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: distroScheme(ps.distro), Ranges: []Span{{From: ps.fix}}}}}
	return &gateShadow{producer: prodPlatformFixed, proofs: []Proof{p}, products: []ProductRef{pkg}}
}

// shadowSchemed is the vendor's own verdict: a release-line statement (lr, when it decides) or the vendor's rows read in its scheme.
// install is the line's own installation key (storedLine of its row), which a proof about this one line names.
func shadowSchemed(v Vuln, in swInfo, lr lineRead, sr schemeRead, install string) *gateShadow {
	if !in.shadow {
		return nil
	}
	if lr.decides() {
		return shadowLine(v, in, lr, install)
	}
	return shadowScheme(v, in, sr)
}

// shadowLine is a vendor's release-line statement as a proof about the line it names: a fix, a last affected release or an
// introduction on that line, or the line stated not affected. A convention for lines the source does not list states nothing. A
// reviewed database's ranges (shadowRangeSource) are an OSV record's statement about the product's versions. Parts of the product the
// line's build does not ship (lineRead.parts) are a proof about this one installation (install, its key): its build is the one the
// line's own name names, which a sibling line of the same product may not share.
func shadowLine(v Vuln, in swInfo, lr lineRead, install string) *gateShadow {
	if lr.cover.ranges() {
		return shadowRangeSource(v, in, lr)
	}
	g := &gateShadow{line: lr.line, ver: lr.ver}
	if p := ownProduct(in); !p.zero() {
		g.products = []ProductRef{p}
	}
	base := Proof{CVE: v.CVE, Says: SaysNotAffected, Src: ProofSource{Format: FormatLineSource, Ref: lr.cover.Ref},
		Scope: Scope{Product: ownProduct(in), Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true}}}
	switch {
	case lr.convention: // the source's rule for lines it does not list: no document states it about this line
		g.producer, g.stop = prodLineConvention, CauseLineNotStated
		return g
	case len(lr.elsewhere) > 0: // in parts of the product's family this device does not have: this one installation, at every version
		g.producer = prodLineNotShipped
		base.Kind, base.Scope.Versions, base.Scope.Install, base.Note = ProofNotShipped, VersionSet{Every: true}, install, elsewhereSaid(lr, v.CVE)+"."
	case len(lr.systems) > 0: // the vendor names the systems the flaw is on: every other one
		g.producer = prodLineOtherSystem
		base.Kind, base.Scope.Versions, base.Note = ProofOtherPlatform, VersionSet{Every: true}, systemsSaid(in, lr, v.CVE)+"."
		base.Scope.Platform = PlatformSet{OS: lr.systems, Except: true}
	case len(lr.parts) > 0: // in parts the build does not ship: every version of it, from the line the build fact holds from
		g.producer = prodLineNotShipped
		vs := VersionSet{Every: true}
		if lr.absence.FromLine != "" {
			vs.Lines = []string{lr.line}
		}
		base.Kind, base.Scope.Versions, base.Scope.Install, base.Note = ProofNotShipped, vs, install, notShippedSaid(lr, v.CVE)+"."
	case lr.verdict == lineUnaffected:
		g.producer = prodLineUnaffected
		base.Kind, base.Scope.Versions = ProofStatedUnaffected, VersionSet{Every: true, Lines: []string{lr.line}}
	default:
		g.producer = prodLineFixed
		vs := VersionSet{Scheme: SchemeGeneric, Lines: []string{lr.line}}
		if lineInScheme(lr) { // the version and the row's bound both read in the product's scheme, as lineContains compared them
			vs.Scheme, g.scheme = lr.product.Scheme, lr.product.Scheme
		}
		switch {
		case lr.row.Introduced != "" && (VersionRange{EndExcl: lr.row.Introduced}).Contains(lr.ver) == Yes:
			base.Kind, vs.Ranges = ProofBeforeIntroduced, []Span{{To: lr.row.Introduced}}
		case lr.row.Fixed != "":
			base.Kind, vs.Ranges = ProofFixedAt, []Span{{From: lr.row.Fixed}}
		default:
			base.Kind, vs.Ranges = ProofFixedAt, []Span{{From: lr.row.LastAffected, FromExcl: true}}
		}
		base.Scope.Versions = vs
	}
	base.Producer = g.producer
	g.proofs = []Proof{base}
	return g
}

// shadowRangeSource is a reviewed database's ranges (an OSV record of GitHub's or the Go team's reviewed advisories) as a proof: at or
// past a range's fix, or past its last affected release, up to the next range's first release (OSV's own semantics: a version in no
// range is not affected); or below the first range's start (an introduction, which closes no exploited CVE). Generic version order, no
// release line.
func shadowRangeSource(v Vuln, in swInfo, lr lineRead) *gateShadow {
	g := &gateShadow{producer: prodLineFixed, ver: lr.ver}
	if p := ownProduct(in); !p.zero() {
		g.products = []ProductRef{p}
	}
	vs := VersionSet{Scheme: SchemeGeneric}
	p := Proof{CVE: v.CVE, Says: SaysNotAffected, Producer: prodLineFixed, Src: ProofSource{Format: FormatOSV, Publisher: lr.cover.Name, Ref: lr.cover.Ref,
		StatedAt: lr.cover.StatedAt, DefaultUnaffected: true}, Scope: Scope{Product: ownProduct(in), Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true}}}
	switch {
	case lr.row.Introduced != "" && (VersionRange{EndExcl: lr.row.Introduced}).Contains(lr.ver) == Yes:
		p.Kind, vs.Ranges = ProofBeforeIntroduced, []Span{{To: lr.row.Introduced}}
	case lr.row.Fixed != "" && lr.row.Explicit:
		p.Kind, vs.Ranges = ProofFixedAt, []Span{{From: lr.row.Fixed, To: lr.until}}
	default: // a last affected release is no fix, and an affected-only row proves nothing (rangeVerdict never decides on either)
		return g
	}
	p.Scope.Versions = vs
	g.proofs = []Proof{p}
	return g
}

// lineInScheme says the version and every bound of the deciding row read in the product's version scheme (the matcher compared them
// there, lineContains): the gate then states and compares them in that notation.
func lineInScheme(lr lineRead) bool {
	sc, ok := versionscheme.Lookup(lr.product.Scheme)
	if !ok || lr.product.Scheme == "" {
		return false
	}
	for _, x := range []string{lr.ver, lr.row.Fixed, lr.row.LastAffected, lr.row.Introduced} {
		if _, ok := sc.Parse(x); x != "" && !ok {
			return false
		}
	}
	return true
}

// shadowRanges is a "not affected" from the ranges of judgeRanges' last step: a Windows release's own data (its build's month, or the
// release first shipped after the fix) or a sibling release's (w), every reading of the record, a partial record's fix, or the rows
// themselves (rangeProofs).
func shadowRanges(in swInfo, v Vuln, key []identity, proof proofKind, w winVerdict, agreed bool, agreedBy *Proof) *gateShadow {
	switch {
	case !in.shadow:
		return nil
	case agreed:
		return shadowReadings(in, v, key, agreedBy)
	case proof == proofRelease && w.shipped != nil:
		return shadowShipped(in, v, *w.shipped)
	case proof == proofRelease:
		return &gateShadow{producer: prodWindowsRelease, proofs: []Proof{asRead(prodWindowsRelease, ProofFixedAt, FormatMSRelease, v, in, in.ver)}}
	case w.via != "":
		return shadowSibling(in, v)
	case v.RangesFrom == RangesCVEOrgPartial:
		g := &gateShadow{producer: prodPastRecordFix, proofs: []Proof{asRead(prodPastRecordFix, ProofFixedAt, FormatCVE5, v, in, in.ver)}}
		after, products := lineAfterFix(in, v, key)
		g.proofs, g.products = append(g.proofs, after...), products
		return g
	}
	return rangeProofs(in, v, key)
}

// shadowShipped is a Windows release first shipped after the fix of every release the entry lists (windowsDecide's winShipped): a
// ProofReleasedAfterFix of Microsoft's release data, which dates the fix builds NVD's rows state and the release's first public build,
// about the device's release from that build on (the device runs it or later: windowsDecide checked), the vendor's own build, every
// platform.
func shadowShipped(in swInfo, v Vuln, ship winShip) *gateShadow {
	d, ok := winDevice(in)
	if !ok || d.rel.GARev == 0 {
		return &gateShadow{producer: prodWindowsShipped, stop: CauseLineNotStated}
	}
	first := fmt.Sprintf("10.0.%d.%d", d.rel.Build, d.rel.GARev)
	p := Proof{Kind: ProofReleasedAfterFix, CVE: v.CVE, Says: SaysNotAffected, Producer: prodWindowsShipped,
		Src: ProofSource{Format: FormatMSRelease, Publisher: "Microsoft", Ref: ship.kb},
		Scope: Scope{Product: ownProduct(in), Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: first}}}},
		Note: fmt.Sprintf("%s first shipped as %s, which carries Microsoft's update of %s, a later month than the last fix build NVD states for %s (10.0.%d.%d, %s).",
			d.rel.Display, first, ship.gaDay.Format(time.DateOnly), v.CVE, ship.build, ship.rev, ship.day.Format(time.DateOnly))}
	return &gateShadow{producer: prodWindowsShipped, proofs: []Proof{p}}
}

// shadowSibling is a "not affected" the rows of a sibling Windows release decided (windowsDecide's via: one code base, NVD lists the
// sibling and not the device's release). NVD states the fix of the sibling's build only, so the gate reads it for the device's release
// only where Microsoft's release information names one update for both builds: the same KB at the same revision, at or past the
// sibling's fix. That update is the device's release's own cumulative update and carries what it carries on the sibling's build, so the
// proof is a fix of the device's release from that revision on (on the row's target when the row pins one). Every sibling row the match
// read for the device must have such an update; else nothing is proved and the pair stays undecided with line_not_stated (the rows
// name another release).
func shadowSibling(in swInfo, v Vuln) *gateShadow {
	if !in.shadow {
		return nil
	}
	g := &gateShadow{producer: prodWindowsSibling, stop: CauseLineNotStated}
	d, ok := winDevice(in)
	if !ok || d.rel.Server {
		return g
	}
	var proofs []Proof
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		l, isWin := winListedOf(c)
		if !isWin || l.server || l.build == 0 || l.build == d.rel.Build || !d.sameLine(l.build) {
			continue // not a sibling's row
		}
		plat := PlatformSet{Any: true}
		if tgt, lit := c.TargetHW.Literal(); c.TargetHW.Kind == Value && lit {
			if d.target != "" && tgt != d.target {
				continue // another target's row: the match did not read it for this device
			}
			plat = PlatformSet{Arch: []string{tgt}}
		}
		p, ok := sharedUpdateFix(c, af.Range, d, v.CVE)
		if !ok {
			return g
		}
		p.Scope.Platform = plat
		proofs = append(proofs, p)
	}
	g.proofs = proofs
	return g
}

// sharedUpdateFix is the fix NVD states in a sibling's row (c, r: an excluded end at a build of the device's line, nothing else pinned)
// as a fix of the device's release: from the first update Microsoft's release information lists for both builds at the same revision
// with the same KB, at or past the row's fixed revision. false when the row states no such fix or no such update is listed.
func sharedUpdateFix(c CPE, r VersionRange, d winDev, cve string) (Proof, bool) {
	if c.Version.Kind != Any || !winUnpinned(c, d) || r.EndIncl != "" {
		return Proof{}, false
	}
	m := winBoundRE.FindStringSubmatch(r.EndExcl)
	if m == nil {
		return Proof{}, false
	}
	build, _ := strconv.Atoi(m[1])
	fix, _ := strconv.Atoi(m[2])
	if build == d.rel.Build || !d.sameLine(build) || fix <= 0 {
		return Proof{}, false
	}
	for _, s := range []string{r.StartIncl, r.StartExcl} {
		if sm := winBoundRE.FindStringSubmatch(s); s != "" && (sm == nil || sm[1] != m[1]) {
			return Proof{}, false
		}
	}
	sib := map[int]string{}
	for _, u := range winrel.Updates(build, false) {
		sib[u.Rev] = u.KB
	}
	for _, u := range winrel.Updates(d.rel.Build, false) { // oldest first
		if u.Rev < fix || u.KB == "" || sib[u.Rev] != u.KB {
			continue
		}
		from := fmt.Sprintf("10.0.%d.%d", d.rel.Build, u.Rev)
		return Proof{Kind: ProofFixedAt, CVE: cve, Says: SaysNotAffected, Producer: prodWindowsSibling,
			Src: ProofSource{Format: FormatMSRelease, Publisher: "Microsoft", Ref: u.KB},
			Scope: Scope{Product: ProductRef{Vendor: "microsoft", Product: d.rel.Product}, Origin: OriginSet{Upstream: true},
				Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: from}}}},
			Note: fmt.Sprintf("NVD states the fix in %s; Microsoft lists %s as 10.0.%d.%d and %s", r.EndExcl, u.KB, build, u.Rev, from)}, true
	}
	return Proof{}, false
}

// shadowReadings is a "not affected" every reading of the record gave (everyReading): the gate reads the statement the readings rest on
// (by: the record's fix on the version's own release train, or the systems the vendor's own record names), with the rows' affected
// statements and blockers beside it. A verdict that rests on no statement the gate can read (a third party's system beside NVD's rows)
// states nothing.
func shadowReadings(in swInfo, v Vuln, key []identity, by *Proof) *gateShadow {
	if by == nil {
		return shadowStop(in, prodEveryReading)
	}
	rows := rangeProofs(in, v, key)
	g := &gateShadow{producer: prodEveryReading, products: rows.products, blockers: rows.blockers}
	for _, p := range rows.proofs {
		if p.Says == SaysAffected {
			g.proofs = append(g.proofs, p)
		}
	}
	p := *by
	p.CVE, p.Says, p.Producer = v.CVE, SaysNotAffected, prodEveryReading
	g.proofs = append(g.proofs, p)
	return g
}

// shadowRuledOut is a pair the generic rows rule out with nothing in them that proves it (a partial record outside its list, a line the
// rows do not list): the gate reads only a release line first released after the rows' fix (lineAfterFix), with a row the reader lost
// as a blocker. Windows rows are read by the Windows steps alone: their pairs state nothing here.
func shadowRuledOut(in swInfo, v Vuln, key []identity, isWin bool) *gateShadow {
	if !in.shadow {
		return nil
	}
	if isWin {
		return shadowStop(in, prodRuledOutNoProof)
	}
	after, products := lineAfterFix(in, v, key)
	if len(after) == 0 {
		return shadowStop(in, prodRuledOutNoProof)
	}
	g := &gateShadow{producer: prodLineAfterFix, proofs: after, products: products}
	if lostRow(in, v, key) {
		g.blockers = []Blocker{{CVE: v.CVE, Cause: CauseLostRow, Producer: prodLineAfterFix}}
	}
	return g
}

// rangeProofs reads v's rows that name the line (its own names, or the exploited list's key) one by one. Each row's affected span is
// an affected statement; a row's end is a fix (an excluded end) or a last affected release (an included end) on its line: the fix holds
// up to the next row's start, and past the last row only when the rows are one line of releases (oneReleaseLine); a record that lists
// every affected version (VendorList) states every other version not affected. A row of a product only the exploited list's key names
// is a statement about that product, not about the line's. A row the reader lost blocks, unless rows of NVD's own name the line. A row of another release of the product than
// the version's (rowOfAnotherRelease: "sql_server_2019" for a SQL Server 2017 build) states nothing about the line.
//
// When every row of NVD's that names the line pins a platform the device's agent reports the line is not on (platformApart: a build
// for Android or iOS on a Windows PC, an x86 build where the line's name says 64-bit), and none was lost, NVD states the flaw only on
// those platforms: a ProofOtherPlatform of NVD's format, scoped to every platform but the ones the rows pin. A row with no platform
// ("*" or "-"), a host application's word, a platform the device may be on, or one only a person or a product's practice names keeps
// it out. The gate refuses it for an exploited CVE (allowedProof).
//
// A CVE record's rows (a complete list: RangesFrom) state their platforms in the record itself: an entry limited to operating systems
// gives a row per system, kept as target_sw. When every row of the record that names the line is such a row, written by the product's
// own CNA (Affected.VendorCNA: a third party names the system it tested on), none was lost, and none is for the system the device's
// agent reports, the record names the flaw on those systems alone: a ProofOtherPlatform of the CVE record's format, under the same
// rules as NVD's and refused for an exploited CVE as well.
func rangeProofs(in swInfo, v Vuln, key []identity) *gateShadow {
	g := &gateShadow{producer: prodRanges}
	f := FormatNVDCPE
	if v.RangesFrom != "" {
		f = FormatCVE5
	}
	type row struct {
		af  Affected
		ref ProductRef
		src ProofSource
		// aside: a record row read beside NVD's that holds the version, set aside by a fix of the version's own line (asideReader):
		// it states nothing affected here, as decide reads it
		aside bool
	}
	var rows []row
	var apart []ProductRef              // the products of the rows platformApart rules out, when every row is one
	var apartOS, apartArch []string     // the platforms those rows pin
	everyApart := true                  // every row naming the line is one platformApart rules out
	runningOn := false                  // one of them is ruled out by its "running on" condition (runsElsewhere)
	starts := map[ProductRef][]string{} // the starts and exact versions of each product's rows
	ranges := map[ProductRef][]VersionRange{}
	sib := siblingsOf(&v)
	byNVD := nvdSpeaks(in, v, key)
	ar := newAsideReader(in, &v, key, sib)
	// the rows the match reads, then the lists of the products whose own CNA states every unlisted version unaffected (VendorLists:
	// on an exploited-list entry the match reads NVD's rows alone, and the vendor's word is in its record)
	for i, af := range slices.Concat(v.Affected, v.VendorLists) {
		src := ProofSource{Format: f, Publisher: cmp.Or(v.rangeOrigin(), RangeNVD), Ref: af.CPE, DefaultUnaffected: af.VendorList}
		if i >= len(v.Affected) {
			src = ProofSource{Format: FormatCVE5, Publisher: RangeCNA, OwnCNA: true, Ref: af.CPE, DefaultUnaffected: true}
		}
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if in.fwNotationUnread(c, af) || in.foldRow(c, af) == foldUnread { // a row of the device's own firmware, or one only a kind fold of
			// the line's names reaches, in a notation the line cannot be read against: it may be about the device, so the other rows prove
			// nothing beside it (versionscheme.SameShape)
			g.blockers = append(g.blockers, Blocker{CVE: v.CVE, Cause: CauseRowUnread, Producer: prodRanges})
			continue
		}
		own, byKey, _ := entryFor(c, af, in, key)
		if !own && !byKey {
			continue
		}
		if rowOfAnotherRelease(c, af.Range, in.ver) {
			continue // a row of another release of the product: a statement about that release
		}
		// a CVE record's system is the vendor's word on its builds only in its own CNA's record that states every unlisted version
		// unaffected (recordSpeaksApart): a third party's names the system it tested on, and an entry without that defaultStatus says
		// nothing of what it does not list
		// an NVD row's "running on" condition is read the same way (runsElsewhere: its systems alone, as the device's agent reports
		// the line's, the vendor's own record not speaking for the product beside it, on no exploited list)
		runOS, runsOn := []string(nil), false
		if f == FormatNVDCPE && !af.Lost {
			runOS, runsOn = in.runsElsewhere(af, c, &v)
		}
		if os, arch, ok := in.install.platformApart(c, in.cpe, in.hasCPE); ok && !af.Lost && (f == FormatNVDCPE || recordSpeaksApart(af)) {
			if ref := cpeProduct(c); !slices.ContainsFunc(apart, ref.same) {
				apart = append(apart, ref)
			}
			apartOS, apartArch = append(apartOS, os...), append(apartArch, arch...)
		} else if runsOn {
			if ref := cpeProduct(c); !slices.ContainsFunc(apart, ref.same) {
				apart = append(apart, ref)
			}
			apartOS, runningOn = append(apartOS, runOS...), true
		} else {
			everyApart = false
		}
		if _, ok := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib); !ok || runsOn || in.install.unspoken(c, af.Range, in.cpe, in.hasCPE, sib) {
			continue // a row of another edition, system or architecture: a statement about another build
		}
		vn, _ := c.Vendor.Literal()
		pn, _ := c.Product.Literal()
		ref := ProductRef{Vendor: vn, Product: pn}
		if own {
			g.products = append(g.products, ref)
		}
		if af.Lost && !byNVD {
			g.blockers = append(g.blockers, Blocker{CVE: v.CVE, Cause: CauseLostRow, Producer: prodRanges})
		}
		aside := i < len(v.Affected) && ar.asideOf(af)
		rows = append(rows, row{af, ref, src, aside})
		r := af.Range
		if !aside { // a row set aside widens no fix (branched, majors); its starts still bound one
			ranges[ref] = append(ranges[ref], r)
		}
		starts[ref] = append(starts[ref], rangeStarts(r)...)
		if ver, ok := c.Version.Literal(); ok && r.IsZero() && ver != "" && ver != "*" && ver != "-" {
			starts[ref] = append(starts[ref], ver)
		}
	}
	branched := map[ProductRef]bool{} // the rows are not one line of releases
	for ref, rs := range ranges {
		branched[ref] = !oneReleaseLine(rs)
	}
	majors := map[ProductRef]bool{}
	for ref, rs := range ranges {
		majors[ref] = namesMajors(rs)
	}
	listed := map[ProductRef]*VersionSet{} // a complete list's affected versions, per product
	listedBy := map[ProductRef]ProofSource{}
	everyListed := map[ProductRef]bool{} // a complete list that lists every version: nothing else is stated
	for _, x := range rows {
		r, ref, src := x.af.Range, x.ref, x.src
		base := Scope{Product: ref, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true}}
		aff := Proof{Kind: ProofFixedAt, CVE: v.CVE, Src: src, Says: SaysAffected, Producer: prodRanges, Scope: base}
		c, _ := x.af.cpe()
		scheme := SchemeGeneric
		if sc, ok := notedScheme(c, r, in.ver); ok { // the row's maker's notation (notation.go): its versions, and the line's, are read only in it
			scheme = sc.Name
			g.scheme, g.ver = sc.Name, in.ver
		}
		var span *Span
		switch {
		case r.IsZero():
			if ver, ok := c.Version.Literal(); ok && ver != "" && ver != "*" && ver != "-" {
				aff.Scope.Versions = VersionSet{Scheme: scheme, Exact: []string{ver}}
			} else {
				aff.Scope.Versions = VersionSet{Every: true}
			}
		default:
			sp := Span{From: cmp.Or(r.StartIncl, r.StartExcl), FromExcl: r.StartIncl == "" && r.StartExcl != "", To: cmp.Or(r.EndExcl, r.EndIncl), ToIncl: r.EndExcl == "" && r.EndIncl != ""}
			if sp.From == "0" {
				sp.From = ""
			}
			span = &sp
			aff.Scope.Versions = VersionSet{Scheme: scheme, Ranges: []Span{sp}}
		}
		if !x.aside {
			g.proofs = append(g.proofs, aff)
		}
		if x.af.VendorList {
			if aff.Scope.Versions.Every {
				everyListed[ref] = true
			}
			if listed[ref] == nil {
				listed[ref] = &VersionSet{Scheme: scheme, AllExceptListed: true}
				listedBy[ref] = ProofSource{Format: FormatCVE5, Publisher: cmp.Or(v.rangeOrigin(), RangeCNA), DefaultUnaffected: true}
			}
			if x.src.OwnCNA { // the product's own CNA's list (VendorLists)
				listedBy[ref] = ProofSource{Format: FormatCVE5, Publisher: RangeCNA, OwnCNA: true, DefaultUnaffected: true}
			}
			listed[ref].Ranges = append(listed[ref].Ranges, aff.Scope.Versions.Ranges...)
			listed[ref].Exact = append(listed[ref].Exact, aff.Scope.Versions.Exact...)
		}
		if span == nil || span.To == "" || x.af.AffectedOnly {
			continue
		}
		fix := Proof{Kind: ProofFixedAt, CVE: v.CVE, Src: src, Says: SaysNotAffected, Producer: prodRanges, Scope: base}
		to := fixEnd(span.To, starts[ref], branched[ref], majors[ref])
		if scheme != SchemeGeneric && to != "" {
			sc, ok := versionscheme.NotationScheme(scheme)
			if ok {
				_, ok = sc.Bound(to)
			}
			if !ok {
				continue // a next line the notation does not read: no fix proof, never one open past that line
			}
		}
		fix.Scope.Versions = VersionSet{Scheme: scheme, Ranges: []Span{{From: span.To, FromExcl: span.ToIncl, To: to}}}
		g.proofs = append(g.proofs, fix)
	}
	for ref, l := range listed {
		if everyListed[ref] {
			continue
		}
		g.proofs = append(g.proofs, Proof{Kind: ProofStatedUnaffected, CVE: v.CVE, Says: SaysNotAffected, Producer: prodRanges,
			Src:   listedBy[ref],
			Scope: Scope{Product: ref, Origin: OriginSet{Upstream: true}, Versions: *l, Platform: PlatformSet{Any: true}}})
	}
	for _, x := range rows { // a fix on the version's own release line, as the release-line data names the line
		if x.af.AffectedOnly {
			continue
		}
		if p, ok := sameLineFix(in, v, x.ref, x.af.Range, x.src, starts[x.ref]); ok {
			g.proofs = append(g.proofs, p)
		}
	}
	// the ranges the product's own CNA states unaffected (Vuln.StatedUnaffected): each states those versions not affected
	for _, u := range v.StatedUnaffected {
		c, err := u.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, _, _ := entryFor(c, u, in, key); !own {
			continue
		}
		vn, _ := c.Vendor.Literal()
		pn, _ := c.Product.Literal()
		ref := ProductRef{Vendor: vn, Product: pn}
		if !slices.ContainsFunc(g.products, ref.same) { // the line's own product, as the vendor's record names it
			g.products = append(g.products, ref)
		}
		r := u.Range
		sp := Span{From: cmp.Or(r.StartIncl, r.StartExcl), FromExcl: r.StartIncl == "" && r.StartExcl != "", To: cmp.Or(r.EndExcl, r.EndIncl), ToIncl: r.EndExcl == "" && r.EndIncl != ""}
		if sp.From == "0" {
			sp.From = ""
		}
		vs := VersionSet{Scheme: SchemeGeneric, Ranges: []Span{sp}}
		if sp.From == "" && sp.To == "" {
			vs = VersionSet{Every: true}
		}
		g.proofs = append(g.proofs, Proof{Kind: ProofStatedUnaffected, CVE: v.CVE, Says: SaysNotAffected, Producer: prodRanges,
			Src:   ProofSource{Format: FormatCVE5, Publisher: RangeCNA, OwnCNA: true, Ref: u.CPE},
			Scope: Scope{Product: ref, Origin: OriginSet{Upstream: true}, Versions: vs, Platform: PlatformSet{Any: true}}})
	}
	after, _ := lineAfterFix(in, v, key) // a release line first released after the fix: what a fix past the last row cannot reach
	g.proofs = append(g.proofs, after...)
	if everyApart && len(apart) > 0 && f == FormatCVE5 {
		// an entry of the record naming the product with more words ("Quillstack for Windows") or fewer speaks for the line too
		os, ok := nearRowsApart(in, v, key, apart)
		everyApart, apartOS = ok, append(apartOS, os...)
	}
	if everyApart && len(apart) > 0 {
		slices.Sort(apartOS)
		slices.Sort(apartArch)
		pl := PlatformSet{OS: slices.Compact(apartOS), Arch: slices.Compact(apartArch), Except: true}
		src, note := ProofSource{Format: FormatNVDCPE, Publisher: cmp.Or(v.rangeOrigin(), RangeNVD)},
			"Every NVD row for the product names another platform than the one the device's agent reports."
		if runningOn {
			note = "Every NVD row for the product names another platform than the one the device's agent reports, in its name or in the " +
				"operating systems it runs on."
		}
		if f == FormatCVE5 {
			src, note = ProofSource{Format: FormatCVE5, Publisher: cmp.Or(v.rangeOrigin(), RangeCNA), OwnCNA: true},
				"Every entry of the vendor's own CVE record for the product names another system than the one the device's agent reports."
		}
		for _, ref := range apart {
			g.proofs = append(g.proofs, Proof{Kind: ProofOtherPlatform, CVE: v.CVE, Says: SaysNotAffected, Producer: prodRanges, Src: src,
				Scope: Scope{Product: ref, Origin: OriginSet{Upstream: true}, Versions: VersionSet{Every: true}, Platform: pl}, Note: note})
		}
	}
	return g
}

// recordSpeaksApart says CVE record row af states the systems its product is affected on as the vendor's whole word: the product's own
// CNA wrote it (VendorCNA), in a list complete for the product (VendorList), from an entry whose defaultStatus is "unaffected"
// (DefaultUnaffected). With no defaultStatus, or "unknown", what the entry does not list is unknown; "affected" says every version
// of the listed systems is affected and nothing of another one.
func recordSpeaksApart(af Affected) bool {
	return af.VendorCNA && af.VendorList && af.DefaultUnaffected && !af.Lost
}

// nearRowsApart reads the rows of v that do not name the line but name a product near one of products (the products of the rows that
// do) or of the line's own names: the same vendor and a product name that extends the other or that the other extends ("Quillstack
// for Windows", "Quillstack Desktop" beside "Quillstack"; productid.Norm), or the same product name under another vendor, as
// othersNamed reads a name the line's extends. A vendor's record that names a product per system ("… for Windows") speaks for the line
// in such an entry. ok is true only when each such row is ruled out the same way (another system the device's agent does not report,
// the vendor's own complete statement, not lost); os are the systems they pin. A row whose names cannot be read is near.
func nearRowsApart(in swInfo, v Vuln, key []identity, products []ProductRef) (os []string, ok bool) {
	names := make([]identity, 0, len(products)+len(in.ids)+1)
	for _, p := range products {
		names = append(names, identity{vendor: productid.Norm(p.Vendor), product: productid.Norm(p.Product)})
	}
	for _, id := range in.ids {
		if !id.fold { // a kind fold's rows are the line's own when they are read (entryFor)
			names = append(names, id)
		}
	}
	if in.hasCPE {
		if cv, okV := in.cpe.Vendor.Literal(); okV {
			if cp, okP := in.cpe.Product.Literal(); okP {
				names = append(names, identity{vendor: productid.Norm(cv), product: productid.Norm(cp)})
			}
		}
	}
	for _, af := range slices.Concat(v.Affected, v.VendorLists) {
		c, err := af.cpe()
		if err != nil {
			return nil, false
		}
		if own, byKey, _ := entryFor(c, af, in, key); own || byKey {
			continue // read with the line's own rows
		}
		cv, okV := c.Vendor.Literal()
		cp, okP := c.Product.Literal()
		if !okV || !okP {
			return nil, false
		}
		cv, cp = productid.Norm(cv), productid.Norm(cp)
		if !slices.ContainsFunc(names, func(i identity) bool {
			return i.ok() && (i.vendor == cv && (strings.HasPrefix(i.product, cp) || strings.HasPrefix(cp, i.product)) || i.vendor != cv && i.product == cp)
		}) {
			continue // another product
		}
		pinned, _, apart := in.install.platformApart(c, in.cpe, in.hasCPE)
		if !apart || !recordSpeaksApart(af) {
			return nil, false
		}
		os = append(os, pinned...)
	}
	return os, true
}

// rowOfAnotherRelease says the matcher's release rules (releaseRule) read NVD row c with range r as about another release of its
// product than version ver: an Office edition or a SQL Server release ("sql_server_2019 before 15.0.2190.7" for a SQL Server 2017
// build 14.0.x). Such a row states nothing about the version, whatever its range: neither that it is affected nor a fix.
func rowOfAnotherRelease(c CPE, r VersionRange, ver string) bool {
	exact := false
	if r.IsZero() {
		lit, ok := c.Version.Literal()
		if c.Version.Kind != Value || !ok {
			return false
		}
		r, exact = VersionRange{StartIncl: lit, EndIncl: lit}, true
	} else if c.Version.Kind != Any {
		return false
	}
	t, ok := releaseRule(c, r, exact, strings.TrimSpace(ver))
	return ok && t == No
}

// sameLineFix is a not-affected proof of kind ProofFixedAt for a row's fix (its excluded end) and the installed version on one release
// line: the product's release-line data (by CPE, v.Releases) names a line that both the fix and the version are releases of (the
// longest line name that is each one or a dot-separated prefix of it), and the version is a plain release at or past the fix. A
// line's releases come one after the other, so a later release of the fix's own line carries the fix. The proof speaks for the line
// from the fix up to the next line, or up to the next row's start inside the line; the vendor's own builds, every platform. A line
// the data does not name, a fix and a version on two lines, a line the data names lines inside of (17 beside 17.5: its releases are
// not one sequence), or a pre-release build proves nothing here.
//
// The proof never reaches a version the release-line rule (fixEnd) holds undecided on the same rows for a reason the line's name does
// not answer. A line named by its major is one sequence only where the vendor does not maintain its minors in parallel, and the rows
// are what says so:
//   - two rows starting inside the line on different minors (16.0.0 to 16.4.5 beside 16.6.0 to 16.6.2) are minors patched in
//     parallel: a minor between or after them may have shipped before the fix, so nothing is proved on that line;
//   - a row starting at the fix states the fix's own release affected: the fix proves nothing.
//
// A version on a later minor of the line than the fix's (two numbers) is proved only where the fix is a release of the line itself,
// as Firefox ESR 153.3.0 is (its minors count the line's releases), and the rows bound the line from above:
//   - a fix that is a patch of its minor (11.2.9, 11.0.9: a third number above 0; 6.3.0.2, 16.4.0-2: a fourth number or a suffix
//     after x.y.0) is a fix on that minor's maintenance branch, and a two-number fix (15.19) may be a minor line of its own: a later
//     minor (11.3.2, 6.4.0, 15.20) may have shipped before it. Only a fix of exactly three numbers ending in 0 is a release of the line;
//   - a fix row that starts inside the line (16.0.0 to 16.1.0) speaks for the minors it spans, not for the later ones (16.4.2);
//   - past every row (no row starts above the fix: 157.3.1 past rows up to 157.0.0), the release-line rule holds a fix to its own
//     two-number line whatever the lines are named, so this proof does too.
func sameLineFix(in swInfo, v Vuln, ref ProductRef, r VersionRange, src ProofSource, starts []string) (Proof, bool) {
	ver, fix := strings.TrimSpace(in.ver), r.EndExcl
	if fix == "" || ver == "" || notPlainRelease(ver) {
		return Proof{}, false
	}
	line, ok := namedLineOf(v.Releases, ref, fix)
	if !ok {
		return Proof{}, false
	}
	if l, ok := namedLineOf(v.Releases, ref, ver); !ok || l != line || hasInnerLine(v.Releases, ref, line) {
		return Proof{}, false
	}
	if c, ok := compareBound(ver, fix); !ok || c < 0 {
		return Proof{}, false
	}
	if parallelMinors(v.Releases, ref, line, starts) || slices.ContainsFunc(starts, func(st string) bool { return sameBound(st, fix) }) {
		return Proof{}, false
	}
	next := nextStart(fix, starts)
	if lineOfVersion(ver) != lineOfVersion(fix) { // a later minor of the line than the fix's
		n := leadingNumbers(fix, 3)
		if len(n) < 3 || fix != fmt.Sprintf("%d.%d.0", n[0], n[1]) || next == "" || startsOnLine(v.Releases, ref, line, rangeStarts(r)) {
			return Proof{}, false
		}
	}
	to, ok := nextReleaseLine(line)
	if !ok {
		return Proof{}, false
	}
	if next != "" {
		if c, ok := compareBound(next, to); !ok || c < 0 {
			to = next
		}
	}
	return Proof{Kind: ProofFixedAt, CVE: v.CVE, Says: SaysNotAffected, Producer: prodSameLineFix, Src: src,
		Scope: Scope{Product: ref, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: fix, To: to}}}},
		Note: fmt.Sprintf("%s and %s are releases of line %s (%s); the line's releases come one after the other.", fix, ver, line, releaseDateSource)}, true
}

// parallelMinors says the rows of p start inside named line line on two minors or more (their first two numbers): the vendor patches
// minors of the line in parallel.
func parallelMinors(rs []ProductReleases, p ProductRef, line string, starts []string) bool {
	minors := map[string]bool{}
	for _, st := range starts {
		if l, ok := namedLineOf(rs, p, st); ok && l == line {
			minors[lineOfVersion(st)] = true
		}
	}
	return len(minors) >= 2
}

// startsOnLine says one of starts is a release of p's named line line.
func startsOnLine(rs []ProductReleases, p ProductRef, line string, starts []string) bool {
	return slices.ContainsFunc(starts, func(st string) bool {
		l, ok := namedLineOf(rs, p, st)
		return ok && l == line
	})
}

// sameBound says a and b order as one bound.
func sameBound(a, b string) bool {
	c, ok := compareBound(a, b)
	return ok && c == 0
}

// hasInnerLine says p's release-line data names a line inside line ("17.5" inside "17").
func hasInnerLine(rs []ProductReleases, p ProductRef, line string) bool {
	return slices.ContainsFunc(rs, func(r ProductReleases) bool {
		return r.Product.same(p) && slices.ContainsFunc(r.Lines, func(l ReleaseLine) bool { return strings.HasPrefix(l.Line, line+".") })
	})
}

// namedLineOf is the release line of version ver among p's lines that the release-line data names: the longest line name that is
// ver or a dot-separated prefix of it, whatever its release day; false when none does.
func namedLineOf(rs []ProductReleases, p ProductRef, ver string) (string, bool) {
	best := ""
	for _, r := range rs {
		if !r.Product.same(p) {
			continue
		}
		for _, l := range r.Lines {
			n := l.Line
			if n == "" || !strings.HasPrefix(ver, n) || len(ver) > len(n) && ver[len(n)] != '.' {
				continue
			}
			if len(n) > len(best) {
				best = n
			}
		}
	}
	return best, best != ""
}

// oneReleaseLine says a product's rows are one line of releases, so the highest fix holds on past every row: no two rows start on
// different release lines (their first two numbers). A row with no start reaches down to the first release: it shares the line of a
// row whose first release it covers (NVD's "and earlier" row beside a bounded one, a long-term line inside the main line's range, an
// included end at a row's included start); when no row starts inside it, it is a line of its own. Rows up to 10.4.17 and from 11.0.0
// are two lines (11.0 kept a line of its own beside 10.4), as are rows before 11.0.0 and from 11.0.0; rows up to 146.0 and from 116.0
// to 140.6.0 are one; rows up to 2.138.3 and up to 2.153 one; rows up to 2.2.2 and from 2.1.0 and 2.2.0 two. A start that cannot be
// ordered against the end, or a row with two starts, shares no line with it.
func oneReleaseLine(rs []VersionRange) bool {
	top, topIncl := "", false // the highest end of the rows with no start, and whether it is affected itself
	for _, r := range rs {
		end := cmp.Or(r.EndExcl, r.EndIncl)
		if len(rangeStarts(r)) > 0 || end == "" {
			continue
		}
		incl := r.EndExcl == ""
		if c, ok := compareBound(end, top); top == "" || ok && c > 0 {
			top, topIncl = end, incl
		} else if ok && c == 0 && incl {
			topIncl = true
		}
	}
	lines := map[string]bool{}
	shared := false // a row starts inside the rows with no start
	for _, r := range rs {
		starts := rangeStarts(r)
		for _, st := range starts {
			lines[lineOfVersion(st)] = true
		}
		if top == "" || len(starts) != 1 {
			continue
		}
		if c, ok := compareBound(starts[0], top); ok && (c < 0 || c == 0 && topIncl && r.StartIncl != "") {
			shared = true
		}
	}
	if top != "" && !shared {
		lines[""] = true
	}
	return len(lines) <= 1
}

// rangeStarts is a row's stated starts: its included and excluded start, each unless empty or "0".
func rangeStarts(r VersionRange) []string {
	var out []string
	for _, st := range []string{r.StartIncl, r.StartExcl} {
		if st != "" && st != "0" {
			out = append(out, st)
		}
	}
	return out
}

// namesMajors says a product's ranges name its lines by their major: at least two of them have a start and an end, and each such range
// starts at the first release of a major and leaves that major's first minor line (15.0 to 15.19 beside 16.0 to 16.15; 116.0 to
// 140.17.0 beside 141.0 to 153.4.0). A range from inside a major (16.6.0 to 16.6.2), one that stays on its first minor line
// (onFirstMinor: 16.0.0 to 16.0.8, a fix on the line 16.0, says nothing of 16.1 and later) or one with two starts leaves the
// product's lines at two numbers.
func namesMajors(rs []VersionRange) bool {
	bounded := 0
	for _, r := range rs {
		st, to := rangeStarts(r), cmp.Or(r.EndExcl, r.EndIncl)
		if len(st) == 0 || to == "" {
			continue
		}
		if len(st) > 1 || !firstOfAMajor(st[0]) || onFirstMinor(st[0], to, r.EndExcl == "") {
			return false
		}
		bounded++
	}
	return bounded >= 2
}

// onFirstMinor says a range from the first release of a major stays on that major's first minor line: it ends below the next minor
// line, or at its first release when the end is excluded (16.0.0 to 16.0.8, 16.0.0 before 16.1.0). Only for releases of three numbers
// or more: where a release has two (16.0 to 16.1), the second counts the major's releases, not minor lines. An end that cannot be
// ordered against the next minor line counts as staying.
func onFirstMinor(from, to string, toIncl bool) bool {
	if len(leadingNumbers(from, 3)) < 3 && len(leadingNumbers(to, 3)) < 3 {
		return false
	}
	c, ok := compareBound(to, nextLineAt(from, 2))
	return !ok || c < 0 || c == 0 && !toIncl
}

// fixEnd is where a fix at end stops holding. Below the next row's start (nextStart) it holds only on its own release line: its first
// two numbers, or its major where the rows name the lines by their major (majors): a fix on one line says nothing about a line between
// it and the next row, which may have shipped before the fix (8.19.19 does not cover 9.1.5 below a row from 9.3.0, a fix at 11.0.9 not
// 11.1.2 below a row from 12.0.0; 15.19 covers 15.20 below a row from 16.0 when every range starts its major). Past every row it holds
// on when the rows are one line of releases (oneReleaseLine), else only on its own two-number line (11.3.2 past a row
// ending at 11.2.9 may have shipped before the fix, whatever the rows say of majors). When the fix's line and the next start cannot be
// ordered, the fix holds nowhere: an empty span.
func fixEnd(end string, starts []string, branched, majors bool) string {
	next := nextStart(end, starts)
	if next == "" {
		if !branched {
			return ""
		}
		return nextLineAt(end, 2)
	}
	width := 2
	if majors {
		width = 1
	}
	own := nextLineAt(end, width)
	c, ok := compareBound(own, next)
	switch {
	case !ok:
		return end
	case c < 0:
		return own
	}
	return next
}

// firstOfAMajor says ver is on the first minor line of its major ("15.0", "154.0.0", "115.0.1", "16"): a range that starts there
// speaks for the major from its start.
func firstOfAMajor(ver string) bool {
	n := leadingNumbers(ver, 2)
	return len(n) == 1 || len(n) == 2 && n[1] == 0
}

// nextLineAt is the first release of the line after ver's, a line being ver's first n numbers ("8.20" after "8.19.19" with n 2); ver
// itself when it has no number (an empty span).
func nextLineAt(ver string, n int) string {
	nums := leadingNumbers(ver, n)
	if len(nums) == 0 {
		return ver
	}
	nums[len(nums)-1]++
	parts := make([]string, len(nums))
	for i, x := range nums {
		parts[i] = strconv.FormatUint(x, 10)
	}
	return strings.Join(parts, ".")
}

// nextStart is the lowest start or listed version of the product's rows above end; "" past every row.
func nextStart(end string, starts []string) string {
	next := ""
	for _, st := range starts {
		if c, ok := compareBound(st, end); ok && c > 0 { // with build tails, as the gate reads the span (compareIn)
			if next == "" {
				next = st
			} else if c2, ok := compareBound(st, next); ok && c2 < 0 {
				next = st
			}
		}
	}
	return next
}

// lineOfVersion is the release line of a version as its first two numbers ("2.4" of "2.4.58"), or its first number alone.
func lineOfVersion(ver string) string {
	nums := leadingNumbers(ver, 2)
	switch len(nums) {
	case 0:
		return ver
	case 1:
		return strconv.FormatUint(nums[0], 10)
	}
	return fmt.Sprintf("%d.%d", nums[0], nums[1])
}

// leadingNumbers is up to n dot-separated numbers ver starts with.
func leadingNumbers(ver string, n int) []uint64 {
	var out []uint64
	for _, part := range strings.SplitN(strings.TrimPrefix(strings.ToLower(ver), "v"), ".", n+1) {
		end := 0
		for end < len(part) && isDigit(part[end]) {
			end++
		}
		if end == 0 || len(out) == n {
			break
		}
		x, err := strconv.ParseUint(part[:end], 10, 64)
		if err != nil {
			break
		}
		out = append(out, x)
		if end < len(part) {
			break
		}
	}
	return out
}

// A release line first released after the fix. Once a vendor has shipped a fix for a CVE, every release it ships after that fix
// contains it; with no fix shipped, no release is fixed. No dataset gives the day a fix itself shipped, so the bound is a safe upper
// one: a fix a source states existed by the day NVD first stated it (NVD's change history) or else by that source's last update (NVD's
// last modification of the CVE, or the time the box's copy of the CVE record was current), and every fix of the product by the latest
// of those (FixBound). A release line whose first release (the
// release-date source, by the product's CPE) is after that bound came with every fix. A line first released before it (an older line,
// a parallel branch the rows do not list) proves nothing, nor does a product a row of which states no fix, or is one the gate cannot
// read or trust: when unsure, no proof.

// releaseDateSource names where the release days come from, in a proof's reference and note.
const releaseDateSource = "endoflife.date"

// releaseDayLead: a release day is a calendar day in the vendor's own time zone; its earliest instant anywhere is 14 hours before
// its midnight in UTC (UTC+14), which is what is compared with the bound.
const releaseDayLead = 14 * time.Hour

// lineAfterFix is, for each product the line's own rows name (as rangeProofs reads them: the line's own names, rows of the
// installation's edition and system), a not-affected proof of kind ProofReleasedAfterFix about the installed version's release line,
// when every fact holds:
//   - the version is a release, not a pre-release build (notPlainRelease) (a build of a pre-release channel its name states is
//     refused by the gate for every proof read from versions: Installation.Channel), and the product's release lines name its line: the longest line
//     name that is the version or a dot-separated prefix of it ("160" of 160.0.1, "17.5" of 17.5.1), with its first release day, its
//     name dotted numbers;
//   - the product has a fix bound (FixBounds: every row of the product, in every source and notation, states a fix from NVD or the
//     product's own CNA, each source with a known update time), and the line was first released after it (the latest update time of
//     the sources of those fixes) on any time zone's reading of its release day;
//   - every fix the bound holds, and every row of the product the matcher reads, states a fix (an excluded end, or a fixed release a
//     CVE record names past the row's end) at or below the line's first release: an open-ended row, an exact version, a last affected
//     release with no fix stated, or a row the reader lost means no stated fix covers the CVE, and a fix past the line's first
//     release is a statement about the line itself (the ranges proofs read it).
//
// The proof speaks for the line ([line, next line)), the vendor's own builds, every platform. products are the products proved.
func lineAfterFix(in swInfo, v Vuln, key []identity) ([]Proof, []ProductRef) {
	ver := strings.TrimSpace(in.ver)
	if len(v.FixBounds) == 0 || len(v.Releases) == 0 || ver == "" {
		return nil, nil
	}
	sib := siblingsOf(&v)
	var own []ProductRef
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if mine, _, _ := entryFor(c, af, in, key); !mine || rowOfAnotherRelease(c, af.Range, in.ver) {
			continue
		}
		if _, ok := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib); !ok || in.install.unspoken(c, af.Range, in.cpe, in.hasCPE, sib) {
			continue
		}
		if _, elsewhere := in.runsElsewhere(af, c, &v); elsewhere {
			continue // a row of other systems by its "running on" condition, as rangeProofs reads it
		}
		if ref := cpeProduct(c); !slices.ContainsFunc(own, ref.same) {
			own = append(own, ref)
		}
	}
	var out []Proof
	var proved []ProductRef
	for _, p := range own {
		if pr, ok := afterFixProof(v, p, ver); ok {
			out, proved = append(out, pr), append(proved, p)
		}
	}
	return out, proved
}

// afterFixProof is lineAfterFix's proof for product p and version ver; false when a fact does not hold.
func afterFixProof(v Vuln, p ProductRef, ver string) (Proof, bool) {
	line, ok := releaseLineOf(v.Releases, p, ver)
	if !ok {
		return Proof{}, false
	}
	next, ok := nextReleaseLine(line.Line)
	if !ok {
		return Proof{}, false
	}
	if notPlainRelease(ver) {
		return Proof{}, false
	}
	var bound FixBound // the latest of the product's bounds, with every fix any of them states
	var fixes []string
	for _, b := range v.FixBounds {
		if !b.Product.same(p) {
			continue
		}
		if b.At.IsZero() || len(b.Fixes) == 0 {
			return Proof{}, false
		}
		if bound.At.IsZero() || b.At.After(bound.At) {
			bound = b
		}
		fixes = append(fixes, b.Fixes...)
	}
	if bound.At.IsZero() || !line.Released.Add(-releaseDayLead).After(bound.At) {
		return Proof{}, false
	}
	for _, fix := range fixes { // every fix a source states for the product, in every row it has
		if o, ok := compareBound(fix, line.Line); !ok || o > 0 {
			return Proof{}, false
		}
	}
	rows := 0
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || !cpeProduct(c).same(p) {
			continue
		}
		fix := cmp.Or(af.LineFix, af.Range.EndExcl)
		if af.Lost || fix == "" {
			return Proof{}, false
		}
		if o, ok := compareBound(fix, line.Line); !ok || o > 0 {
			return Proof{}, false
		}
		rows++
	}
	if rows == 0 {
		return Proof{}, false
	}
	f, pub := FormatNVDCPE, cmp.Or(bound.Origin, RangeNVD)
	if pub != RangeNVD {
		f = FormatCVE5
	}
	return Proof{Kind: ProofReleasedAfterFix, CVE: v.CVE, Says: SaysNotAffected, Producer: prodLineAfterFix,
		Src: ProofSource{Format: f, Publisher: pub, Ref: releaseDateSource},
		Scope: Scope{Product: p, Origin: OriginSet{Upstream: true}, Platform: PlatformSet{Any: true},
			Versions: VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: line.Line, To: next}}}},
		Note: fmt.Sprintf("Release line %s was first released on %s (%s), after the fix %s states existed (by %s).", line.Line,
			line.Released.Format(time.DateOnly), releaseDateSource, pub, bound.At.UTC().Format(time.DateOnly))}, true
}

// notPlainRelease says ver is not plainly a release: it carries letters other than a release's own words (releaseWord: "esr", "lts",
// "ga"). An alpha, beta, release candidate, preview, nightly or dev build ("160.0b1", "159.0.1-rc1", "2.5.0.dev3") ships before the
// line's first release and may be built before the fix, so the line's day says nothing about it; an unknown tail is read the same way.
func notPlainRelease(ver string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(ver), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if !releaseWord[w] {
			return true
		}
	}
	return false
}

// releaseLineOf is the release line of version ver among p's lines: the longest line name that is ver or a dot-separated prefix of
// it, the earliest dated when two give the same name; false when none does or it has no release day.
func releaseLineOf(rs []ProductReleases, p ProductRef, ver string) (ReleaseLine, bool) {
	var best ReleaseLine
	found := false
	for _, r := range rs {
		if !r.Product.same(p) {
			continue
		}
		for _, l := range r.Lines {
			n := l.Line
			if n == "" || !strings.HasPrefix(ver, n) || len(ver) > len(n) && ver[len(n)] != '.' {
				continue
			}
			if !found || len(n) > len(best.Line) || len(n) == len(best.Line) && l.Released.Before(best.Released) {
				best, found = l, true
			}
		}
	}
	return best, found && !best.Released.IsZero()
}

// nextReleaseLine is the first release of the line after line, its last number one up ("161" after "160", "17.6" after "17.5"); false
// when line is not dot-separated numbers.
func nextReleaseLine(line string) (string, bool) {
	parts := strings.Split(line, ".")
	for _, p := range parts {
		if p == "" || len(p) > 9 || strings.TrimLeft(p, "0123456789") != "" {
			return "", false
		}
	}
	n, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return "", false
	}
	parts[len(parts)-1] = strconv.Itoa(n + 1)
	return strings.Join(parts, "."), true
}

// cpeProduct is the vendor and product c names.
func cpeProduct(c CPE) ProductRef {
	vn, _ := c.Vendor.Literal()
	pn, _ := c.Product.Literal()
	return ProductRef{Vendor: vn, Product: pn}
}

// installationOf is the line of row s (read as in) as the gate reads it, with what the steps in gs established about it. Its build is
// the one the match read the row as (swInfo.build).
func installationOf(a Asset, s Software, in swInfo, gs []*gateShadow) Installation {
	line := storedLine(s.ID)
	out := Installation{Device: a.ID, Line: line, InstallKey: line, Origin: in.build(), Channel: in.channel,
		Version: VersionValue{Scheme: SchemeGeneric, Raw: strings.TrimSpace(in.ver)}}
	for _, id := range in.ids {
		if !id.weak && !id.fold { // a row a kind fold reaches names its own product through rangeProofs (gateShadow.products)
			out.Product = append(out.Product, ProductRef{Vendor: id.vendor, Product: id.product})
		}
	}
	if out.Origin.Kind != OriginUpstream {
		distro := out.Origin.Distro
		out.Origin, out.Version = installedPackage(in)
		for _, n := range in.pkgNames() { // every binary of the source rpm the row stands for (sourcenames.go)
			out.Product = append(out.Product, ProductRef{Vendor: distro, Product: securitySource(distro, n)})
		}
	}
	if in.install.platformWhy != "" { // the system the device's own agent reports
		out.Platform.OS = in.install.platform
	}
	// the model the device states in Vedette's own SNMP answer, with the version of this line (never a passive statement: trustedModel)
	out.Platform.Hardware = trustedModel(a, s)
	if in.install.archReported { // the architecture the device's agent reports for the line (its name, a 32-bit system)
		out.Platform.Arch = in.install.arch
	} else if d, ok := winDevice(in); ok && d.target != "" { // a Windows release row: the target its agent's CPE states
		out.Platform.Arch = d.target
	}
	for _, g := range gs {
		out.Product = append(out.Product, g.products...)
		if g.line != "" && out.ReleaseLine == "" {
			out.ReleaseLine = g.line
		}
		if g.ver != "" {
			out.Version = VersionValue{Scheme: cmp.Or(g.scheme, SchemeGeneric), Raw: g.ver}
		}
	}
	return out
}

// installedPackage is the distribution's build and package release of a row that is not an upstream build, as the gate reads the
// installation (installationOf).
func installedPackage(in swInfo) (Origin, VersionValue) {
	o := in.build()
	raw := cmp.Or(strings.TrimSpace(in.pkgVer), strings.TrimSpace(in.personPkg))
	if _, t := apkRelease(raw); o.Distro == DistroAlpine && t != "" {
		raw = t // the release of a line `apk info -e -v` prints ("openssh-server-10.2_p1-r1")
	}
	return packageBuild(o, cmp.Or(strings.TrimSpace(in.pkgBin), raw)), VersionValue{Scheme: distroScheme(o.Distro), Raw: raw}
}

// gateWould is the gate's answer from the steps gs that decided one pair today ("" when none recorded one): its state (or
// gateWouldIdentity), cause and the producer of the first step (gateAsk).
func gateWould(a Asset, s Software, in swInfo, v Vuln, gs []*gateShadow) (would string, cause GateCause, producer string) {
	if len(gs) == 0 {
		return "", "", ""
	}
	d, identity, producer := gateAsk(a, s, in, v, gs, nil)
	if identity {
		return gateWouldIdentity, d.Cause, producer
	}
	return d.State.String(), d.Cause, producer
}

// gateAsk is Gate's decision from the steps gs that decided one pair today and the producer of the first step; an undecided decision
// with no cause and no producer when no step recorded one and the shared feed states nothing. When every step names other products
// (othersNamed) the pair is undecided with cause others_named, exploited or not: another product's rows never close it. Beside any
// other step they state nothing, and the gate decides from the other steps. A first step that is an identity rule is no decision about
// this product: undecided with cause identity_rule (identity true). An undecided decision without a proof takes the cause a step
// stopped at (gateShadow.stop). shared is what the line's readings of the shared research feed state (communityShadow, nil when none):
// its proofs go beside the steps' (Gate never closes on them), its line and version are the installation's only when no step states a
// proof (so it never changes how a step's proof reads the installation), and the vendor's own page saying affected, read by this box,
// blocks (communityClash).
func gateAsk(a Asset, s Software, in swInfo, v Vuln, gs []*gateShadow, shared *gateShadow) (d Decision, identity bool, producer string) {
	if len(gs) == 0 && shared == nil {
		return d, false, ""
	}
	if len(gs) > 0 {
		producer = gs[0].producer
		if !slices.ContainsFunc(gs, func(g *gateShadow) bool { return g.named == "" }) {
			d.Cause = CauseOthersNamed
			return d, false, producer
		}
		if gs[0].identity {
			d.Cause = CauseIdentityRule
			return d, true, producer
		}
	} else {
		producer = shared.producer
	}
	var ev []Proof
	var bl []Blocker
	for _, g := range gs {
		ev = append(ev, g.proofs...)
		bl = append(bl, g.blockers...)
	}
	inst := installationOf(a, s, in, gs)
	if shared != nil {
		// the line and version as the shared reading reads them never reach a step's proof: they would place the installation where
		// the steps' own data does not (a feed moving a close). The vendor contradicting itself is judged on them (it only holds), and
		// they are the installation only when no step states a proof.
		read := inst
		if read.ReleaseLine == "" {
			read.ReleaseLine = shared.line
		}
		if shared.ver != "" && read.Origin.Kind == OriginUpstream && !slices.ContainsFunc(gs, func(g *gateShadow) bool { return g.ver != "" }) {
			read.Version = VersionValue{Scheme: cmp.Or(shared.scheme, SchemeGeneric), Raw: shared.ver}
		}
		if len(ev) == 0 {
			inst = read
		}
		ev = append(ev, shared.proofs...)
		bl = append(append(bl, shared.blockers...), communityClash(v.CVE, read, shared.proofs)...)
	}
	d = Gate(v.CVE, inst, ev, bl, v.exploited())
	if d.State == GateUndecided && d.Cause == CauseNoProof {
		for _, g := range gs {
			if g.stop != "" {
				d.Cause = g.stop
				break
			}
		}
	}
	return d, false, producer
}

// gateCount is how many pairs decided "not affected" (or ruled out) by one source through one step the closing gate would answer one
// way, in shadow: would is the gate's answer (not_affected, undecided, affected, identity), cause its cause when undecided.
type gateCount struct {
	by, producer, would, cause string
	exploited                  bool
	n                          int
}

// gateReport is a pass's answers of the closing gate in shadow: per group of pairs, and per finding closed as gone.
type gateReport struct {
	would []gateCount
	gone  []gateGone
}

// gateShadowReport is the last pass's gateReport (empty before the first pass). In memory only: never stored or served.
func (s *Service) gateShadowReport() gateReport {
	s.covers.mu.Lock()
	defer s.covers.mu.Unlock()
	return s.covers.gate
}

// sortedGateCounts is the counts of m, the most pairs first.
func sortedGateCounts(m map[gateCount]int) []gateCount {
	out := make([]gateCount, 0, len(m))
	for k, n := range m {
		k.n = n
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b gateCount) int {
		return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.producer, b.producer), strings.Compare(a.would, b.would),
			strings.Compare(a.cause, b.cause), strings.Compare(a.by, b.by), cmp.Compare(exploitedRank(b.exploited), exploitedRank(a.exploited))) // exploited first
	})
	return out
}

func exploitedRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// gateGoneMax bounds the findings that went away a pass keeps in memory for the report.
const gateGoneMax = 500

// aiOpened says finding f rests on the AI's reading of the line, or on a person's answer to it: a person's word on that reading (an
// answer, a rejection) ends it.
func aiOpened(f Finding) bool {
	return f.RangeOrigin == RangeAIRead || f.RangeOrigin == RangeAIConfirmed
}

// gateStepsOf is what the steps that proved CVE v not affected on line of device a state, every reading of the line's: the device's
// entry read again for v alone, with every step recording (an entry's reading depends on the device, its Windows list and the entry
// alone, so it is the pass's own decision). Read from the entry's proof of each row, so a line the CVE left is judged also while another
// line of the device still has it (the match's NotAffected then says nothing). The steps that name other products (othersNamed) come
// after them, only when every row of the line the entry reached is proved not affected or such a step: a row of the line ruled out
// with nothing, matched or asked about keeps them out. A line the entry reached only on a row an identity rule says is another product
// (Match.otherProduct) has that rule's step alone. None when nothing proves the line not affected.
func gateStepsOf(a Asset, v Vuln, winList []Vuln, line string, now time.Time) []*gateShadow {
	if a.winList == nil {
		a.winList = winList
	}
	dm := newDevMatch(a, []Vuln{v}, now)
	dm.shadowGate()
	var gs []*gateShadow
	e := dm.read(0)
	for _, o := range e.outs {
		if o.fromMatch && storedLine(dm.sws[o.row].ID) == line {
			// a reading of the line matched and a rule of what the match no longer opens ruled it out: no rule closes a finding, so
			// another reading's proof does not either (held with the rule's cause)
			return []*gateShadow{o.gate}
		}
	}
	for _, x := range e.provedEach {
		if storedLine(x.SoftwareID) == line && x.gate != nil {
			gs = append(gs, x.gate)
		}
	}
	var exits []*gateShadow
	for _, o := range e.outs {
		switch {
		case storedLine(dm.sws[o.row].ID) != line || o.out == outNotAffected:
		case o.out == outRuledOut && o.gate != nil && (o.gate.named != "" || silenceStep(o.gate)):
			// another product's rows, or a rule of what the match no longer opens: no proof, the step names why the finding is held
			exits = append(exits, o.gate)
		default:
			return gs
		}
	}
	if len(gs)+len(exits) == 0 && slices.ContainsFunc(e.apart, func(i int) bool { return storedLine(dm.sws[i].ID) == line }) {
		return []*gateShadow{stopShadows[prodEdgeLegacy]} // the entry is about another product: an identity rule, held with its cause
	}
	return append(gs, exits...)
}

// recordGone keeps g for the pass's coverage (one per device, line and CVE; at most gateGoneMax).
func (c *covers) recordGone(g gateGone) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone == nil {
		c.gone = map[string]gateGone{}
	}
	k := g.device + "\x1f" + g.line + "\x1f" + g.cve
	if _, ok := c.gone[k]; ok || len(c.gone) < gateGoneMax {
		c.gone[k] = g
	}
}

// takeGone is the closures recorded since the last pass, in a fixed order; the record starts again. Called with c.mu held.
func (c *covers) takeGone() []gateGone {
	out := slices.SortedFunc(maps.Values(c.gone), func(a, b gateGone) int {
		return cmp.Or(strings.Compare(a.device, b.device), strings.Compare(a.line, b.line), strings.Compare(a.cve, b.cve))
	})
	c.gone = nil
	return out
}
