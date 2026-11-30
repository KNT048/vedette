package findings

import (
	"strings"
	"testing"
	"time"
)

// The distribution's stated status decides a package it built, from one table of status tokens, for a made-up universe package
// (quillpad) of Ubuntu 24.04 that Ubuntu tracks only in its Ubuntu Pro pocket (esm-apps): "not affected" closes, "under investigation"
// keeps the pair undecided with the triage named, "affected" opens a finding whose fix can only come through Ubuntu Pro. A stated
// triage or "not affected" outranks an OSV record without a fixed event.
func quillpad() (Asset, Vuln) {
	a := Asset{ID: "a", Name: "web-01", OS: "Ubuntu 24.04.3 LTS", Software: []Software{{ID: "s-quill", Display: "Quillpad", Vendor: "Acme", Product: "Quillpad",
		Version: "2.4.1", Source: "agent", Packaged: true, PkgVersion: "2.4.1-3ubuntu0.2", PkgSource: "quillpad", KevKeys: []string{"acme|quillpad"}}}}
	v := Vuln{CVE: "CVE-2026-71101", NVDAnswered: true, Origin: RangeNVD, DistroOn: map[string]bool{"ubuntu": true},
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.5"}}}}
	return a, v
}

func quillRow(status string, pro bool) DistroFix {
	return DistroFix{Distro: "ubuntu", Release: "24.04", Package: "quillpad", Status: status, Pro: pro}
}

var distroNow = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

func TestDistroStatus_ProPocketNotAffectedCloses(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Distro = []DistroFix{quillRow("not_affected", true)}
	r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow)
	if len(r.New)+len(r.Existing) != 0 || len(r.NotAffected) != 1 ||
		!strings.Contains(r.NotAffected[0].Evidence.Summary, "Ubuntu says its quillpad package of Ubuntu 24.04 is not affected by CVE-2026-71101") {
		t.Fatalf("a pocket's not affected: %+v", r)
	}
	// the strict rule stays: a build without Ubuntu's own mark is not closed by a word that compares no version
	a.Software[0].PkgVersion = "2.4.1-3"
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.NotAffected) != 0 {
		t.Fatalf("closed a build Ubuntu's mark does not prove: %+v", r.NotAffected)
	}
}

func TestDistroStatus_ProPocketTriageStaysUndecidedWithItsReason(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Distro = []DistroFix{quillRow(distroTriage, true)}
	for _, listed := range []bool{false, true} {
		if listed {
			v.Vendor, v.Product = "Acme", "Quillpad"
		}
		r := MatchAsset(a, []Vuln{v}, nil, distroNow)
		if len(r.NotAffected) != 0 || len(r.New) != 0 && (!listed || !r.New[0].upstream) {
			t.Fatalf("listed %v: a triage decided: %+v", listed, r)
		}
		if c := distroSilence(swInfoOn(a.Software[0], a), v); c != DistroTriaging {
			t.Fatalf("listed %v: cause %q, want %q", listed, c, DistroTriaging)
		}
	}
}

func TestDistroStatus_ProPocketAffectedOpensWithAProOnlyFix(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Vendor, v.Product = "Acme", "Quillpad" // "affected, no fix yet" raises a finding of an exploited CVE only
	v.Distro = []DistroFix{quillRow("open", true)}
	r := MatchAsset(a, []Vuln{v}, nil, distroNow)
	if len(r.New) != 1 {
		t.Fatalf("a pocket's affected: %+v", r)
	}
	if s := r.New[0].Evidence.Summary; !strings.Contains(s, "Ubuntu lists its quillpad package of Ubuntu 24.04 as affected by CVE-2026-71101 in Ubuntu Pro (ESM), with no fixed release yet") ||
		!strings.Contains(s, "comes through Ubuntu Pro (ESM) only") {
		t.Fatalf("evidence %q", s)
	}
	fx := FixOf(a, a.Software[0], v)
	if fx.Kind != FixNoneYet || fx.Chan() != ChannelUbuntuPro {
		t.Fatalf("fix %+v", fx)
	}
	text := View{Finding: Finding{Basis: DetectPackage, Fix: fx}}.FixText()
	if !strings.Contains(text, "Ubuntu Pro") || strings.Contains(text, "watch for the distribution's update") {
		t.Fatalf("fix text %q", text)
	}
	// a public release's "affected" (no pocket) keeps the ordinary words
	v.Distro = []DistroFix{quillRow("open", false)}
	if fx := FixOf(a, a.Software[0], v); fx.Kind != FixNoneYet || fx.Chan() != ChannelPublic {
		t.Fatalf("public fix %+v", fx)
	}
}

func TestDistroStatus_StatedVEXStatusOutranksAnOSVRecordWithoutAFix(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Vendor, v.Product = "Acme", "Quillpad"
	osvOpen := quillRow("open", false) // an OSV record of the release with no fixed event
	// VEX says under investigation: Ubuntu has no word that decides yet. An exploited CVE whose upstream range covers the version is the
	// suspected finding of a package the distribution has not answered for (awaitingDistro), never the distribution's confirmed
	// "affected", and it names the triage
	v.Distro = []DistroFix{osvOpen, quillRow(distroTriage, false)}
	if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 1 || !r.New[0].upstream || r.New[0].Evidence.Agent ||
		!strings.Contains(r.New[0].Evidence.Summary, "Ubuntu states that it is still triaging CVE-2026-71101 for this package") {
		t.Fatalf("OSV's missing fix outranked VEX's triage: %+v", r.New)
	}
	v.Affected[0].Range.EndExcl = "2.4" // the upstream range does not cover it: still suspected, by the release's stated affected
	if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 1 || !r.New[0].upstream {
		t.Fatalf("a triage dropped an exploited finding outside the upstream range: %+v", r.New)
	}
	v.Affected[0].Range.EndExcl = "2.5"
	if c := distroSilence(swInfoOn(a.Software[0], a), v); c != DistroTriaging {
		t.Fatalf("cause %q", c)
	}
	// VEX says not affected: closed
	v.Distro = []DistroFix{osvOpen, quillRow("not_affected", false)}
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.New) != 0 || len(r.NotAffected) != 1 {
		t.Fatalf("OSV's missing fix outranked VEX's not affected: %+v", r)
	}
	// VEX says affected, or says nothing: OSV's word stands, a finding
	for _, rows := range [][]DistroFix{{osvOpen, quillRow("open", false)}, {osvOpen}} {
		v.Distro = rows
		if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 1 {
			t.Fatalf("%+v: %+v", rows, r)
		}
	}
	// a fixed release the build is below still decides it affected, with the fix; one it is at or above, beside a triage of the same
	// build, is no proof: the files disagree, the cautious word stands and the finding stays detected, saying why
	fixed := func(f string) DistroFix {
		return DistroFix{Distro: "ubuntu", Release: "24.04", Package: "quillpad", Status: "fixed", Fixed: f}
	}
	v.Distro = []DistroFix{quillRow(distroTriage, false), fixed("2.4.1-3ubuntu0.3")}
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.Existing) != 1 || !strings.Contains(r.Existing[0].Evidence.Summary, "fixed CVE-2026-71101 in quillpad 2.4.1-3ubuntu0.3") {
		t.Fatalf("a fixed release above the build under a triage: %+v", r)
	}
	v.Distro = []DistroFix{quillRow(distroTriage, false), fixed("2.4.1-3ubuntu0.2")}
	r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow)
	if len(r.NotAffected) != 0 || len(r.Existing) != 1 || !strings.Contains(r.Existing[0].Evidence.Summary, "but its data also lists this build as still being triaged") {
		t.Fatalf("a fixed release under a triage of the same build: %+v", r)
	}
}

// A "not affected" stated only for the Ubuntu Pro pocket (esm-apps, esm-infra) is about the package as Ubuntu Pro ships it. When the
// public release's own word on the same package says affected with no fix (an OSV record of the release without a fixed event), the
// two differ and the cautious one stands: the pocket's word never closes the package the public release calls affected.
func TestDistroStatus_ProPocketNotAffectedNeverOutranksThePublicReleasesAffected(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Vendor, v.Product = "Acme", "Quillpad"
	v.Distro = []DistroFix{quillRow("not_affected", true), quillRow("open", false)}
	r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow)
	if len(r.NotAffected) != 0 || len(r.New)+len(r.Existing) != 1 {
		t.Fatalf("a pocket's not affected closed what the public release calls affected: %+v", r)
	}
	// the public release's own "not affected" still outranks its OSV record without a fix
	v.Distro = []DistroFix{quillRow("not_affected", true), quillRow("not_affected", false), quillRow("open", false)}
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.NotAffected) != 1 {
		t.Fatalf("the public release's not affected: %+v", r)
	}
	// and a pocket's "not affected" with no other word still closes
	v.Distro = []DistroFix{quillRow("not_affected", true)}
	if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.NotAffected) != 1 {
		t.Fatalf("a pocket's not affected alone: %+v", r)
	}
}

// A triage never weakens a finding of an exploited CVE (a triage row may be stale while its feed is held or failing): with the release's
// own stated "affected, no fix yet" beside it, the pair stays at least a suspected finding, even where the upstream range does not
// cover the version; never nothing, never confirmed by the device.
func TestDistroStatus_TriageNeverDropsAnExploitedFindingTheReleaseStatesAffected(t *testing.T) {
	t.Parallel()
	a, v := quillpad()
	v.Vendor, v.Product = "Acme", "Quillpad"
	v.Affected[0].Range.EndExcl = "2.4" // the upstream range says nothing about 2.4.1
	v.Distro = []DistroFix{quillRow("open", false), quillRow(distroTriage, false)}
	r := MatchAsset(a, []Vuln{v}, nil, distroNow)
	if len(r.New) != 1 || !r.New[0].upstream || r.New[0].Evidence.Agent {
		t.Fatalf("an exploited CVE the release states affected, under a triage: %+v", r)
	}
	if s := r.New[0].Evidence.Summary; !strings.Contains(s, "still triaging CVE-2026-71101") || !strings.Contains(s, "as affected by CVE-2026-71101, with no fixed release yet") {
		t.Fatalf("evidence %q", s)
	}
	// without the stated affected and outside the upstream range there is no word that raises it
	v.Distro = []DistroFix{quillRow(distroTriage, false)}
	if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 0 {
		t.Fatalf("a triage alone raised a finding outside the range: %+v", r.New)
	}
	// on no exploited list the triage keeps it undecided (no finding asks for an update that does not exist)
	v.Vendor, v.Product = "", ""
	v.Distro = []DistroFix{quillRow("open", false), quillRow(distroTriage, false)}
	if r := MatchAsset(a, []Vuln{v}, nil, distroNow); len(r.New) != 0 {
		t.Fatalf("an unexploited CVE under triage raised: %+v", r.New)
	}
}
