package findings

import (
	"strings"
	"testing"
)

// Red Hat's VEX statements (feeds' redhat-vex) through the match and the closing gate: "not affected" of the release's package is a
// proof for the family's own plain build (a finding of it closes), "affected, no fix yet" decides the pair affected (a finding of an
// exploited CVE only), and neither speaks for a module stream's build, which only its stream's fixes decide, nor for a build its package
// manager does not say the family made (no origin: a self-built package with the el mark). A fixed build stays stronger than "not
// affected", and a fix beside Red Hat's "affected" of the same build keeps the cautious word.
func TestRHELStatements_ThroughTheMatchAndTheGate(t *testing.T) {
	t.Parallel()
	rocky := func(pkg, ver, origin string) (Asset, Software) {
		s := Software{ID: "s-" + pkg, Display: pkg, Vendor: "Acme", Product: "Widget", Version: "2.4.1", Source: "agent", Packaged: true,
			PkgVersion: ver, PkgSource: pkg, PkgOrigin: origin}
		return Asset{ID: "r-99", Name: "rocky99", OS: "Rocky Linux release 9.6 (Blue Onyx)", Software: []Software{s}}, s
	}
	row := func(status, fixed, reason string) DistroFix {
		return DistroFix{Distro: DistroRHEL, Release: "9", Package: "widget", Status: status, Fixed: fixed, Reason: reason}
	}
	node := func(status, fixed string) DistroFix {
		return DistroFix{Distro: DistroRHEL, Release: "9", Package: "nodejs", Status: status, Fixed: fixed}
	}
	const plain, module = "0:2.4.1-3.el9_4", "1:20.11.1-1.module+el9.4.0+21000+abcdef12"
	for _, c := range []struct {
		name      string
		pkg, ver  string
		unknown   bool // the package manager does not say who built it (PkgOrigin "")
		rows      []DistroFix
		exploited bool
		finding   bool   // the pass raises a finding of the pair
		closed    bool   // the gate proves a finding of the pair not affected
		cause     string // distroSilence: why the distribution's data leaves it, "" when it decides
		says      string // a word of the finding's evidence
	}{
		{name: "not affected: no finding, and the gate closes one", pkg: "widget", ver: plain, rows: []DistroFix{row("not_affected", "", "")},
			exploited: true, closed: true},
		{name: "affected, fix deferred, exploited: a finding with Red Hat's reason", pkg: "widget", ver: plain,
			rows: []DistroFix{row("open", "", "postponed")}, exploited: true, finding: true, says: "has deferred the fix"},
		{name: "affected, out of support scope, exploited", pkg: "widget", ver: plain, rows: []DistroFix{row("open", "", "end_of_life")}, exploited: true,
			finding: true, says: "outside the release's support scope"},
		{name: "affected, will not fix, exploited", pkg: "widget", ver: plain, rows: []DistroFix{row("open", "", "ignored")}, exploited: true,
			finding: true, says: "will not fix it"},
		{name: "affected, CVE not exploited: decided, no finding", pkg: "widget", ver: plain, rows: []DistroFix{row("open", "", "")},
			cause: DistroNoFixYet},
		{name: "affected beside not affected: the cautious word", pkg: "widget", ver: plain,
			rows: []DistroFix{row("not_affected", "", ""), row("open", "", "")}, exploited: true, finding: true},
		{name: "a fix above the build beside not affected: the fix decides", pkg: "widget", ver: plain,
			rows: []DistroFix{row("fixed", "0:2.4.1-5.el9_6", ""), row("not_affected", "", "")}, exploited: true, finding: true},
		{name: "a fix at the build beside affected of the release: the cautious word, held", pkg: "widget", ver: plain,
			rows: []DistroFix{row("fixed", "0:2.4.1-3.el9_4", ""), row("open", "", "")}, exploited: true, finding: true},
		{name: "a module build at its stream's fix beside the release's affected: closed", pkg: "nodejs", ver: module,
			rows: []DistroFix{node("fixed", "1:20.11.1-1.module+el9.4.0+20002+33333333"), node("open", "")}, exploited: true, closed: true},
		{name: "a module build below its stream's fix beside the release's not affected: a finding", pkg: "nodejs", ver: module,
			rows: []DistroFix{node("fixed", "1:20.12.0-1.module+el9.5.0+20003+44444444"), node("not_affected", "")}, exploited: true, finding: true},
		{name: "a module build and only the release's not affected: no word", pkg: "nodejs", ver: module,
			rows: []DistroFix{node("not_affected", "")}, exploited: true, cause: DistroOtherBuild},
		{name: "a module build and only the release's affected: no word", pkg: "nodejs", ver: module,
			rows: []DistroFix{node("open", "")}, exploited: true, cause: DistroOtherBuild},
		{name: "Rocky's rebuild of Red Hat's fixed build", pkg: "widget", ver: "0:2.4.1-3.el9_4.rocky.0.1",
			rows: []DistroFix{row("fixed", "0:2.4.1-3.el9_4", "")}, exploited: true, closed: true},
		{name: "Rocky's rebuild of the build before the fix", pkg: "widget", ver: "0:2.4.1-2.el9_4.rocky.0.1",
			rows: []DistroFix{row("fixed", "0:2.4.1-3.el9_4", "")}, exploited: true, finding: true},
		{name: "an el8 build left on Rocky 9: no word", pkg: "widget", ver: "0:2.4.1-3.el8", rows: []DistroFix{row("not_affected", "", "")},
			exploited: true, cause: DistroOtherBuild},
		{name: "a self-built package with the el mark and no origin, not affected of the release: no word, the gate keeps a finding",
			pkg: "widget", ver: "0:3.2.0-1.el9", unknown: true, rows: []DistroFix{row("not_affected", "", "")}, exploited: true, cause: DistroOtherBuild},
		{name: "no origin, affected of the release: no word", pkg: "widget", ver: "0:3.2.0-1.el9", unknown: true,
			rows: []DistroFix{row("open", "", "postponed")}, exploited: true, cause: DistroOtherBuild},
		{name: "no origin, a fix below the build beside the release's affected: the fix alone decides", pkg: "widget", ver: "0:3.2.0-1.el9",
			unknown: true, rows: []DistroFix{row("fixed", "0:2.4.1-5.el9_6", ""), row("open", "", "")}, exploited: true, closed: true},
	} {
		origin := PkgOriginDistribution
		if c.unknown {
			origin = ""
		}
		a, s := rocky(c.pkg, c.ver, origin)
		v := Vuln{CVE: "CVE-2026-93001", NVDAnswered: true, Origin: RangeNVD, Distro: c.rows, DistroOn: map[string]bool{DistroRHEL: true}}
		v.Signalled = c.exploited
		r := MatchAsset(a, []Vuln{v}, nil, distroNow)
		if got := len(r.New) == 1; got != c.finding {
			t.Errorf("%s: finding %v, want %v (%+v)", c.name, got, c.finding, r)
		}
		if c.says != "" && (len(r.New) != 1 || !strings.Contains(r.New[0].Evidence.Summary, c.says)) {
			t.Errorf("%s: evidence %+v, want %q", c.name, r.New, c.says)
		}
		gs := gateStepsOf(a, v, nil, storedLine(s.ID), distroNow)
		would, cause, _ := gateWould(a, s, rowInfo(s, a), v, gs)
		if got := would == GateNotAffected.String(); got != c.closed {
			t.Errorf("%s: gate %q (%s), want closed %v", c.name, would, cause, c.closed)
		}
		if got := distroSilence(swInfoOn(s, a), v); got != c.cause {
			t.Errorf("%s: cause %q, want %q", c.name, got, c.cause)
		}
	}
}

// Red Hat's VEX statements read on AlmaLinux: Red Hat's "not affected" holds for AlmaLinux's rebuild (the .alma mark compared away),
// and a fix of Red Hat's at the rebuild closes it as for Red Hat's own build.
func TestRHELStatements_AlmaLinux(t *testing.T) {
	t.Parallel()
	s := Software{ID: "s-glibc", Display: "glibc", Vendor: "GNU", Product: "glibc", Version: "2.34", Source: "agent", Packaged: true,
		PkgVersion: "0:2.34-168.el9_6.14.alma.1", PkgSource: "glibc", PkgOrigin: PkgOriginDistribution}
	a := Asset{ID: "a-99", Name: "alma99", OS: "AlmaLinux release 9.6 (Sage Margay)", Software: []Software{s}}
	for _, c := range []struct {
		name string
		rows []DistroFix
	}{
		{"not affected", []DistroFix{{Distro: DistroRHEL, Release: "9", Package: "glibc", Status: "not_affected"}}},
		{"Red Hat's fix at the rebuild", []DistroFix{{Distro: DistroRHEL, Release: "9", Package: "glibc", Status: "fixed", Fixed: "0:2.34-168.el9_6.14"}}},
	} {
		v := Vuln{CVE: "CVE-2026-93002", NVDAnswered: true, Origin: RangeNVD, Distro: c.rows, DistroOn: map[string]bool{DistroRHEL: true}, Signalled: true}
		if r := MatchAsset(a, []Vuln{v}, map[string]bool{v.CVE: true}, distroNow); len(r.New) != 0 || len(r.NotAffected) != 1 {
			t.Errorf("%s: %+v", c.name, r)
		}
		gs := gateStepsOf(a, v, nil, storedLine(s.ID), distroNow)
		if would, cause, _ := gateWould(a, s, rowInfo(s, a), v, gs); would != GateNotAffected.String() {
			t.Errorf("%s: gate %q (%s)", c.name, would, cause)
		}
	}
}

// chooseRPM reads Red Hat's statements of the release's package only when no fixed build of the installed build's kind is listed, and
// never for a module stream's build or a box an extended support stream may serve.
func TestChooseRPM_StatementsWhenNoFixOfTheBuildsKind(t *testing.T) {
	t.Parallel()
	const rocky, rhel92 = "Rocky Linux release 9.6 (Blue Onyx)", "Red Hat Enterprise Linux release 9.2 (Plow)"
	st := func(pkg, status, fixed string) DistroFix {
		return DistroFix{Distro: DistroRHEL, Release: "9", Package: pkg, Status: status, Fixed: fixed}
	}
	for _, c := range []struct {
		name, os, installed string
		rows                []DistroFix
		want                string // status of the row chosen, "" for none
	}{
		{"only not affected", rocky, "0:2.4.1-3.el9_4", []DistroFix{st("widget", "not_affected", "")}, "not_affected"},
		{"only affected", rocky, "0:2.4.1-3.el9_4", []DistroFix{st("widget", "open", "")}, "open"},
		{"both: affected first", rocky, "0:2.4.1-3.el9_4", []DistroFix{st("widget", "not_affected", ""), st("widget", "open", "")}, "open"},
		{"a plain fix decides", rocky, "0:2.4.1-3.el9_4", []DistroFix{st("widget", "not_affected", ""), st("widget", "fixed", "0:2.4.1-5.el9_6")}, "fixed"},
		{"another release's statement", rocky, "0:2.4.1-3.el9_4", []DistroFix{{Distro: DistroRHEL, Release: "8", Package: "widget", Status: "not_affected"}}, ""},
		{"a module build: no statement", rocky, "1:20.11.1-1.module+el9.4.0+21000+abcdef12", []DistroFix{st("nodejs", "not_affected", "")}, ""},
		{"a plain build beside a module fix: the statement", rocky, "1:16.20.2-1.el9",
			[]DistroFix{st("nodejs", "fixed", "1:20.11.1-1.module+el9.4.0+20002+33333333"), st("nodejs", "open", "")}, "open"},
		{"a box pinned to 9.2 below a later minor's fix: no word, the statement aside", rhel92, "0:5.14.0-284.70.1.el9_2",
			[]DistroFix{st("kernel-core", "fixed", "0:5.14.0-427.13.1.el9_4"), st("kernel-core", "not_affected", "")}, ""},
	} {
		f, ok := chooseRPM(c.rows, c.os, "9", c.installed)
		got := ""
		if ok {
			got = f.Status
		}
		if got != c.want {
			t.Errorf("%s: %q (%+v), want %q", c.name, got, f, c.want)
		}
	}
}
