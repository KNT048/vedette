package versionscheme

import (
	"slices"
	"testing"
)

// spans reads ranges as a CVE record states them: {start, lessThan, lessThanOrEqual}.
func spans(t *testing.T, s *Scheme, rows ...[3]string) []Span {
	t.Helper()
	var out []Span
	for _, r := range rows {
		sp, ok := s.Span(r[0], r[1], r[2])
		if !ok {
			t.Fatalf("%s: range %q does not read", s.Name, r)
		}
		out = append(out, sp)
	}
	return out
}

type judgeCase struct {
	name             string
	version, build   string
	want             State
	fixLabel, reason string
}

func runJudge(t *testing.T, s *Scheme, sp []Span, cases []judgeCase) {
	t.Helper()
	for _, c := range cases {
		in, ok := s.Installed(c.version, c.build)
		if !ok {
			if c.want != NotComparable {
				t.Errorf("%s %s: %q %q does not read", s.Name, c.name, c.version, c.build)
			}
			continue
		}
		v := Judge(in, sp)
		fix := ""
		if v.Fix != nil {
			fix = v.Fix.Display
		}
		if v.State != c.want || fix != c.fixLabel {
			t.Errorf("%s %s (%s): state %v fix %q, want %v %q", s.Name, c.name, c.reason, v.State, fix, c.want, c.fixLabel)
		}
	}
}

// CVE-2025-22225 as VMware states it: per train, the fixed build. A build is compared only inside its update; an update with no
// row of its own is placed by release order; a build without a known update is never placed.
func TestESXi_CVE2025_22225(t *testing.T) {
	t.Parallel()
	s, ok := Lookup("vmware-esxi")
	if !ok {
		t.Fatal("no vmware-esxi scheme")
	}
	sp := spans(t, s, [3]string{"8.0", "ESXi80U3d-24585383", ""}, [3]string{"8.0", "ESXi80U2d-24585300", ""}, [3]string{"7.0", "ESXi70U3s-24585291", ""})
	u3d, u2d, u3s := "8.0 U3d (build 24585383)", "8.0 U2d (build 24585300)", "7.0 U3s (build 24585291)"
	runJudge(t, s, sp, []judgeCase{
		{"8.0 U3 before the fix", "8.0.3", "24022510", Affected, u3d, "same train, lower build"},
		{"8.0 U3d itself", "8.0.3", "24585383", NotAffected, "", "the boundary build is the fix"},
		{"8.0 U3 one build before", "8.0.3", "24585382", Affected, u3d, "the build just below the fix"},
		{"8.0 U2d itself", "8.0.2", "24585300", NotAffected, "", "patched U2d is below the U3d build and still fixed"},
		{"8.0 U2 after U2d", "8.0.2", "24585301", NotAffected, "", "a later build of U2"},
		{"8.0 U2 before U2d", "8.0.2", "23305546", Affected, u2d, "same train"},
		{"8.0 U1", "8.0.1", "21495797", Affected, u2d, "older train: the nearest later train's fix"},
		{"8.0 GA patch", "8.0.0", "21203435", Affected, u2d, "8.0b"},
		{"7.0 U3 before U3s", "7.0.3", "24411414", Affected, u3s, "7.0 U3r"},
		{"7.0 U3s", "7.0.3", "24585291", NotAffected, "", "the fix"},
		{"7.0 U2", "7.0.2", "17867351", Affected, u3s, "older train of 7.0"},
		{"6.7", "6.7.0", "17700523", NotAffected, "", "before every stated range"},
		{"no build", "8.0.3", "", NotComparable, "", "the version alone does not place a patch"},
		{"build of another update", "8.0.2", "24022510", NotComparable, "", "the table says 8.0 U3, the host says U2"},
		{"not a version", "eight", "24022510", NotComparable, "", ""},
	})
	// a range in another notation does not read: nothing is compared
	if _, ok := s.Span("8.0", "8.0 U3d", ""); ok {
		t.Error("\"8.0 U3d\" read as an ESXi release")
	}
}

// VMware's notation from 9.0 on, and an 8.0 GA patch.
func TestESXi_Notations(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]Version{
		"ESXi80U3d-24585383":       {Train: "8.0 U3", Label: "8.0 U3d", Display: "8.0 U3d (build 24585383)"},
		"ESXi70U3s-24585291":       {Train: "7.0 U3", Label: "7.0 U3s", Display: "7.0 U3s (build 24585291)"},
		"ESXi80b-21203435":         {Train: "8.0", Label: "8.0b", Display: "8.0b (build 21203435)"},
		"ESXi70U3si-20841705":      {Train: "7.0 U3", Label: "7.0 U3si", Display: "7.0 U3si (build 20841705)"},
		"ESXi80a-20842819":         {Train: "8.0", Label: "8.0a", Display: "8.0a (build 20842819)"},
		"ESXi-9.0.2.0100-25595025": {Train: "9.0.2", Label: "9.0.2.0100", Display: "9.0.2.0100 (build 25595025)"},
		"9.0.x.x":                  {Train: "9.0", Label: "9.0.x.x", Display: "9.0.x.x", LineStart: true},
	} {
		got, ok := VMwareESXi.Parse(in)
		if !ok || got.Train != want.Train || got.Label != want.Label || got.Display != want.Display || got.LineStart != want.LineStart {
			t.Errorf("%q: %+v %v", in, got, ok)
		}
	}
	sp := spans(t, VMwareESXi, [3]string{"9.0.x.x", "ESXi-9.0.2.0100-25595025", ""})
	runJudge(t, VMwareESXi, sp, []judgeCase{
		{"9.0.2 before", "9.0.2.0", "25000000", Affected, "9.0.2.0100 (build 25595025)", "same train"},
		{"9.0.1", "9.0.1.0", "24000000", Affected, "9.0.2.0100 (build 25595025)", "older train"},
		{"9.0.3", "9.0.3.0", "25000000", NotAffected, "", "later train"},
		{"9.1", "9.1.0.0", "25000000", NotAffected, "", "another line"},
	})
}

// NetScaler: one fixed build per line, FIPS apart, a line older than every fix is affected (rows start at 0).
func TestNetScaler(t *testing.T) {
	t.Parallel()
	sp := spans(t, NetScaler, [3]string{"0", "14.1-73.37", ""}, [3]string{"0", "13.1-64.23", ""}, [3]string{"0", "13.1-37.247 FIPS", ""})
	runJudge(t, NetScaler, sp, []judgeCase{
		{"14.1 before", "14.1-60.52", "", Affected, "14.1-73.37", "same line"},
		{"14.1 fix", "14.1-73.37", "", NotAffected, "", "boundary"},
		{"13.1 after its fix", "13.1-64.23", "", NotAffected, "", "below the 14.1 build, its own line is fixed"},
		{"13.1 before", "13.1.49.13", "", Affected, "13.1-64.23", "dotted notation"},
		{"NS form", "NS13.1: Build 64.23.nc", "", NotAffected, "", "the build NetScaler shows"},
		{"13.0 end of life", "13.0-92.21", "", Affected, "13.1-64.23", "older line: the nearest later line's fix"},
		{"FIPS", "13.1-37.200 FIPS", "", Affected, "13.1-37.247 FIPS and NDcPP", "FIPS line"},
		{"FIPS fixed", "13.1-37.247 FIPS", "", NotAffected, "", "boundary"},
		{"NDcPP", "13.1-37.246 NDcPP", "", Affected, "13.1-37.247 FIPS and NDcPP", "the NDcPP builds share the FIPS line"},
		{"15.0", "15.0-1.1", "", NotAffected, "", "a later line"},
		{"text", "14.1 build 9", "", NotComparable, "", ""},
	})
}

// NetScaler's newer records write the line as the start and the build alone as the end.
func TestNetScaler_BuildInLine(t *testing.T) {
	t.Parallel()
	sp := spans(t, NetScaler, [3]string{"14.1", "72.61", ""}, [3]string{"13.1", "63.18", ""}, [3]string{"13.1 FIPS and NDcPP", "37.272", ""})
	if sp[0].End.Display != "14.1-72.61" || sp[2].End.Train != "13.1 FIPS and NDcPP" {
		t.Fatalf("%+v %+v", sp[0].End, sp[2].End)
	}
	runJudge(t, NetScaler, sp, []judgeCase{
		{"14.1 before", "14.1-60.52", "", Affected, "14.1-72.61", "same line"},
		{"13.1 after", "13.1-63.18", "", NotAffected, "", "boundary"},
		{"FIPS before", "13.1-37.250 FIPS", "", Affected, "13.1-37.272 FIPS and NDcPP", "FIPS line"},
		{"12.1", "12.1-65.25", "", NotAffected, "", "before every stated line start"},
	})
	if _, ok := NetScaler.Span("0", "72.61", ""); ok {
		t.Error("a build alone without its line was read")
	}
}

// CVE-2026-88779: NetScaler's FIPS/NDcPP fix written without the word ("13.1-37.282" beside "13.1-64.28") reads as the plain 13.1
// line; two ends in one train make that train not comparable, never a fix.
func TestNetScaler_TwoEndsInOneTrain(t *testing.T) {
	t.Parallel()
	sp := spans(t, NetScaler, [3]string{"0", "14.1-47.48", ""}, [3]string{"0", "13.1-64.28", ""}, [3]string{"0", "13.1-37.282", ""})
	if c := Conflicts(sp); !c["13.1"] || c["14.1"] || len(c) != 1 {
		t.Fatalf("conflicts %v", c)
	}
	runJudge(t, NetScaler, sp, []judgeCase{
		{"13.1 plain", "13.1-50.10", "", NotComparable, "", "which line 37.282 belongs to is not said"},
		{"14.1", "14.1-40.1", "", Affected, "14.1-47.48", "its own train decides"},
		{"13.0", "13.0-92.21", "", Affected, "14.1-47.48", "older line: the conflicting train is no fix"},
	})
	// the same end stated twice (CNA and ADP) is no conflict
	if c := Conflicts(spans(t, NetScaler, [3]string{"0", "13.1-64.28", ""}, [3]string{"0", "13.1-64.28", ""})); len(c) != 0 {
		t.Fatalf("a repeated end: %v", c)
	}
}

// The Linux kernel: a stable branch's fix decides for that branch; a branch without one is placed by release order (the mainline fix
// above it); a distribution's kernel is never read.
func TestLinuxKernel(t *testing.T) {
	t.Parallel()
	sp := spans(t, LinuxKernel, [3]string{"6.0", "6.1.149", ""}, [3]string{"6.0", "6.6.30", ""}, [3]string{"6.0", "6.17", ""})
	runJudge(t, LinuxKernel, sp, []judgeCase{
		{"6.1 before", "6.1.100", "", Affected, "6.1.149", "same branch"},
		{"6.1 fixed", "6.1.149", "", NotAffected, "", "boundary"},
		{"6.6 fixed", "6.6.31", "", NotAffected, "", "own branch fixed, though below 6.17"},
		{"6.12 no stable fix", "6.12.5", "", Affected, "6.17", "release order: below the mainline fix"},
		{"6.17", "6.17.1", "", NotAffected, "", "the mainline fix's branch"},
		{"5.15 before introduced", "5.15.100", "", NotAffected, "", "before 6.0"},
		{"distribution build", "6.8.0-45-generic", "", NotComparable, "", "never read"},
	})
}

// A range that ends at the first release of the installed version's train says nothing of the train: the kernel's stable range "7.1.5"
// lessThan "7.2" (7.2.0) beside the mainline range "7.2" lessThan "7.3.4" leaves 7.2.1 to release order, which the mainline range holds.
func TestLinuxKernel_ARangeEndingAtATrainsFirstRelease(t *testing.T) {
	t.Parallel()
	sp := spans(t, LinuxKernel, [3]string{"6.18.40", "6.18.64", ""}, [3]string{"7.1.5", "7.2", ""}, [3]string{"7.2", "7.3.4", ""})
	runJudge(t, LinuxKernel, sp, []judgeCase{
		{"7.2 inside the mainline range", "7.2.1", "", Affected, "7.3.4", "no range ends inside train 7.2"},
		{"7.2's own release", "7.2", "", Affected, "7.3.4", "the train's first release"},
		{"7.1 inside the stable range", "7.1.6", "", Affected, "7.2", "the stable branch's range, fixed at the mainline release"},
		{"7.3 fixed", "7.3.4", "", NotAffected, "", "boundary"},
		{"6.18 backport", "6.18.63", "", Affected, "6.18.64", "same branch"},
	})
}

// A train's own fix still decides it alone beside a range across trains: "6.18" lessThan "6.18.1" beside "6.18" lessThan "6.19"
// leaves 6.18.63 not affected (the stable branch's fix, 6.18.1, is in the train).
func TestLinuxKernel_ATrainsOwnFixDecidesIt(t *testing.T) {
	t.Parallel()
	sp := spans(t, LinuxKernel, [3]string{"6.18", "6.18.1", ""}, [3]string{"6.18", "6.19", ""})
	runJudge(t, LinuxKernel, sp, []judgeCase{
		{"past the train's fix", "6.18.63", "", NotAffected, "", "the train's own fix decides"},
		{"6.18 before its fix", "6.18", "", Affected, "6.18.1", "same train"},
	})
}

func TestLinuxKernel_ARangeThatStartsInTheTrainNeverNarrows(t *testing.T) {
	t.Parallel()
	sp := spans(t, LinuxKernel, [3]string{"6.2", "6.6.160", ""}, [3]string{"6.4.10", "6.5", ""})
	runJudge(t, LinuxKernel, sp, []judgeCase{
		{"below the range that starts in the train", "6.4.5", "", Affected, "6.6.160", "the range across the train holds it"},
		{"inside both", "6.4.12", "", Affected, "6.5", "the nearest end"},
		{"6.6 before its fix", "6.6.100", "", Affected, "6.6.160", "same train"},
		{"6.6 fixed", "6.6.160", "", NotAffected, "", "boundary"},
	})
}

func TestJava(t *testing.T) {
	t.Parallel()
	sp := spans(t, Java, [3]string{"8", "1.8.0_441", ""}, [3]string{"17", "17.0.14", ""})
	runJudge(t, Java, sp, []judgeCase{
		{"8 before", "1.8.0_431", "", Affected, "1.8.0_441", "same train"},
		{"8u form", "8u441", "", NotAffected, "", "boundary"},
		{"17 before", "17.0.13+11", "", Affected, "17.0.14", "same train"},
		{"21", "21.0.2", "", NotAffected, "", "a later train"},
	})
	// five numbers (JEP 322): OpenJDK's out-of-band releases, a vendor's own patch release
	for _, c := range []struct {
		a, b string
		want int
	}{{"17.0.21.1.0", "17.0.21.0.3", 1}, {"17.0.21.1.0", "17.0.20.1", 1}, {"17.0.21.0.3", "17.0.21", 1}, {"17.0.21.1.0", "17.0.21.1", 0}} {
		va, okA := Java.Parse(c.a)
		vb, okB := Java.Parse(c.b)
		if !okA || !okB {
			t.Fatalf("%s or %s does not read", c.a, c.b)
		}
		if got, ok := Compare(va, vb); !ok || got != c.want {
			t.Errorf("%s vs %s = %d, %v; want %d", c.a, c.b, got, ok, c.want)
		}
	}
	if _, ok := Java.Parse("17.0.21.1.0.1"); ok {
		t.Error("six numbers read as a Java release")
	}
}

// Every scheme reads only its own notation: a version written another way is not placed, never compared by its numbers.
func TestSchemesRefuseOtherNotations(t *testing.T) {
	t.Parallel()
	for _, name := range Names() {
		s, _ := Lookup(name)
		for _, v := range []string{"", "n/a", "all versions", "5.x, 4.5.x", "R82.10 with Jumbo Hotfix Take 43", "<= 2.90(ABTQ.1)C0", "84c61fe1a75b4255df1e1e7c054c9e6d048da417"} {
			if got, ok := s.Parse(v); ok {
				t.Errorf("%s reads %q as %+v", name, v, got)
			}
		}
	}
}

// Junos: Juniper's record states the fixed release of each line; a release is placed by its R, service release and respin, the X
// releases and Junos OS Evolved are lines apart, and "0 lessThan 21.2R3-S8" covers the older lines (their fix is a later line).
func TestJunos(t *testing.T) {
	t.Parallel()
	sp := spans(t, Junos, [3]string{"0", "21.2R3-S8", ""}, [3]string{"21.4", "21.4R3-S7", ""}, [3]string{"22.2", "22.2R3-S3", ""},
		[3]string{"15.1X49", "15.1X49-D240", ""})
	runJudge(t, Junos, sp, []judgeCase{
		{name: "older service release", version: "21.4R3-S5.4", want: Affected, fixLabel: "21.4R3-S7"},
		{name: "earlier R of the line", version: "21.4R1", want: Affected, fixLabel: "21.4R3-S7"},
		{name: "the fix", version: "21.4R3-S7", want: NotAffected},
		{name: "a respin of the fix", version: "21.4R3-S7.2", want: NotAffected},
		{name: "later service release", version: "22.2R3-S4", want: NotAffected},
		{name: "older line, fix in a later line", version: "15.1R7.9", want: Affected, fixLabel: "21.2R3-S8"},
		{name: "X release line", version: "15.1X49-D200.3", want: Affected, fixLabel: "15.1X49-D240"},
		{name: "not a Junos release", version: "21.4", want: NotComparable},
	})
	if v, ok := Junos.Parse("22.4R3-S2-EVO"); !ok || v.Variant != "EVO" || v.Train != "22.4 EVO" {
		t.Errorf("Junos OS Evolved: %+v %v", v, ok)
	}
}

// A release written in lower case (CISA's container writes Juniper's "20.4R3-S10" as "20.4r3-s10") is the same release, named in
// Juniper's spelling: a fix read from either text makes one fix step on a device.
func TestJunos_OneSpellingPerRelease(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{{"20.4r3-s10", "20.4R3-S10"}, {"15.1x49-d200", "15.1X49-D200"}, {"22.4r3-s2-evo", "22.4R3-S2-EVO"},
		{"21.4R3-S7", "21.4R3-S7"}, {"15.1x49", "15.1X49"}} {
		low, ok1 := Junos.Parse(c[0])
		own, ok2 := Junos.Parse(c[1])
		if !ok1 || !ok2 || low.Label != c[1] || low.Display != c[1] || low.Train != own.Train || !slices.Equal(low.Build, own.Build) ||
			low.LineStart != own.LineStart {
			t.Errorf("%s: %+v, want the release %+v", c[0], low, own)
		}
	}
	sp := spans(t, Junos, [3]string{"0", "20.4r3-s10", ""})
	runJudge(t, Junos, sp, []judgeCase{{name: "fix named as Juniper writes it", version: "20.4R3-S8", want: Affected, fixLabel: "20.4R3-S10"}})
}

// Juniper's fix per maintenance branch ("22.3 before 22.3R2-S2, 22.3R3-S1") is two stretches of one train, not two lines: each decides
// its own releases. Two ranges of one train from the same start that end at different releases still conflict (NetScaler's FIPS build
// written without the word): nothing in that train is compared.
func TestJunos_FixPerBranch(t *testing.T) {
	t.Parallel()
	sp := spans(t, Junos, [3]string{"22.3", "22.3R2-S2", ""}, [3]string{"22.3R3", "22.3R3-S1", ""})
	runJudge(t, Junos, sp, []judgeCase{
		{name: "the R2 branch before its fix", version: "22.3R2-S1", want: Affected, fixLabel: "22.3R2-S2"},
		{name: "the R2 branch fixed", version: "22.3R2-S3", want: NotAffected},
		{name: "the R3 branch before its fix", version: "22.3R3", want: Affected, fixLabel: "22.3R3-S1"},
		{name: "the R3 branch fixed", version: "22.3R3-S2", want: NotAffected},
	})
	both := spans(t, Junos, [3]string{"22.3", "22.3R2-S2", ""}, [3]string{"22.3", "22.3R3-S1", ""})
	runJudge(t, Junos, both, []judgeCase{{name: "two ends of one stretch", version: "22.3R2-S3", want: NotComparable}})
}

// A range from a line's start to that same start ("7.2.1" before "7.2.1") is empty: the vendor says no release of the line is
// affected. It reads as a span that ends in the line's own train before its first release, so a release of the line is judged by it
// (not affected), never by release order against another line's fix.
func TestSpan_LineNotAffected(t *testing.T) {
	t.Parallel()
	sp, ok := SynologyDSM.Span("7.2.1", "7.2.1", "")
	if !ok || sp.End == nil || sp.End.LineStart || sp.End.Train != "7.2.1" {
		t.Fatalf("empty line span: %+v %v", sp, ok)
	}
	later, ok := SynologyDSM.Span("7.3.2", "7.3.2-86009-5", "")
	if !ok {
		t.Fatal("7.3.2 span")
	}
	for _, v := range []string{"7.2.1-69057", "7.2.1-69057-5", "7.2.1-69057-13"} {
		installed, ok := SynologyDSM.Installed(v, "")
		if !ok {
			t.Fatal(v)
		}
		if got := Judge(installed, []Span{sp, later}); got.State != NotAffected || got.Fix != nil {
			t.Errorf("%s: %+v", v, got)
		}
	}
	// the empty span decides its line by itself: a range across the line ("before 7.3.2-86009-5") does not make it affected by
	// release order
	across, ok := SynologyDSM.Span("", "7.3.2-86009-5", "")
	if !ok {
		t.Fatal("span across the line")
	}
	installed, _ := SynologyDSM.Installed("7.2.1-69057-5", "")
	if got := Judge(installed, []Span{sp, across}); got.State != NotAffected || got.Fix != nil {
		t.Errorf("the line beside a range across it: %+v", got)
	}
	if _, ok := SynologyDSM.Span("7.2.1", "7.2.2", ""); ok {
		t.Error("an end at another line's start reads")
	}
}

// A fixed release stored as its name reads back to the same place, so two fixes of one train can be ordered.
func TestRelease_ReadsTheNamesThisPackageWrites(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		scheme *Scheme
		text   string
		train  string
		build  []int
	}{
		{VMwareESXi, "8.0 U3d (build 24585383)", "8.0 U3", []int{24585383}},
		{VMwareESXi, "ESXi80U3d-24585383", "8.0 U3", []int{24585383}},
		{VMwareESXi, "9.0.2.0100 (build 25595025)", "9.0.2", []int{25595025}},
		{SynologyDSM, "7.2.1-69057 Update 6", "7.2.1", []int{69057, 6}},
		{SynologyDSM, "7.2.1-69057-13", "7.2.1", []int{69057, 13}},
		{Junos, "21.4R3-S5", "21.4", []int{3, 5, 0}},
	} {
		v, ok := c.scheme.Release(c.text)
		if !ok || v.Train != c.train || !slices.Equal(v.Build, c.build) {
			t.Errorf("%s Release(%q) = %+v, %v; want train %q build %v", c.scheme.Name, c.text, v, ok, c.train, c.build)
		}
		if again, ok := c.scheme.Release(v.Display); !ok || !sameTrain(again, v) || !slices.Equal(again.Build, v.Build) {
			t.Errorf("%s Release(%q) does not read its own name back: %+v", c.scheme.Name, v.Display, again)
		}
	}
	for _, text := range []string{"8.0", "7.2.1", "", "8.0 U3d (build 12)"} {
		if v, ok := VMwareESXi.Release(text); ok {
			t.Errorf("Release(%q) = %+v, want no release", text, v)
		}
	}
}

// Class count: fixed releases, in every notation a scheme reads from a vendor, whose name as this package writes it (Version.Display, the
// form a finding's fix is stored in) does not read back to the same release. A stored fix that does not read back cannot be ordered with
// the other fixes of its line, so the line's fixes no longer combine into one update. Before a security-only ESXi patch with two letters
// was read back: 2 of 23 ("7.0 U3si", "8.0 U3se"). After: 0.
func TestRelease_Count_WrittenNamesThatDoNotReadBack(t *testing.T) {
	t.Parallel()
	dsm, _ := Lookup("synology-dsm")
	corpus := map[*Scheme][]string{
		VMwareESXi: {"ESXi80U3d-24585383", "ESXi70U3s-24585291", "ESXi80b-21203435", "ESXi80-20513097", "ESXi70U3si-20841705",
			"ESXi80U3se-24659227", "ESXi80U3k-25595708", "ESXi-9.0.2.0100-25595025"},
		dsm:         {"7.2.1-69057-6", "7.2-64570-4", "7.2.2-72806-1"},
		NetScaler:   {"14.1-73.37", "13.1-37.247 FIPS"},
		LinuxKernel: {"6.1.149", "6.6.30"},
		Java:        {"1.8.0_441", "17.0.14"},
		Junos:       {"21.4R3-S7", "21.4R3-S7.2", "15.1X49-D240", "22.4R3-S2-EVO", "19.1R3-S9", "23.2R2-S7.7"},
	}
	n, bad := 0, 0
	for s, texts := range corpus {
		for _, text := range texts {
			v, ok := s.Parse(text)
			if !ok || v.LineStart {
				t.Fatalf("%s: %q does not read as a release", s.Name, text)
			}
			n++
			again, ok := s.Release(v.Display)
			if c, same := Compare(again, v); !ok || !same || c != 0 || !sameTrain(again, v) {
				bad++
				t.Logf("%s %q writes %q, which reads back as %+v (%v)", s.Name, text, v.Display, again, ok)
			}
		}
	}
	t.Logf("written names that do not read back: %d of %d", bad, n)
	if bad != 0 {
		t.Errorf("%d of %d written release names do not read back", bad, n)
	}
}

// A Java patch build ("-b33") orders only against a bound that states one: Oracle's bundled patch release 8u511b33 is after 8u511 with
// no build or an earlier build and before 8u521; a bound with no build is the whole release, every build of it equal to it. Compare
// never reads the build.
func TestComparePatch_Java(t *testing.T) {
	t.Parallel()
	read := func(s string) Version {
		v, ok := Java.Parse(s)
		if !ok {
			t.Fatalf("%q not read", s)
		}
		return v
	}
	for _, tc := range []struct {
		v, bound string
		want     int
	}{
		{"1.8.0_511", "1.8.0_511-b33", -1}, {"1.8.0_511-b09", "8u511b33", -1}, {"1.8.0_511-b33", "8u511b33", 0},
		{"1.8.0_511-b34", "1.8.0_511-b33", 1}, {"1.8.0_521", "1.8.0_511-b33", 1}, {"1.8.0_501-b40", "1.8.0_511-b33", -1},
		{"1.8.0_491-b10", "1.8.0_491", 0}, {"1.8.0_491-b10", "8u491", 0}, {"21.0.7", "21.0.11", -1},
	} {
		if got, ok := ComparePatch(read(tc.v), read(tc.bound)); !ok || got != tc.want {
			t.Errorf("ComparePatch(%s, %s) = %d %v, want %d", tc.v, tc.bound, got, ok, tc.want)
		}
	}
	if c, _ := Compare(read("1.8.0_511-b34"), read("1.8.0_511-b33")); c != 0 {
		t.Errorf("Compare read the patch build: %d", c)
	}
}

// NVD names an old Java release by its train in the CPE's version and its update in the update field ("1.8.0:update45", also
// "update_45", "1.7.0:update80", "1.6.0:update_45", Oracle's patch build "update471_b50", "-" for the train's first release); the
// scheme reads it as the same place every other spelling of that release takes ("8u45", "1.8.0_45"), so it orders against what a
// device reports. A field that names no single release (every update of a train, a train alone, another word) is not read.
func TestJava_CPERelease(t *testing.T) {
	t.Parallel()
	read := func(s string) Version {
		v, ok := Java.Parse(s)
		if !ok {
			t.Fatalf("%q not read", s)
		}
		return v
	}
	for _, tc := range []struct {
		version, update, same string
		patch                 int
	}{
		{"1.8.0", "update45", "8u45", 0}, {"1.8.0", "update_45", "1.8.0_45", 0}, {"1.8.0", "UPDATE_45", "8u45", 0},
		{"1.7.0", "update80", "7u80", 0}, {"1.6.0", "update_45", "1.6.0_45", 0}, {"1.8", "update_111", "8u111", 0},
		{"1.8.0", "update471_b50", "8u471", 50}, {"1.7.0", "-", "1.7.0_0", 0}, {"1.8.0_202", "*", "8u202", 0},
		{"1.8.0_202", "", "1.8.0_202", 0}, {"11.0.31", "*", "11.0.31", 0}, {"21.0.7", "-", "21.0.7", 0},
	} {
		got, ok := Java.CPERelease(tc.version, tc.update)
		if !ok {
			t.Errorf("%s:%s not read", tc.version, tc.update)
			continue
		}
		if c, ok := Compare(got, read(tc.same)); !ok || c != 0 || got.Patch != tc.patch || got.LineStart {
			t.Errorf("%s:%s = %+v, want the place of %s (patch %d)", tc.version, tc.update, got, tc.same, tc.patch)
		}
	}
	for _, tc := range [][2]string{
		{"1.8.0", "*"}, {"1.8.0", ""}, {"1.8.0", "update"}, {"1.8.0", "beta"}, {"1.8.0", "update45x"}, {"8", "*"}, {"11.0", "*"},
		{"1.4.2_25", "*"}, {"1.9.0", "*"}, {"1.8.0_202", "update45"}, {"8.0.4910.10", "*"}, {"", "update45"},
	} {
		if v, ok := Java.CPERelease(tc[0], tc[1]); ok {
			t.Errorf("%s:%s read as %+v, want not read", tc[0], tc[1], v)
		}
	}
	if _, ok := NetScaler.CPERelease("14.1", "*"); ok {
		t.Error("a scheme with no CPE reading read a CPE release")
	}
	// the release NVD names orders against the device's: 8u491 is after 1.8.0:update45 and 1.7.0:update80, 8u40 before 1.8.0:update45
	u45, _ := Java.CPERelease("1.8.0", "update45")
	for v, want := range map[string]int{"1.8.0_491-b10": 1, "8u491": 1, "1.8.0_40": -1, "8u45": 0, "1.7.0_80": -1} {
		if c, ok := Compare(read(v), u45); !ok || c != want {
			t.Errorf("Compare(%s, 1.8.0:update45) = %d %v, want %d", v, c, ok, want)
		}
	}
}

// DSM's line 7.2 written "7.2.0" is the same line: a device that reports 7.2.0-64570 Update 4 is the release 7.2-64570-4 that pages
// and NVD write, so the two compare and name one line.
func TestDSM_ALineWrittenWithAZeroIsThatLine(t *testing.T) {
	t.Parallel()
	a, okA := SynologyDSM.Parse("7.2.0-64570-4")
	b, okB := SynologyDSM.Parse("7.2-64570-4")
	if !okA || !okB {
		t.Fatalf("parse: %v %v", okA, okB)
	}
	if c, ok := Compare(a, b); !ok || c != 0 || LineStart(a).Label != "7.2" {
		t.Errorf("7.2.0-64570-4 against 7.2-64570-4: %d %v, line %q", c, ok, LineStart(a).Label)
	}
	if l, ok := SynologyDSM.Parse("7.2.0"); !ok || !l.LineStart || l.Label != "7.2" {
		t.Errorf("the line 7.2.0: %+v %v", l, ok)
	}
	if l, ok := SynologyDSM.Parse("7.2.1"); !ok || l.Label != "7.2.1" {
		t.Errorf("the line 7.2.1 kept its third number: %+v %v", l, ok)
	}
}
