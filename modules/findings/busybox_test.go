package findings

import (
	"strings"
	"testing"
)

// BusyBox's CVE records mostly list exact releases only (17 of its 46 CVEs: MITRE, JFrog, ZDI, VulDB), never a range or a fix. Read for
// an upstream build (a device's firmware, a banner a scan reads), such a list names releases that are affected and nothing about the
// others; with no fix known it decides nothing either way, and the pair stays a question; read for a distribution's package build, it
// says nothing at all (the distribution's data decides).
func TestBusyBoxExactLists(t *testing.T) {
	t.Parallel()
	exact := func(cve string, versions ...string) Vuln {
		v := Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, Published: uncNew}
		for _, x := range versions {
			v.Affected = append(v.Affected, Affected{CPE: "cpe:2.3:*:busybox:busybox:" + x + ":*:*:*:*:*:*:*", CNARow: true})
		}
		return v
	}
	upstream := func(ver string) Asset {
		return Asset{ID: "cam", Name: "camera-01", OS: "Linux", Software: []Software{{ID: "s-1", Display: "BusyBox", Vendor: "BusyBox",
			Product: "BusyBox", Version: ver, Source: "agent", KevKeys: []string{"busybox|busybox"}}}}
	}
	for _, tc := range []struct {
		name  string
		asset Asset
		vuln  Vuln
		open  bool   // a finding opens
		why   string // else the question's reason (prefix); "_" for any question
	}{
		{"the installed release is one the list names, no fix known", upstream("1.37.0"), exact("CVE-2026-136442", "1.37.0"), false, UndecidedListedNoFix},
		{"above every listed release", upstream("1.37.1"), exact("CVE-2026-136442", "1.37.0"), false, UndecidedThirdPartyBuild},
		{"below every listed release", upstream("1.29.3"), exact("CVE-2026-76014", "1.30.0", "1.30.1"), false, "_"},
		{"the lower of two listed releases, no fix known", upstream("1.30.0"), exact("CVE-2026-76014", "1.30.0", "1.30.1"), false, UndecidedListedNoFix},
		{"a release written as a date", upstream("1.37.0"), exact("CVE-2026-90031", "2024-07-13"), false, "_"},
	} {
		res := MatchAsset(tc.asset, []Vuln{tc.vuln}, nil, uncNow)
		opened := false
		for _, f := range res.New {
			opened = opened || f.CVE == tc.vuln.CVE
		}
		u, asked := uncByCVE(res.Unchecked)["s-1 "+tc.vuln.CVE]
		switch {
		case opened != tc.open:
			t.Errorf("%s: opened %v, want %v (new %+v, unchecked %+v)", tc.name, opened, tc.open, res.New, res.Unchecked)
		case tc.why == "_" && (!asked || u.undecided == nil):
			t.Errorf("%s: no question (%+v), want one", tc.name, u)
		case tc.why != "" && tc.why != "_" && (!asked || u.undecided == nil || !strings.HasPrefix(u.undecided.Reason, tc.why)):
			t.Errorf("%s: question %+v, want reason %s", tc.name, u.undecided, tc.why)
		}
	}
}

// busyRow is a row of a BusyBox CVE: an exact release (no range) or a range, as the CVE record's CNA container states it (CNARow), the
// CNA being the product's vendor (VendorCNA), unless changed.
func busyRow(ver string, change ...func(*Affected)) Affected {
	af := Affected{CPE: "cpe:2.3:*:busybox:busybox:" + ver + ":*:*:*:*:*:*:*", VendorCNA: true, CNARow: true}
	for _, f := range change {
		f(&af)
	}
	return af
}

func busyRange(start, fix string, change ...func(*Affected)) Affected {
	af := busyRow("*", change...)
	af.Range = VersionRange{StartIncl: start, EndExcl: fix}
	return af
}

func busyFix(fix string) func(*Affected) { return func(af *Affected) { af.LineFix = fix } }

// busyThirdParty: the record's CNA is not the product's vendor (a researcher's or a vulnerability database's CNA); still its CNA row.
func busyThirdParty(af *Affected) { af.VendorCNA = false }

// busyNVDRow: NVD's own row (it keeps VendorCNA: NVD's rows of a vendor's own CVE carry it too).
func busyNVDRow(af *Affected) { af.CNARow = false }

// busyADP: an ADP's row of the record (never VendorCNA), read beside the CNA's rows as only saying "affected".
func busyADP(af *Affected) { af.CNARow, af.VendorCNA = false, false }

// busyUnsaid: a row whose source the caller did not say (the exploited list's record view, a kept entry).
func busyUnsaid(af *Affected) { af.CNARow = false }

func busyBesideNVD(af *Affected) { af.AffectedOnly = true }

// busyRecord is a CVE whose rows come from its CVE record alone (no NVD rows); busyNVD one whose rows are NVD's, with the record's rows
// read beside them (busyBesideNVD).
func busyRecord(cve string, rows ...Affected) Vuln {
	return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrgPartial, Published: uncNew, Affected: rows}
}

func busyNVD(cve string, rows ...Affected) Vuln {
	return Vuln{CVE: cve, NVDAnswered: true, Published: uncNew, Affected: rows}
}

func busyLine(ver string, change ...func(*Software)) (Asset, Software) {
	s := Software{ID: "s-1", Display: "BusyBox", Vendor: "BusyBox", Product: "BusyBox", Version: ver, Source: "agent"}
	for _, f := range change {
		f(&s)
	}
	return Asset{ID: "cam", Name: "camera-01", OS: "Linux", Software: []Software{s}}, s
}

func busyOpened(res MatchResult, cve string) bool {
	for _, f := range res.New {
		if f.CVE == cve {
			return true
		}
	}
	return false
}

// A release the CVE record's CNA lists as affected (the vendor's own, or the build a third party's CNA tested) opens a finding for the
// upstream build that runs exactly that release, when a numbered fix above it is stated on its own release train: the record's fix
// above its rows, a range of the train, or NVD's fix of the train. Everything else stays as it was: NVD's exact rows (which may list the
// build that fixed the flaw, #913), an ADP's row, a row whose source is not known, a distribution's package, another build of the
// release, a product with its own version scheme, and a fix known only on another train or below the release never open one.
func TestBusyBox_TheCNAsListedReleaseWithAFixOnItsTrainOpens(t *testing.T) {
	t.Parallel()
	alpine := func(s *Software) {
		s.Packaged, s.PkgVersion = true, "1.37.0-r30"
	}
	ubuntu := func(s *Software) {
		s.Packaged, s.PkgVersion, s.PkgSource = true, "1:1.37.0-7ubuntu1", "busybox"
	}
	for _, tc := range []struct {
		name string
		ver  string
		line []func(*Software)
		os   string
		vuln Vuln
		open bool
	}{
		{"the record's fix above its rows on the train", "1.37.0", nil, "",
			busyRecord("CVE-2026-91001", busyRow("1.37.0", busyFix("1.37.1"))), true},
		{"the lower of two listed releases, the fix after the higher", "1.30.0", nil, "",
			busyRecord("CVE-2026-91002", busyRow("1.30.0"), busyRow("1.30.1", busyFix("1.30.2"))), true},
		{"a range of the train ends above it", "1.37.0", nil, "",
			busyRecord("CVE-2026-91003", busyRow("1.37.0"), busyRange("1.37.1", "1.37.3")), true},
		{"NVD's fix of the train, the record's row beside NVD's", "1.37.0", nil, "",
			busyNVD("CVE-2026-91004", busyRange("1.37.2", "1.37.4", busyNVDRow), busyRow("1.37.0", busyBesideNVD)), true},
		{"a third party's CNA list with the record's fix", "1.37.0", nil, "",
			busyRecord("CVE-2026-91008", busyRow("1.37.0", busyThirdParty, busyFix("1.37.1"))), true},
		{"a third party's CNA row beside NVD's, NVD's fix of the train", "1.37.0", nil, "",
			busyNVD("CVE-2026-91015", busyRange("1.37.2", "1.37.4", busyNVDRow), busyRow("1.37.0", busyThirdParty, busyBesideNVD)), true},

		{"no fix known", "1.37.0", nil, "", busyRecord("CVE-2026-91005", busyRow("1.37.0")), false},
		{"a third party's CNA list, no fix known", "1.37.0", nil, "", busyRecord("CVE-2026-91016", busyRow("1.37.0", busyThirdParty)), false},
		{"NVD's exact row of the vendor's CVE with NVD's fix of the train", "1.37.0", nil, "",
			busyNVD("CVE-2026-91006", busyRow("1.37.0", busyNVDRow), busyRange("1.37.2", "1.37.4", busyNVDRow)), false},
		{"an ADP's row", "1.37.0", nil, "",
			Vuln{CVE: "CVE-2026-91007", NVDAnswered: true, Origin: RangeADP, RangesFrom: RangesCVEOrgPartial, Published: uncNew,
				Affected: []Affected{busyRow("1.37.0", busyADP, busyFix("1.37.1"))}}, false},
		{"an ADP's row beside the CNA's", "1.37.0", nil, "",
			busyRecord("CVE-2026-91017", busyRow("1.37.0", busyADP, busyBesideNVD, busyFix("1.37.1")), busyRow("1.36.1")), false},
		{"a row whose source is not known", "1.37.0", nil, "",
			busyRecord("CVE-2026-91018", busyRow("1.37.0", busyUnsaid, busyFix("1.37.1"))), false},
		{"Alpine's package build", "1.37.0", []func(*Software){alpine}, "Alpine Linux v3.21",
			busyRecord("CVE-2026-91009", busyRow("1.37.0", busyFix("1.37.1"))), false},
		{"Ubuntu's package build", "1.37.0", []func(*Software){ubuntu}, "Ubuntu 24.04",
			busyRecord("CVE-2026-91010", busyRow("1.37.0", busyFix("1.37.1"))), false},
		{"another build of the listed release", "1.37.0 build 5", nil, "",
			busyRecord("CVE-2026-91011", busyRow("1.37.0", busyFix("1.37.1"))), false},
		{"a fix only on another train", "1.37.0", nil, "",
			busyRecord("CVE-2026-91012", busyRow("1.37.0", busyFix("1.38.0")), busyRange("1.36.0", "1.36.2")), false},
		{"a fix of the train below the listed release", "1.37.2", nil, "",
			busyRecord("CVE-2026-91013", busyRow("1.37.2"), busyRange("1.37.0", "1.37.1")), false},
	} {
		a, _ := busyLine(tc.ver, tc.line...)
		if tc.os != "" {
			a.OS, a.AgentOS = tc.os, tc.os
		}
		res := MatchAsset(a, []Vuln{tc.vuln}, nil, uncNow)
		if got := busyOpened(res, tc.vuln.CVE); got != tc.open {
			t.Errorf("%s: opened %v, want %v (new %+v, unchecked %+v)", tc.name, got, tc.open, res.New, res.Unchecked)
		}
		if tc.open {
			continue
		}
		if len(res.NotAffected) != 0 {
			t.Errorf("%s: not affected %+v, want none (the rule only ever opens)", tc.name, res.NotAffected)
		}
	}
}

// A product with a version scheme of its own: its exact rows may each be the newest affected release of a train, so the rule does not
// read them, whatever fix the record states.
func TestBusyBox_AProductWithAVersionSchemeIsNotRead(t *testing.T) {
	t.Parallel()
	s := Software{ID: "s-1", Display: "Oracle Java SE", Vendor: "Oracle", Product: "Java SE", Version: "21.0.12", Source: "agent"}
	a := Asset{ID: "pc", Name: "pc-01", OS: "Linux", Software: []Software{s}}
	v := busyRecord("CVE-2026-91014", Affected{CPE: "cpe:2.3:a:oracle:jdk:21.0.12:*:*:*:*:*:*:*", VendorCNA: true, CNARow: true, LineFix: "21.0.13"})
	res := MatchAsset(a, []Vuln{v}, nil, uncNow)
	if busyOpened(res, v.CVE) {
		t.Errorf("opened %+v, want no finding", res.New)
	}
	in := swInfoOn(s, a)
	if cnaExactDecided(s, in, v, v.rangeOrigin(), nil, VersionRange{StartIncl: "21.0.12", EndIncl: "21.0.12"}) {
		t.Errorf("the rule reads a schemed product's exact row")
	}
}

// The finding the rule opens closes once the device runs the fix: the next match proves the new release not affected and the closing
// gate agrees, for each kind of fix the rule reads. A release still below the fix keeps it open.
func TestBusyBox_TheFindingClosesOnTheFix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		vuln          Vuln
		listed, fixed string
	}{
		{"the record's fix above its rows", busyRecord("CVE-2026-91001", busyRow("1.37.0", busyFix("1.37.1"))), "1.37.0", "1.37.1"},
		{"a range of the train", busyRecord("CVE-2026-91003", busyRow("1.37.0"), busyRange("1.37.1", "1.37.3")), "1.37.0", "1.37.3"},
		{"NVD's fix of the train", busyNVD("CVE-2026-91004", busyRange("1.37.2", "1.37.4", busyNVDRow), busyRow("1.37.0", busyBesideNVD)), "1.37.0", "1.37.4"},
		{"a third party's CNA list with the record's fix", busyRecord("CVE-2026-91008", busyRow("1.37.0", busyThirdParty, busyFix("1.37.1"))), "1.37.0", "1.37.1"},
	} {
		a, _ := busyLine(tc.listed)
		if res := MatchAsset(a, []Vuln{tc.vuln}, nil, uncNow); !busyOpened(res, tc.vuln.CVE) {
			t.Errorf("%s: %s did not open", tc.name, tc.listed)
			continue
		}
		a, s := busyLine(tc.fixed)
		res := MatchAsset(a, []Vuln{tc.vuln}, map[string]bool{tc.vuln.CVE: true}, uncNow)
		if busyOpened(res, tc.vuln.CVE) || len(res.NotAffected) != 1 {
			t.Errorf("%s: on the fix %s: new %+v, not affected %d, want it proved not affected", tc.name, tc.fixed, res.New, len(res.NotAffected))
			continue
		}
		gs := gateStepsOf(a, tc.vuln, nil, s.ID, uncNow)
		if would, cause, _ := gateWould(a, s, rowInfo(s, a), tc.vuln, gs); would != "not_affected" {
			t.Errorf("%s: on the fix %s the gate says %s (%s), want not_affected", tc.name, tc.fixed, would, cause)
		}
	}
}
