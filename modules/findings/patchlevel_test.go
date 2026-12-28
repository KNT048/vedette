package findings

import (
	"testing"
	"time"
)

// A release written with a patch level ("1.9.17p2") is one NVD names by its update field ("sudo:1.9.17:p2"). A row that pins the
// update states the exact patch level, so a version it decides is a finding even where NVD alone names the product; a bare exact
// version (no update) stays what it was: it may be the build that fixed the flaw.

func patchLevelRows(rows ...string) []Affected {
	var out []Affected
	for _, r := range rows {
		af := Affected{CPE: "cpe:2.3:a:sudo_project:sudo:" + r + ":*:*:*:*:*:*"}
		if r == "*:*" {
			af.Range = VersionRange{EndExcl: "1.9.17"}
		}
		out = append(out, af)
	}
	return out
}

func patchLevelMatch(t *testing.T, version, pkgVersion string, rows []Affected) (MatchResult, swInfo, Vuln) {
	t.Helper()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	s := Software{ID: "s-1", Display: "Sudo", Vendor: "Sudo", Product: "Sudo", Version: version, Source: "agent", Packaged: true,
		PkgVersion: pkgVersion, PkgSource: "sudo", PkgOrigin: PkgOriginDistribution}
	v := Vuln{CVE: "CVE-2026-35535", NVDAnswered: true, Published: now.AddDate(0, -1, 0), DistroOn: map[string]bool{DistroAlpine: false}, Affected: rows}
	a := Asset{ID: "a-1", Name: "h", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: []Software{s}}
	return MatchAsset(a, []Vuln{v}, nil, now), rowInfo(s, a), v
}

func TestPatchLevel_AListedReleaseIsAFinding(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("*:*", "1.9.17:-", "1.9.17:p1", "1.9.17:p2")
	r, _, _ := patchLevelMatch(t, "1.9.17p2", "1.9.17_p2-r0", list)
	if len(r.New) != 1 || len(r.Unchecked) != 0 {
		t.Fatalf("1.9.17p2 against a list that names 1.9.17:p2: %d findings, %d questions, want 1 and 0", len(r.New), len(r.Unchecked))
	}
	if m := r.New[0]; m.Basis != BasisVersion {
		t.Errorf("basis %v, want version", m.Basis)
	}
}

func TestPatchLevel_AnotherPatchLevelIsNoFinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, version, pkg string
		rows               []Affected
	}{
		{"a later patch level", "1.9.17p3", "1.9.17_p3-r0", patchLevelRows("*:*", "1.9.17:-", "1.9.17:p1", "1.9.17:p2")},
		{"only the release with no update and p1 are listed", "1.9.17p2", "1.9.17_p2-r0", patchLevelRows("*:*", "1.9.17:-", "1.9.17:p1")},
		{"the release with no update", "1.9.17", "1.9.17-r0", patchLevelRows("*:*", "1.9.17:p1", "1.9.17:p2")},
	} {
		r, _, _ := patchLevelMatch(t, tc.version, tc.pkg, tc.rows)
		if len(r.New) != 0 {
			t.Errorf("%s: %d findings, want none", tc.name, len(r.New))
		}
	}
}

// A bare exact version stays blocked on the NVD-only path (#913).
func TestPatchLevel_ABareExactVersionStaysBlocked(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("*:*", "1.9.17:*") // 1.9.17 with every update, no update pinned
	r, _, _ := patchLevelMatch(t, "1.9.17", "1.9.17-r0", list)
	if len(r.New) != 0 {
		t.Fatalf("an exact release with no update opened %d findings, want none", len(r.New))
	}
}

// A list of patch levels alone (no range with an end) names the product too; only on the side that opens, never as a proof.
func TestPatchLevel_OnlyPatchLevelRowsNameTheProductToOpen(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("1.9.17:p1", "1.9.17:p2")
	r, in, v := patchLevelMatch(t, "1.9.17p2", "1.9.17_p2-r0", list)
	if len(r.New) != 1 {
		t.Fatalf("1.9.17p2 against a list of patch levels only: %d findings, want 1", len(r.New))
	}
	if !nvdNames(in, v, true) {
		t.Error("nvdNames(affirming) does not name the product by its patch-level rows")
	}
	if nvdNames(in, v, false) {
		t.Error("nvdNames(not affirming) names the product by patch-level rows: a proof of 'not affected' would rest on them")
	}
	bare := patchLevelRows("1.9.17:*")
	_, in, v = patchLevelMatch(t, "1.9.17", "1.9.17-r0", bare)
	if nvdNames(in, v, true) {
		t.Error("a bare exact version names the product (#913)")
	}
}

// Only an update that reads as a post-release qualifier is a patch level, and an early build of an application counts as one: a quarterly release
// or a build does not, nor an early build of an operating system.
func TestPatchLevel_OnlyAPostReleaseQualifierNamesOne(t *testing.T) {
	t.Parallel()
	for upd, want := range map[string]bool{"p2": true, "h1": true, "sp1": false, "update_3": true, "r2": false,
		"qpr2": false, "beta1": false, "rc1": false, "cumulative_update_23": false, "build_7": false, "-": false, "*": false} {
		c, err := ParseCPE("cpe:2.3:o:vendor:product:1.0:" + upd + ":*:*:*:*:*:*")
		if err != nil {
			t.Fatalf("%s: %v", upd, err)
		}
		if got := namesPatchLevel(c, Affected{}); got != want {
			t.Errorf("update %q: namesPatchLevel %v, want %v", upd, got, want)
		}
		c.Part.Value = "a"
		if got := namesPatchLevel(c, Affected{}); got != (want || upd == "beta1" || upd == "rc1") {
			t.Errorf("update %q of an application: namesPatchLevel %v", upd, got)
		}
	}
}

// The update the line's own CPE states is not the version's patch level: a phone whose CPE says 16.0:qpr2 against a row 16.0:qpr2, or a
// version with no patch level against a row that pins one, opens nothing here.
func TestPatchLevel_TheVersionsOwnTextCarriesIt(t *testing.T) {
	t.Parallel()
	row := func(cpe string) []Affected {
		return []Affected{{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.4"}}, {CPE: cpe}}
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, version, cpe, rowCPE string
		want                       int
	}{
		{"the same word", "1.4p2", "", "cpe:2.3:a:acme:widget:1.4:p2:*:*:*:*:*:*", 1},
		{"another post-release word", "1.4u2", "", "cpe:2.3:a:acme:widget:1.4:p2:*:*:*:*:*:*", 0},
		{"no patch level in the version, one in the line's CPE", "1.4", "cpe:2.3:a:acme:widget:1.4:p2:*:*:*:*:*:*", "cpe:2.3:a:acme:widget:1.4:p2:*:*:*:*:*:*", 0},
	} {
		s := Software{ID: "s-1", Display: "Widget", Vendor: "Acme", Product: "Widget", Version: tc.version, CPE: tc.cpe, Source: "agent"}
		v := Vuln{CVE: "CVE-2026-990902", NVDAnswered: true, Published: now.AddDate(0, -1, 0), Affected: row(tc.rowCPE)}
		r := MatchAsset(Asset{ID: "a-1", Name: "h", Software: []Software{s}}, []Vuln{v}, nil, now)
		if len(r.New) != tc.want {
			t.Errorf("%s: %d findings, want %d", tc.name, len(r.New), tc.want)
		}
	}
}

// The vendor's own complete list (defaultStatus unaffected) that leaves the version out outweighs NVD's row for it (Checkmk 2.4.0p18:
// NVD follows the description's "<= 2.4.0p18", the vendor's list ends before it).
func TestPatchLevel_AVendorListThatLeavesTheVersionOutBrakes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	nvd := Affected{CPE: "cpe:2.3:a:acme:widget:2.4.0:p18:*:*:*:*:*:*"}
	vendor := Affected{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.4.0", EndExcl: "2.4.0p18"},
		AffectedOnly: true, VendorCNA: true, VendorList: true, DefaultUnaffected: true}
	for _, tc := range []struct {
		name string
		rows []Affected
		want int
	}{
		{"NVD's row alone", []Affected{nvd}, 1},
		{"the vendor's list ends before the version", []Affected{nvd, vendor}, 0},
	} {
		s := Software{ID: "s-1", Display: "Widget", Vendor: "Acme", Product: "Widget", Version: "2.4.0p18", Source: "agent"}
		v := Vuln{CVE: "CVE-2026-990903", NVDAnswered: true, Published: now.AddDate(0, -1, 0), Affected: tc.rows}
		r := MatchAsset(Asset{ID: "a-1", Name: "h", Software: []Software{s}}, []Vuln{v}, nil, now)
		if len(r.New) != tc.want {
			t.Errorf("%s: %d findings, want %d", tc.name, len(r.New), tc.want)
		}
	}
}

// A service pack names a release (Windows 7 SP1, Office 2010 SP2, any vendor's), not a level of patching: its fixes come by updates after it.
func TestPatchLevel_AServicePackOrRReleaseIsNoPatchLevel(t *testing.T) {
	t.Parallel()
	for cpe, want := range map[string]bool{
		"cpe:2.3:o:microsoft:windows_7:-:sp1:*:*:*:*:*:*":       false,
		"cpe:2.3:a:microsoft:office:2010:sp2:*:*:*:*:*:*":       false,
		"cpe:2.3:a:acme:widget:2010:sp4:*:*:*:*:*:*":            false,
		"cpe:2.3:a:acme:widget:2010:service_pack_2:*:*:*:*:*:*": false,
		"cpe:2.3:a:acme:widget:2010:servicepack1:*:*:*:*:*:*":   false,
		"cpe:2.3:o:juniper:junos:12.1:r11:*:*:*:*:*:*":          false,
		"cpe:2.3:a:acme:widget:2010:p2:*:*:*:*:*:*":             true,
		"cpe:2.3:a:microsoft:widget:2010:p2:*:*:*:*:*:*":        true,
		"cpe:2.3:a:oracle:jre:1.8.0:update_401:*:*:*:*:*:*":     true,
	} {
		c, err := ParseCPE(cpe)
		if err != nil {
			t.Fatal(err)
		}
		if got := namesPatchLevel(c, Affected{}); got != want {
			t.Errorf("%s: namesPatchLevel %v, want %v", cpe, got, want)
		}
	}
}
