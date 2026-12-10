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

func patchLevelMatch(t *testing.T, version, pkgVersion string, rows []Affected, exploited bool) (MatchResult, swInfo, Vuln) {
	t.Helper()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	s := Software{ID: "s-1", Display: "Sudo", Vendor: "Sudo", Product: "Sudo", Version: version, Source: "agent", Packaged: true,
		PkgVersion: pkgVersion, PkgSource: "sudo", PkgOrigin: PkgOriginDistribution}
	v := Vuln{CVE: "CVE-2026-35535", NVDAnswered: true, Published: now.AddDate(0, -1, 0), DistroOn: map[string]bool{DistroAlpine: false}, Affected: rows}
	if exploited {
		v.Source, v.Vendor, v.Product = "cisa-kev", "Todd C. Miller", "Sudo"
	}
	a := Asset{ID: "a-1", Name: "h", OS: "Alpine Linux 3.23.8", AgentOS: "Alpine Linux 3.23.8", Software: []Software{s}}
	return MatchAsset(a, []Vuln{v}, nil, now), rowInfo(s, a), v
}

func TestPatchLevel_AListedReleaseIsAFinding(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("*:*", "1.9.17:-", "1.9.17:p1", "1.9.17:p2")
	r, _, _ := patchLevelMatch(t, "1.9.17p2", "1.9.17_p2-r0", list, false)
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
		r, _, _ := patchLevelMatch(t, tc.version, tc.pkg, tc.rows, false)
		if len(r.New) != 0 {
			t.Errorf("%s: %d findings, want none", tc.name, len(r.New))
		}
	}
}

// A bare exact version stays blocked on the NVD-only path (#913).
func TestPatchLevel_ABareExactVersionStaysBlocked(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("*:*", "1.9.17:*") // 1.9.17 with every update, no update pinned
	r, _, _ := patchLevelMatch(t, "1.9.17", "1.9.17-r0", list, false)
	if len(r.New) != 0 {
		t.Fatalf("an exact release with no update opened %d findings, want none", len(r.New))
	}
}

// A list of patch levels alone (no range with an end) names the product too; only on the side that opens, never as a proof.
func TestPatchLevel_OnlyPatchLevelRowsNameTheProductToOpen(t *testing.T) {
	t.Parallel()
	list := patchLevelRows("1.9.17:p1", "1.9.17:p2")
	r, in, v := patchLevelMatch(t, "1.9.17p2", "1.9.17_p2-r0", list, false)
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
	_, in, v = patchLevelMatch(t, "1.9.17", "1.9.17-r0", bare, false)
	if nvdNames(in, v, true) {
		t.Error("a bare exact version names the product (#913)")
	}
}
