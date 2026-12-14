package findings

import (
	"testing"
	"time"
)

// A range the vendor states for one release line in its own notation (VersionRange.VendorBranch) holds for a version written as
// plain numbers only: any other writing is Unknown, never inside and never outside.
func TestVendorBranch_ContainsPlainNumbersOnly(t *testing.T) {
	t.Parallel()
	r := VersionRange{StartIncl: "10.5.0", EndExcl: "10.5.6", VendorBranch: true}
	for _, tc := range []struct {
		ver  string
		want Tri
	}{
		{"10.5.3", Yes},
		{"v10.5.3", Yes},
		{"10.5.0", Yes},
		{"10.5.6", No},
		{"10.4.9", No},
		{"10.5.3-rc1", Unknown},
		{"10.5.3_rc1", Unknown},
		{"10.5.3-r0", Unknown},
		{"10.5.3~beta", Unknown},
		{"10.5.3.R2-S7", Unknown},
		{"10", Unknown},
	} {
		if got := r.Contains(tc.ver); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
	plain := VersionRange{StartIncl: "10.5.0", EndExcl: "10.5.6"}
	if got := plain.Contains("10.5.3-rc1"); got == Unknown {
		t.Errorf("a range that is not the vendor's own must keep its comparison, got %v", got)
	}
}

func frrAsset(ver string) Asset {
	s := Software{ID: "s-frr", Display: "FRRouting", Vendor: "FRRouting", Product: "FRRouting", Version: ver, Source: "agent"}
	return Asset{ID: "r", Name: "router-01", OS: "Alpine Linux 3.22", AgentOS: "Alpine Linux 3.22", Software: []Software{s}}
}

func frrVuln(rows ...Affected) Vuln {
	return Vuln{CVE: "CVE-2026-91001", Vendor: "frrouting", Product: "frrouting", Name: "FRRouting flaw", DateAdded: uncNew, Published: uncNew,
		Affected: rows, NVDAnswered: true, RangesFrom: RangesCVEOrgPartial}
}

func frrBranch(start, end string) Affected {
	return Affected{CPE: "cpe:2.3:*:frrouting:frrouting:*:*:*:*:*:*:*:*", AffectedOnly: true,
		Range: VersionRange{StartIncl: start, EndExcl: end, VendorBranch: true}}
}

// The vendor's range for one release line opens a finding on a version inside it, and says nothing of any other version: it is
// never "not affected", and a version it writes another way is left to be asked about, not opened.
func TestVendorBranch_OpensOnlyInside(t *testing.T) {
	t.Parallel()
	v := frrVuln(frrBranch("10.5.0", "10.5.6"), frrBranch("10.6.0", "10.6.3"))
	for _, tc := range []struct {
		ver  string
		open bool
	}{
		{"10.5.3", true},
		{"10.6.2", true},
		{"10.5.6", false},
		{"10.4.9", false},
		{"10.5.3-rc1", false},
		{"10.5.3_rc1", false},
	} {
		res := MatchAsset(frrAsset(tc.ver), []Vuln{v}, nil, uncNow)
		if got := len(res.New) == 1 && res.New[0].Basis == BasisVersion; got != tc.open {
			t.Errorf("%s: new %+v unchecked %+v, want a finding %v", tc.ver, res.New, res.Unchecked, tc.open)
		}
	}
}

// A version outside the vendor's range is not closed by it: the pair stays asked, as with any affected-only row, never answered as
// not affected.
func TestVendorBranch_NeverAnswersNotAffected(t *testing.T) {
	t.Parallel()
	v := frrVuln(frrBranch("10.5.0", "10.5.6"))
	for _, ver := range []string{"10.5.6", "10.4.9", "11.0.1"} {
		got, _, _, proof := decide(newSWInfo(frrAsset(ver).Software[0], ""), v, keyIDs(v))
		if got == No {
			t.Errorf("%s: decided No with proof %v from the vendor's range", ver, proof)
		}
	}
}

// An Ubuntu package whose own build the distribution's data judges is not opened by the vendor's upstream range: its word alone
// decides (the same as for a range NVD states), and its revision ("1ubuntu1") is no plain number the vendor's range compares with.
func TestVendorBranch_DistributionBuildKeepsItsOwnWord(t *testing.T) {
	t.Parallel()
	pkg := Software{ID: "s-frr", Display: "frr", Vendor: "FRRouting", Product: "FRRouting", Version: "10.5.3", Source: "agent", Packaged: true,
		PkgVersion: "10.5.3-1ubuntu1", PkgSource: "frr"}
	a := Asset{ID: "r", Name: "router-01", OS: "Ubuntu 24.04 LTS", AgentOS: "Ubuntu 24.04 LTS", Software: []Software{pkg}}
	v := frrVuln(frrBranch("10.5.0", "10.5.6"))
	v.DistroOn = map[string]bool{"ubuntu": true}
	if res := MatchAsset(a, []Vuln{v}, nil, uncNow); len(res.New) != 0 {
		t.Errorf("a distribution's own build was opened by the upstream range: %+v", res.New)
	}
}

// Only a row that names the line's own identity opens it: another product at the same version is not opened.
func TestVendorBranch_OtherIdentityNotOpened(t *testing.T) {
	t.Parallel()
	a := frrAsset("10.5.3")
	a.Software[0].Display, a.Software[0].Vendor, a.Software[0].Product = "Quagga", "Quagga", "Quagga"
	if res := MatchAsset(a, []Vuln{frrVuln(frrBranch("10.5.0", "10.5.6"))}, nil, uncNow); len(res.New) != 0 {
		t.Errorf("another product was opened: %+v", res.New)
	}
}

// branchVuln is a CVE the exploited lists do not name: its rows reach the line by its identity alone, as every record the box reads before
// NVD does (the way the vendor's per-line rows come in).
func branchVuln(origin, from string, rows ...Affected) Vuln {
	return Vuln{CVE: "CVE-2026-91002", NVDAnswered: true, Published: uncNew, Origin: origin, RangesFrom: from, Affected: rows}
}

func matchSaysNotAffected(a Asset, v Vuln, have bool) bool {
	var h map[string]bool
	if have {
		h = map[string]bool{v.CVE: true}
	}
	return len(MatchAsset(a, []Vuln{v}, h, uncNow).NotAffected) > 0
}

// Adding the vendor's range for one release line to a CVE never turns a pair that was not closed into a closed one, whatever the
// version, whether or not a finding is open: the one exception is a version at or past the range's end on the range's own train, which
// carries the vendor's fix. Checked on a grid beside no other row, beside NVD's row of another line and beside a partial list.
func TestVendorBranch_AddingARowNeverMakesTheMatchSayNotAffectedBeyondItsOwnTrain(t *testing.T) {
	t.Parallel()
	nvd11 := Affected{CPE: "cpe:2.3:a:frrouting:frrouting:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "11.0.0", EndExcl: "11.0.2"}}
	gen104 := Affected{CPE: "cpe:2.3:*:frrouting:frrouting:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.4.0", EndExcl: "10.4.9"}}
	bases := []struct {
		name string
		mk   func(extra ...Affected) Vuln
	}{
		{"alone", func(x ...Affected) Vuln { return branchVuln(RangeCNA, RangesCVEOrgPartial, x...) }},
		{"NVD of another line", func(x ...Affected) Vuln { return branchVuln(RangeNVD, "", append([]Affected{nvd11}, x...)...) }},
		{"partial list", func(x ...Affected) Vuln {
			return branchVuln(RangeCNA, RangesCVEOrgPartial, append([]Affected{gen104}, x...)...)
		}},
	}
	branches := []struct {
		name      string
		row       Affected
		pastFixOn func(ver string) bool // the version is a release of the row's train at or past its end
		versions  []string
	}{
		{"[10.5.0, 10.5.6)", frrBranch("10.5.0", "10.5.6"), func(v string) bool { return v == "10.5.6" || v == "10.5.7" || v == "10.5.10" },
			[]string{"10.5.0", "10.5.3", "10.5.5", "10.5.6", "10.5.7", "10.5.10", "10.4.1", "10.4.9", "10.6.1", "9.9.9", "11.0.5", "10.5.3-rc1", "10.5.6-rc1", "10.5.3_rc1", "10.5.7-r0", "10.5.3.1"}},
		{"start inside the line [10.5.2, 10.5.6)", frrBranch("10.5.2", "10.5.6"), func(v string) bool { return v == "10.5.6" || v == "10.5.7" },
			[]string{"10.4.1", "10.5.1", "10.5.3", "10.5.7", "10.6.1"}},
		{"four parts [7.2.3.1, 7.2.3.15)", frrBranch("7.2.3.1", "7.2.3.15"), func(v string) bool { return v == "7.2.3.15" || v == "7.2.3.20" },
			[]string{"7.2.3.5", "7.2.3.15", "7.2.3.20", "7.2.4.2", "7.2.4.20", "7.3.0.1", "7.2.2.9"}},
	}
	for _, b := range bases {
		for _, br := range branches {
			for _, ver := range br.versions {
				for _, have := range []bool{false, true} {
					without, with := matchSaysNotAffected(frrAsset(ver), b.mk(), have), matchSaysNotAffected(frrAsset(ver), b.mk(br.row), have)
					if with && !without && !br.pastFixOn(ver) {
						t.Errorf("%s + %s, %s, finding open %v: the row closed a pair that stayed open without it", b.name, br.name, ver, have)
					}
				}
			}
		}
	}
}

// The match reads a device at or past the end of the vendor's range, on that range's own train, as carrying the fix (not affected,
// no question); a device on another train or line, or inside the range, is not read so (the train is what the range's start and end
// share, not a fixed major.minor). What becomes of an open finding then is the closing gate's: see
// TestVendorBranch_UpdatePastItsFixHoldsTheFindingForAPerson.
func TestVendorBranch_MatchReadsTheFixOfItsOwnTrain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		row         Affected
		ver         string
		notAffected bool
	}{
		{frrBranch("10.5.0", "10.5.6"), "10.5.3", false},
		{frrBranch("10.5.0", "10.5.6"), "10.5.6", true},
		{frrBranch("10.5.0", "10.5.6"), "10.5.7", true},
		{frrBranch("10.5.0", "10.5.6"), "10.6.1", false},
		{frrBranch("7.2.3.1", "7.2.3.15"), "7.2.3.20", true},
		{frrBranch("7.2.3.1", "7.2.3.15"), "7.2.4.2", false},
	} {
		if got := matchSaysNotAffected(frrAsset(tc.ver), branchVuln(RangeCNA, RangesCVEOrgPartial, tc.row), true); got != tc.notAffected {
			t.Errorf("%+v, %s: matcher says not affected = %v, want %v", tc.row.Range, tc.ver, got, tc.notAffected)
		}
	}
}

// NVD lists one line only and the vendor's range starts inside another: the vendor's start is no first release of a line, and must not
// turn "nobody lists this line" into "not affected".
func TestVendorBranch_StartInsideALineDoesNotCloseAnotherLine(t *testing.T) {
	t.Parallel()
	nvd := Affected{CPE: "cpe:2.3:a:frrouting:frrouting:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "11.0.0", EndExcl: "11.0.2"}}
	v := branchVuln(RangeNVD, "", nvd, frrBranch("10.5.2", "10.5.6"))
	if matchSaysNotAffected(frrAsset("10.4.1"), v, true) {
		t.Error("line 10.4 was closed by a range of line 10.5")
	}
}

func branchDevice(ver string) Asset {
	return Asset{ID: "a-1", Name: "router-01", OS: "Alpine Linux 3.22", AgentOS: "Alpine Linux 3.22",
		Software: []Software{{ID: "s-frr", Display: "FRRouting", Vendor: "FRRouting", Product: "FRRouting", Version: ver, Source: "agent"}}}
}

// A finding the vendor's range for one release line opened stays open when the device is updated past that range's end: the match sees
// the fix of the range's own train, but the range is no statement the closing gate can read as the vendor's, so the gate holds the
// finding (held, no_proof) for a person to confirm; it never closes it by itself. A device that moved to another train or line is held
// alike: nothing proves the finding gone, whichever way the version moved.
func TestVendorBranch_UpdatePastItsFixHoldsTheFindingForAPerson(t *testing.T) {
	t.Parallel()
	gen104 := Affected{CPE: "cpe:2.3:*:frrouting:frrouting:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.4.0", EndExcl: "10.4.9"}}
	for _, tc := range []struct {
		name     string
		v        Vuln
		from, to string
	}{
		{"past the end", branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6")), "10.5.3", "10.5.7"},
		{"at the end", branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6")), "10.5.3", "10.5.6"},
		{"beside a partial list of another line", branchVuln(RangeCNA, RangesCVEOrgPartial, gen104, frrBranch("10.5.0", "10.5.6")), "10.5.3", "10.5.7"},
		{"four-part train", branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("7.2.3.1", "7.2.3.15")), "7.2.3.5", "7.2.3.20"},
		{"another train", branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("7.2.3.1", "7.2.3.15")), "7.2.3.5", "7.2.4.2"},
		{"another line", branchVuln(RangeCNA, RangesCVEOrgPartial, frrBranch("10.5.0", "10.5.6")), "10.5.3", "10.6.1"},
	} {
		e := newEnv(t)
		e.inv.assets["a-1"] = AssetView{ID: "a-1", Name: "router-01", Hostname: ptr("router-01"), IP: "192.0.2.31", Kind: "router", Approved: true}
		dev := branchDevice(tc.from)
		pass := func() Finding {
			t.Helper()
			e.advance(time.Hour)
			dev.Software[0].SeenAt = *e.clock
			if _, err := e.svc.UpsertFromMatch(t.Context(), dev, []Vuln{tc.v}); err != nil {
				t.Fatal(err)
			}
			return e.only(t)
		}
		if f := pass(); f.State != StateOpen || !f.Detected {
			t.Fatalf("%s: before the update the vendor's range must open the finding: state %s detected %v", tc.name, f.State, f.Detected)
		}
		dev.Software[0].Version = tc.to
		f := pass()
		if f.State != StateOpen || f.Resolution != "" {
			t.Errorf("%s: the finding was handled by the update: state %s resolution %q", tc.name, f.State, f.Resolution)
		}
		// on another train or line, past every release the record states affected with its fix: no question asks about it any more,
		// and the finding is held by that rule's cause (INV-14y), never closed
		want := GateCause("no_proof")
		if tc.name == "another train" || tc.name == "another line" {
			want = CauseLineAfterFix
		}
		if f.held() != want {
			t.Errorf("%s: held %q, want held (%s) for a person to confirm", tc.name, f.held(), want)
		}
		t.Logf("%s: held=%q events=%d summary=%q", tc.name, f.held(), e.heldEvents(t, f.ID), f.Evidence.Summary)
	}
}
