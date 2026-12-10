package findings

import "testing"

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
