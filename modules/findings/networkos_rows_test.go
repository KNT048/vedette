package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/productid"
)

// recordedLine is the software line inventory writes for an OS a device states over SNMP (inventory statedReading): the product,
// version, keys and NVD name core/productid reads from the statement.
func recordedLine(t *testing.T, os string) Software {
	t.Helper()
	st, ok := productid.ReadStatement(os)
	if !ok {
		t.Fatalf("%q reads as no statement", os)
	}
	cpe := ""
	for _, c := range st.Product.CPEs {
		if c.Part == "o" && !c.Prefix {
			cpe = "cpe:2.3:" + c.Base() + ":*:*:*:*:*:*:*:*"
			break
		}
	}
	return Software{ID: "line", Display: st.Product.Display, Vendor: st.Product.Vendor, Product: st.Product.Product, Version: st.Version,
		Source: "snmp", KevKeys: slices.Clone(st.Product.KEV), CPE: cpe}
}

// The Cisco ASA and NX-OS rows of network-os.json, read on what the hand parser makes of a real system description, through the whole
// matcher with the real NVD rows of their exploited CVEs (testdata/kev-nvd-os-rows.json). Each device is matched twice: as findings
// reads the statement alone (deviceOS) and with the line inventory records for it, as on a box. An ASA release is restated as Cisco's
// advisories and NVD write it (9.16(4)57 is 9.16.4.57) and ordered; an NX-OS release is never ordered, only an exact list of that very
// text opens (as classic IOS does), and every other entry is listed as not comparable.
func TestNetworkOS_ASAAndNXOSRows(t *testing.T) {
	t.Parallel()
	vulns := loadGolden(t, "testdata/kev-nvd-os-rows.json")
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, os, ver string
		want          []string // findings
		alone         []string // the not-comparable entries when findings reads the statement alone (no recorded line)
	}{
		// CVE-2025-20333: 9.16 before 9.16.4.85. CVE-2024-20353: NVD lists 9.16.4.55 and not 9.16.4.57, the fix.
		{name: "ASA 9.16(4)55", os: "Cisco ASA 9.16(4)55", ver: "9.16.4.55", want: []string{"CVE-2024-20353", "CVE-2025-20333"}},
		{name: "ASA 9.16(4)57, the fix of CVE-2024-20353", os: "Cisco ASA 9.16(4)57", ver: "9.16.4.57", want: []string{"CVE-2025-20333"}},
		{name: "ASA 9.16(4)85, the fix of CVE-2025-20333", os: "Cisco ASA 9.16(4)85", ver: "9.16.4.85"},
		// CVE-2020-3580: a range with no start, up to 9.8.4.34; CVE-2024-20353 lists every 9.8 release (the train had ended).
		{name: "ASA 9.8(4)32", os: "Cisco ASA 9.8(4)32", ver: "9.8.4.32", want: []string{"CVE-2020-3580", "CVE-2024-20353"}},
		{name: "ASA 9.8(4)34", os: "Cisco ASA 9.8(4)34", ver: "9.8.4.34", want: []string{"CVE-2024-20353"}},
		// CVE-2016-6366 and CVE-2016-6367: NVD writes these bounds in Cisco's parenthesis notation ("before 9.1.7\(9\)", "before
		// 8.4\(3\)"), restated as the dotted releases they name (9.1.7.9, 8.4.3) and ordered like every other bound.
		{name: "ASA 9.1(7)4", os: "Cisco ASA 9.1(7)4", ver: "9.1.7.4", want: []string{"CVE-2016-6366", "CVE-2020-3580"}},
		{name: "ASA 9.1(7)9, the fix of CVE-2016-6366", os: "Cisco ASA 9.1(7)9", ver: "9.1.7.9", want: []string{"CVE-2020-3580"}},
		{name: "ASA 9.6(2)", os: "Cisco ASA 9.6(2)", ver: "9.6.2", want: []string{"CVE-2020-3580"}}, // after 9.6.1(11)
		{name: "ASA 8.2(5)59", os: "Cisco ASA 8.2(5)59", ver: "8.2.5.59", want: []string{"CVE-2016-6366", "CVE-2016-6367", "CVE-2020-3580"}},
		{name: "ASA 8.4(3), the fix of CVE-2016-6367", os: "Cisco ASA 8.4(3)", ver: "8.4.3", want: []string{"CVE-2016-6366", "CVE-2020-3580"}},
		// CVE-2024-20399 lists 9.3(10) and not 9.3(14), the release that fixes it; NX-OS never orders.
		{name: "NX-OS 9.3(10)", os: "Cisco NX-OS 9.3(10)", ver: "9.3(10)", want: []string{"CVE-2024-20399"}, alone: []string{"CVE-2024-20399"}},
		{name: "NX-OS 9.3(14)", os: "Cisco NX-OS 9.3(14)", ver: "9.3(14)", alone: []string{"CVE-2024-20399"}},
		{name: "NX-OS 7.0(3)I7(8)", os: "Cisco NX-OS 7.0(3)I7(8)", ver: "7.0(3)I7(8)", want: []string{"CVE-2024-20399"}, alone: []string{"CVE-2024-20399"}},
	} {
		for _, recorded := range []bool{false, true} {
			name := tc.name
			a := snmpDevice("d", tc.os)
			if recorded {
				a.Software, name = []Software{recordedLine(t, tc.os)}, name+", recorded"
				if a.Software[0].Version != tc.ver {
					t.Fatalf("%s: line version %q", name, a.Software[0].Version)
				}
			} else if sws := deviceSoftware(a); strings.HasPrefix(tc.os, "Cisco ASA") && (len(sws) != 1 || sws[0].Version != tc.ver || sws[0].CPE == "") {
				t.Fatalf("%s: rows %+v", name, sws)
			}
			res := MatchAsset(a, vulns, nil, now)
			var got, nc []string
			for _, m := range res.New {
				if m.Basis != BasisVersion {
					t.Errorf("%s: %s basis %s", name, m.CVE, m.Basis)
				}
				got = append(got, m.CVE)
			}
			for _, n := range res.NotComparable {
				nc = append(nc, n.CVE)
			}
			slices.Sort(got)
			want := tc.want
			if !recorded && strings.HasPrefix(tc.os, "Cisco NX-OS") {
				want = nil // the statement alone is never compared: listed only
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: findings %v, want %v", name, got, want)
			}
			if recorded && len(nc) != 0 {
				t.Errorf("%s: a recorded line decides itself, not comparable %v", name, nc)
			} else if !recorded && !slices.Equal(nc, tc.alone) {
				t.Errorf("%s: not comparable %v, want %v", name, nc, tc.alone)
			}
			for _, cve := range got {
				if cve == "CVE-2018-0171" || strings.HasPrefix(tc.os, "Cisco ASA") && cve == "CVE-2024-20399" || strings.HasPrefix(tc.os, "Cisco NX-OS") && cve != "CVE-2024-20399" {
					t.Errorf("%s: %s is another Cisco OS's entry", name, cve)
				}
			}
		}
	}
}

// The hand parser's other shapes (a description it reads, a value Vedette never stores) and the rows of other OSes: no ASA or NX-OS
// statement reads where the device is not one.
func TestNetworkOS_ASAAndNXOSNegative(t *testing.T) {
	t.Parallel()
	for _, os := range []string{
		"Cisco ASA 9.16.4.57",        // already dotted: no device states it so
		"Cisco ASA 9.16(4)57 (ASAv)", // anything after the release
		"Cisco ASA",
		"Cisco Adaptive Security Appliance Version 9.16(4)57", // the description itself, not the parser's value
		"Cisco NX-OS",
		"Cisco NX-OS 10.2(3), RELEASE SOFTWARE",
		"Cisco IOS 15.2(4)M3", // still classic IOS
		"Cisco IOS XR 7.4.1",
		"Cisco Firepower Threat Defense 7.0.1", // FTD is another product with its own numbering
	} {
		a := snmpDevice("d", os)
		os2, _, ok := deviceOS(a)
		if ok && (os2.Display == "Cisco ASA" || os2.Display == "Cisco NX-OS") {
			t.Errorf("%q reads as %s %s", os, os2.Display, os2.Version)
		}
	}
}

// Both readers of network-os.json (findings' rows and core/productid's) read every statement alike: the same row and the same version,
// restated or not, so the line inventory records is the one findings compares.
func TestNetworkOS_BothReadersAgree(t *testing.T) {
	t.Parallel()
	for _, os := range []string{
		"JUNOS 15.1R7.9", "FortiOS 7.0.1", "Cisco IOS XE 17.3.1", "Cisco IOS XR 7.4.1", "Cisco IOS 15.2(4)M3", "RouterOS 7.25.2",
		"Arista EOS 4.28.6.1M", "Cisco ASA 9.16(4)57", "Cisco ASA 9.12(2)", "Cisco NX-OS 9.3(10)", "Cisco NX-OS 7.0(8)N1(1)",
		"Cisco ASA 9.16.4.57", "Linux 5.10",
	} {
		st, okP := productid.ReadStatement(os)
		var row osRow
		var ver string
		okF := false
		for _, d := range osRows {
			if v, read := d.version(os); read {
				row, ver, okF = d, v, true
				break
			}
		}
		if okP != okF || okP && (st.Version != ver || st.Product.Display != row.Display || !strings.EqualFold(st.Product.Vendor, row.Vendor)) {
			t.Errorf("%q: productid %v %q %q, findings %v %q %q", os, okP, st.Product.Display, st.Version, okF, row.Display, ver)
		}
	}
}

// Under cisco-asa an exact NVD release of plain numbers is that release alone: "9.16.4" is ASA 9.16(4), not its interim build
// 9.16.4.85, so the generic No stands. Under dotted (IOS XE) the same row stays a train its rebuilds may belong to, and a bound in
// Cisco's parenthesis notation that reaches it unrestated ("9.1.7(9)") is still read by its train under both.
func TestNetworkOS_ASAExactReleaseIsNoTrain(t *testing.T) {
	t.Parallel()
	row := VersionRange{StartIncl: "9.16.4", EndIncl: "9.16.4"}
	for _, c := range []struct {
		r      VersionRange
		t      Tri
		ver    string
		padded bool
		want   Tri
	}{
		{row, No, "9.16.4.85", true, No},
		{row, No, "9.16.4.85", false, Unknown},
		{row, No, "9.16.5", true, No},
		{VersionRange{StartIncl: "9.1.7(9)", EndIncl: "9.1.7(9)"}, No, "9.1.7.4", true, Unknown},
		{VersionRange{StartIncl: "17.5.1", EndIncl: "17.5.1"}, No, "17.5.1c", false, Unknown},
	} {
		if got := dottedDecide(c.t, c.r, true, c.ver, c.padded); got != c.want {
			t.Errorf("%s against exact %s (padded %v): %v, want %v", c.ver, c.r.StartIncl, c.padded, got, c.want)
		}
	}
}

// Only a cisco-asa row's bounds are restated, and the entry the caller holds is never changed: classic IOS keeps NVD's text.
func TestNetworkOS_ASABoundsOnlyForASA(t *testing.T) {
	t.Parallel()
	vulns := loadGolden(t, "testdata/kev-nvd-os-rows.json")
	vulns = append(vulns, Vuln{CVE: "CVE-0000-0001", Affected: []Affected{{CPE: "cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "15.0", EndExcl: `15.2\(4\)m3`}}}})
	got := withASABounds(vulns)
	for i, v := range got {
		for j, af := range v.Affected {
			orig := vulns[i].Affected[j].Range
			asa := strings.Contains(af.CPE, ":adaptive_security_appliance_software:")
			if !asa && af.Range != orig {
				t.Errorf("%s %s: %+v became %+v", v.CVE, af.CPE, orig, af.Range)
			}
			if asa && strings.Contains(af.Range.StartIncl+af.Range.StartExcl+af.Range.EndIncl+af.Range.EndExcl, "(") {
				t.Errorf("%s: bound left unrestated %+v", v.CVE, af.Range)
			}
			if strings.Contains(orig.EndExcl+orig.EndIncl, "(") != (af.Range != orig) && asa {
				t.Errorf("%s: only a parenthesis bound changes: %+v -> %+v", v.CVE, orig, af.Range)
			}
		}
	}
	if vulns[3].CVE != "CVE-2016-6366" || vulns[4].CVE != "CVE-2016-6367" {
		t.Fatalf("fixture order: %s %s", vulns[3].CVE, vulns[4].CVE)
	}
	if !strings.Contains(vulns[3].Affected[2].Range.EndExcl, `\(`) || !strings.Contains(vulns[4].Affected[0].Range.EndExcl, `\(`) {
		t.Error("the caller's entries must stay as given")
	}
	// a finding opened on 9.1(7)4 is proved gone once the device states 9.1(7)9, the fix (the same bounds as the match read)
	a := snmpDevice("d", "Cisco ASA 9.1(7)9")
	res := MatchAsset(a, vulns, map[string]bool{"CVE-2016-6366": true}, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if !slices.ContainsFunc(res.NotAffected, func(m Match) bool { return m.CVE == "CVE-2016-6366" }) {
		t.Errorf("CVE-2016-6366 on 9.1(7)9 is not proved gone: %+v", res.NotAffected)
	}
}
