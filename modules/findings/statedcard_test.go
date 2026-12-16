package findings

import (
	"slices"
	"testing"
	"time"
)

// Cards IEEE assigned to the vendors of network-os.json rows with card_ouis (content/oui).
const (
	routerboardCard = "48:a9:8a:12:34:56" // Routerboard.com (MikroTik)
	ciscoCard       = "00:00:0c:12:34:56" // Cisco Systems, Inc
	aristaCard      = "00:1c:73:12:34:56" // Arista Networks
)

// A device's own announcement of its OS (LLDP, CDP, MNDP: StatedOS) counts for a row with card_ouis only on the card a sighting
// confirmed at its address (Asset.MAC) when that row's vendor made it; no confirmed card never counts, and the SNMP answer wins.
func TestStatedCard_TheAnnouncementCountsOnlyOnItsVendorsConfirmedCard(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, stated, mac, snmp string
		want                    string // the version of the OS row, "" for none
	}{
		{"RouterOS on a Routerboard card", "RouterOS 7.25.2", routerboardCard, "", "7.25.2"},
		{"RouterOS, no card confirmed at an address", "RouterOS 7.25.2", "", "", ""},
		{"RouterOS on another maker's card", "RouterOS 7.25.2", ciscoCard, "", ""},
		{"RouterOS on a private MAC", "RouterOS 7.25.2", "4a:a9:8a:12:34:56", "", ""},
		{"RouterOS, SNMP states another release", "RouterOS 7.25.2", routerboardCard, "RouterOS 7.20.1", "7.20.1"},
		{"IOS XE on a Cisco card", "Cisco IOS XE 17.3.1", ciscoCard, "", "17.3.1"},
		{"IOS XR on a Cisco card", "Cisco IOS XR 6.6.3", ciscoCard, "", "6.6.3"},
		{"IOS XR on a Routerboard card", "Cisco IOS XR 6.6.3", routerboardCard, "", ""},
		{"Arista EOS on an Arista card", "Arista EOS 4.28.6.1M", aristaCard, "", "4.28.6.1M"},
		{"FortiOS has no card: SNMP only", "FortiOS 7.0.1", "00:09:0f:aa:bb:cc", "", ""},
	} {
		a := Asset{ID: "d", StatedOS: tc.stated, MAC: tc.mac, SNMPOS: tc.snmp}
		got := ""
		for _, s := range deviceSoftware(a) {
			if s.ID == osSoftwareID("d") {
				got = s.Version
			}
		}
		if got != tc.want {
			t.Errorf("%s: OS row version %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The rows added for a device's own announcements match their exploited CVEs by the version the sensor records, over the
// announcement on the vendor's card and over SNMP alike (the real NVD rows of CVE-2020-3118 and CVE-2026-7473).
func TestStatedCard_NewRowsGetTheirExploitedCVEsByVersion(t *testing.T) {
	t.Parallel()
	vulns := loadGolden(t, "testdata/kev-nvd-stated-os.json")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		os, card, display, ver string
		want                   []string
	}{
		{"Cisco IOS XR 6.6.3", ciscoCard, "Cisco IOS XR", "6.6.3", []string{"CVE-2020-3118"}}, // 6.6.0 up to before 6.6.12
		{"Cisco IOS XR 7.0.1", ciscoCard, "Cisco IOS XR", "7.0.1", []string{"CVE-2020-3118"}}, // 7.0.0 up to before 7.0.2
		{"Cisco IOS XR 7.0.2", ciscoCard, "Cisco IOS XR", "7.0.2", nil},
		{"Cisco IOS XR 7.3.2", ciscoCard, "Cisco IOS XR", "7.3.2", nil},
		{"Arista EOS 4.28.6.1M", aristaCard, "Arista EOS", "4.28.6.1M", []string{"CVE-2026-7473"}}, // NVD: every release
		{"Arista EOS 4.33.0F", aristaCard, "Arista EOS", "4.33.0F", []string{"CVE-2026-7473"}},
	} {
		for _, a := range []Asset{{ID: "d", Name: "d", StatedOS: tc.os, MAC: tc.card}, snmpDevice("d", tc.os)} {
			sws := deviceSoftware(a)
			if len(sws) != 1 || sws[0].Display != tc.display || sws[0].Version != tc.ver {
				t.Fatalf("%s (snmp %q): rows %+v", tc.os, a.SNMPOS, sws)
			}
			res := MatchAsset(a, vulns, nil, now)
			var got []string
			for _, m := range res.New {
				if m.Basis != BasisVersion || m.SoftwareID != osSoftwareID("d") {
					t.Errorf("%s: %s basis %s on %s", tc.os, m.CVE, m.Basis, m.SoftwareID)
				}
				got = append(got, m.CVE)
			}
			if !slices.Equal(got, tc.want) || len(res.NeedVersion) != 0 || len(res.NotComparable) != 0 {
				t.Errorf("%s (snmp %q): findings %v, want %v; need %+v; not comparable %+v", tc.os, a.SNMPOS, got, tc.want, res.NeedVersion, res.NotComparable)
			}
		}
	}
}

// Matching an announcement and ruling other systems out are two rules (closed_platform): a RouterOS, IOS XR or Arista EOS device that
// announces its OS on its own card gets that OS compared, but its scan-seen OpenSSH is still asked about the Alpine-only CVE, since
// those systems can host a container behind their address. Only Junos rules it out.
func TestStatedCard_OnlyAClosedPlatformRulesOtherSystemsOut(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		a        Asset
		stated   string // networkStated
		evidence string // the "another system" answer's evidence
	}{
		{"Junos on a Juniper card", Asset{ID: "a", Name: "ex", StatedOS: "JUNOS 15.1R7.9", MAC: juniperCardID}, "JUNOS 15.1R7.9",
			"The device announces JUNOS 15.1R7.9 itself on the network (LLDP, CDP or MNDP), from a Juniper network card."},
		{"Junos, no card confirmed at an address", Asset{ID: "a", Name: "ex", StatedOS: "JUNOS 15.1R7.9"}, "", ""},
		{"Junos over SNMP", Asset{ID: "a", Name: "ex", SNMPOS: "JUNOS 15.1R7.9"}, "JUNOS 15.1R7.9", "The device states JUNOS 15.1R7.9 over SNMP."},
		{"RouterOS on a Routerboard card", Asset{ID: "a", Name: "mt", StatedOS: "RouterOS 7.25.2", MAC: routerboardCard}, "", ""},
		{"IOS XR on a Cisco card", Asset{ID: "a", Name: "xr", StatedOS: "Cisco IOS XR 7.3.2", MAC: ciscoCard}, "", ""},
		{"Arista EOS on an Arista card", Asset{ID: "a", Name: "eos", StatedOS: "Arista EOS 4.28.6.1M", MAC: aristaCard}, "", ""},
	} {
		if got := networkStated(tc.a); got != tc.stated {
			t.Errorf("%s: networkStated %q, want %q", tc.name, got, tc.stated)
		}
		tc.a.Software = []Software{sshRow("6.9", "", "nmap")}
		res := MatchAsset(tc.a, []Vuln{sshhole()}, nil, t0)
		if len(res.Unchecked) != 1 {
			t.Errorf("%s: %+v, want the question", tc.name, res)
			continue
		}
		as := res.Unchecked[0].answers
		if other := as[len(as)-1]; other.Chosen != (tc.evidence != "") || other.Evidence != tc.evidence {
			t.Errorf("%s: another system %+v", tc.name, other)
		}
	}
}
