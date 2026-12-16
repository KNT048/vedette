package findings

import (
	"strings"
	"testing"
)

// The Juniper EX4200 switch .47 states "JUNOS 15.1R7.9" only over LLDP (no SNMP read of it), and a scan saw its
// OpenSSH. An LLDP announcement is never evidence of the system a scan-seen service runs on, on any card: a device whose own frames
// say nothing would take a single forged frame for its OS (review r1 #3 of #800). Only the switch's SNMP answer (or a person) names
// Junos in the question about the Alpine-only CVE-2026-123158. Either way the hand list rules nothing out: the CVE is asked, an open
// finding is not closed and the CVE page keeps the device.
func TestPlatform_LLDPJunosOnAJuniperCard(t *testing.T) {
	t.Parallel()
	const lldp = "JUNOS 15.1R7.9"
	for _, tc := range []struct {
		name, stated, snmp, agent, mac string
		out                            bool
	}{
		{"LLDP Junos, Juniper card (the switch .47)", lldp, "", "", "3c:8a:b0:9c:85:ff", false},
		{"SNMP Junos (the switch .47 read over SNMP)", "", lldp, "", "3c:8a:b0:9c:85:ff", true},
		{"LLDP Junos, another maker's card (a forged frame with an Alpine box's MAC)", lldp, "", "", "00:0c:29:12:34:56", false},
		{"LLDP Junos, Juniper Systems (another company)", lldp, "", "", "0c:05:35:00:00:01", false},
		{"LLDP Junos, no MAC at an address", lldp, "", "", "", false},
		{"LLDP Junos on a Juniper card, but SNMP answers Linux", lldp, "Linux 6.1.0", "", "3c:8a:b0:9c:85:ff", false},
		{"LLDP Junos OS Evolved on a Juniper card", "JUNOS 21.4R1.12-EVO", "", "", "3c:8a:b0:9c:85:ff", false},
		{"LLDP Junos on a Juniper card, an agent reports Alpine", lldp, "", "Alpine Linux v3.23", "3c:8a:b0:9c:85:ff", false},
	} {
		a := Asset{ID: "sw", Name: "10.142.0.47", OS: "Juniper EX2200 switch (JUNOS 12)", StatedOS: said(tc.stated), SNMPOS: tc.snmp, AgentOS: tc.agent, MAC: tc.mac,
			Software: []Software{sshRow("7.5", "", "nmap")}}
		res := MatchAsset(a, []Vuln{sshhole()}, map[string]bool{"CVE-2026-123158": true}, t0)
		if len(res.NotAffected)+len(res.OtherPlatform) != 0 {
			t.Errorf("%s: not affected %+v, other %+v; want nothing ruled out", tc.name, res.NotAffected, res.OtherPlatform)
		}
		if got := len(res.Asked) == 1 && strings.Contains(res.Asked[0].AskedWhy(), "JUNOS 15.1R7.9"); got != tc.out {
			t.Errorf("%s: question names Junos %v, want %v (%+v)", tc.name, got, tc.out, res.Asked)
		}
		if PlatformRuledOut(a, "CVE-2026-123158", "OpenBSD", "OpenSSH", alpineSSH(), t0) {
			t.Errorf("%s: CVE page ruled out on the platform list's word", tc.name)
		}
	}
}
