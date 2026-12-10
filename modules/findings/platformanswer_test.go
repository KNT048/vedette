package findings

import (
	"slices"
	"strings"
	"testing"
)

// One vocabulary of systems with parents: a build says its parent (Alpine is Linux), its parent says no build, and Junos is no BSD.
func TestPlatformWords_ParentsAndFamilies(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id, scope string
		within    bool
	}{
		{"alpine", "alpine", true}, {"alpine", "linux", true}, {"linux", "alpine", false}, {"junos", "bsd", false},
		{"ubuntu", "debian", false}, {debRPM, "linux", true}, {"windows", "linux", false},
	} {
		if got := platformWithin(tc.id, tc.scope); got != tc.within {
			t.Errorf("%s within %s: %v", tc.id, tc.scope, got)
		}
	}
	if got := specific([]string{"ubuntu", "linux"}); !slices.Equal(got, []string{"ubuntu"}) {
		t.Errorf("Ubuntu Linux says %v", got)
	}
	for os, fam := range map[string]string{"Arch Linux 2026.11": "linux", "Alpine Linux 3.23": "linux", "Ubuntu 26.04": "linux", "Android 14": "android",
		"Microsoft Windows 11 Pro": "windows", "JUNOS 15.1R7.9": "", "FreeBSD 14.1": "", "Cisco IOS XE 17.9": ""} {
		if got := familyOf(os); got != fam {
			t.Errorf("familyOf(%q) = %q, want %q", os, got, fam)
		}
	}
	if osFamilies["mac_os_x"] != "macos" || osFamilies["iphone_os"] != "ios" || osFamilies["wordpress"] != "" {
		t.Errorf("target_sw families %v", osFamilies)
	}
}

// The real case: a Juniper EX switch that states JUNOS 15.1R7.9 to Vedette's SNMP read, OpenSSH 6.9 seen by a network scan on port 22,
// CVE-2026-123158 limited to Alpine's build by the hand list. The question offers the Alpine branches and "Another system", each with
// what it decides; "Another system" is chosen with the switch's own statement. Answered (the line's correction, never the device's OS),
// the CVE is settled: no finding, no question, no proof. The device's OS is never an answer.
func TestPlatformAnswers_TheJunosSwitch(t *testing.T) {
	t.Parallel()
	row := sshRow("6.9", "", "nmap")
	row.Ports = []int{22}
	sw := Asset{ID: "a-ex", Name: "ex4200", OS: "JUNOS 15.1R7.9", SNMPOS: "JUNOS 15.1R7.9", StatedOS: "JUNOS 15.1R7.9", MAC: "3c:8a:b0:9c:85:ff", Software: []Software{row}}
	res := MatchAsset(sw, []Vuln{sshhole()}, map[string]bool{"CVE-2026-123158": true}, t0)
	if len(res.Asked) != 1 || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != UncheckedPlatformUnknown || len(res.New)+len(res.Existing) != 0 {
		t.Fatalf("result %+v", res)
	}
	answers := res.Unchecked[0].answers
	if len(answers) != 10 {
		t.Fatalf("%d answers %+v, want nine Alpine branches and another system", len(answers), answers)
	}
	for _, a := range answers[:9] {
		// 6.9 is older than every release Alpine fixed it in: on Alpine it is a finding, whatever the branch
		if a.Platform == nil || a.Platform.Is != a.Label || a.Outcome != AnswerOutcomeAffected || a.Chosen {
			t.Errorf("answer %+v", a)
		}
	}
	other := answers[9]
	if other.Label != "Another system" || other.Platform == nil || !slices.Equal(other.Platform.Not, []string{"alpine"}) || other.Outcome != AnswerOutcomeNotAffected ||
		!other.Chosen || other.Evidence != "The device states JUNOS 15.1R7.9 over SNMP." || !strings.Contains(other.Says, "affects only Alpine Linux") {
		t.Fatalf("another system %+v", other)
	}
	// the stored question carries them
	if qs := questionsOfMatch(res); len(qs) != 1 || qs[0].Kind != QuestionPlatform {
		t.Fatalf("questions %+v", qs)
	}
	row.Platform = PlatformSaid{Not: other.Platform.Not, By: "op@acme.example", At: t0}
	sw.Software = []Software{row}
	res = MatchAsset(sw, []Vuln{sshhole()}, map[string]bool{"CVE-2026-123158": true}, t0)
	if len(res.Asked)+len(res.Unchecked)+len(res.New)+len(res.Existing)+len(res.NotAffected)+len(res.OtherPlatform) != 0 {
		t.Fatalf("after another system: %+v, want settled with nothing open, asked or proved", res)
	}
	// an Alpine answer leads to the finding the outcome said, and makes the device one whose Alpine data the feeds fetch
	row.Platform = PlatformSaid{Is: "Alpine Linux 3.23"}
	sw.Software = []Software{row}
	if !StatesAlpine(sw) {
		t.Error("a line a person said runs on Alpine does not fetch Alpine's data")
	}
	if res = MatchAsset(sw, []Vuln{sshhole()}, nil, t0); len(res.New) != 1 {
		t.Fatalf("after Alpine Linux 3.23: %+v, want the finding", res)
	}
}

// A LLDP statement counts only from a Juniper network card; without SNMP the evidence says so. Banner text is never trusted: it chooses
// nothing.
func TestPlatformAnswers_OnlyTrustedEvidenceChooses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		a        Asset
		row      Software
		evidence string
	}{
		{"LLDP from a Juniper card", Asset{ID: "a", Name: "ex", StatedOS: "JUNOS 15.1R7.9", MAC: "3c:8a:b0:9c:85:ff"}, sshRow("6.9", "", "nmap"),
			"The device states JUNOS 15.1R7.9 over LLDP, from a Juniper network card."},
		{"LLDP from another card", Asset{ID: "a", Name: "ex", StatedOS: "JUNOS 15.1R7.9", MAC: "00:11:22:33:44:55"}, sshRow("6.9", "", "nmap"), ""},
		{"a banner naming Ubuntu", Asset{ID: "a", Name: "gw"}, sshRow("9.6p1 Ubuntu 3ubuntu13.20", "Ubuntu Linux; protocol 2.0", "nmap"), ""},
		{"an agent's Ubuntu", Asset{ID: "a", Name: "pc", AgentOS: "Ubuntu 24.04.3 LTS"}, sshRow("9.6p1", "", "agent"), "Its agent reports Ubuntu 24.04.3 LTS."},
	} {
		tc.a.Software = []Software{tc.row}
		res := MatchAsset(tc.a, []Vuln{sshhole()}, nil, t0)
		if len(res.Unchecked) != 1 {
			t.Errorf("%s: %+v, want the question", tc.name, res)
			continue
		}
		as := res.Unchecked[0].answers
		other := as[len(as)-1]
		if other.Chosen != (tc.evidence != "") || other.Evidence != tc.evidence || slices.ContainsFunc(as[:len(as)-1], func(a UncheckedAnswer) bool { return a.Chosen }) {
			t.Errorf("%s: another system %+v", tc.name, other)
		}
	}
}

// A line with no version and a CVE the hand list limits: the platform is asked first, since "Another system" settles it in one click;
// on Alpine the version is asked next.
func TestPlatformAnswers_PlatformBeforeVersion(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "a", Name: "gw", Software: []Software{sshRow("", "", "nmap")}}
	res := MatchAsset(a, []Vuln{sshhole()}, nil, t0)
	if len(res.NeedVersion) != 0 || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != UncheckedPlatformUnknown {
		t.Fatalf("result %+v, want the platform question, not the version", res)
	}
	as := res.Unchecked[0].answers
	if other := as[len(as)-1]; other.Outcome != AnswerOutcomeNotAffected {
		t.Errorf("another system %+v", other)
	}
	if as[0].Outcome != AnswerOutcomeVersion && as[0].Outcome != AnswerOutcomePackage {
		t.Errorf("an Alpine branch %+v: the version or the package release comes next", as[0])
	}
}

// A CVE NVD's rows limit to Windows (target_sw), on a line nothing names the system of: the not_comparable question of the platform
// offers Windows (affected) and another system (not affected). The person's answer decides; rows naming Windows, macOS and Linux between
// them are every system, and nothing is asked.
func TestPlatformAnswers_NVDRowsLimitedToSomeSystems(t *testing.T) {
	t.Parallel()
	row := Software{ID: "c", Display: "Acme Agent", Vendor: "Acme", Product: "Agent", Version: "5.1", Source: "nmap", KevKeys: []string{"acme|agent"},
		CPE: "cpe:2.3:a:acme:agent:5.1:*:*:*:*:*:*:*"}
	win := func(pins ...string) Vuln {
		v := Vuln{CVE: "CVE-2099-0100", Vendor: "Acme", Product: "Agent"}
		for _, p := range pins {
			v.Affected = append(v.Affected, Affected{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:" + p + ":*:*", Range: VersionRange{EndExcl: "6.0"}})
		}
		return v
	}
	a := Asset{ID: "a", Name: "srv", Software: []Software{row}}
	res := MatchAsset(a, []Vuln{win("windows")}, nil, t0)
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != UncheckedNotComparable || len(res.New) != 0 {
		t.Fatalf("result %+v", res)
	}
	d := newDevMatch(a, []Vuln{win("windows")}, t0)
	d.explainUnchecked(res.Unchecked, []Vuln{win("windows")})
	u := res.Unchecked[0]
	if u.Attribute != AttrPlatform || len(u.answers) != 2 || u.answers[0].Label != "Windows" || u.answers[0].Outcome != AnswerOutcomeAffected ||
		u.answers[1].Label != "Another system" || u.answers[1].Outcome != AnswerOutcomeNotAffected || !slices.Equal(u.answers[1].Platform.Not, []string{"windows"}) {
		t.Fatalf("question %+v answers %+v", u, u.answers)
	}
	said := row
	said.Platform = PlatformSaid{Not: []string{"windows"}}
	if res := MatchAsset(Asset{ID: "a", Name: "srv", Software: []Software{said}}, []Vuln{win("windows")}, nil, t0); len(res.Unchecked)+len(res.New)+len(res.NotAffected) != 0 {
		t.Fatalf("after another system: %+v", res)
	}
	said.Platform = PlatformSaid{Is: "Windows"}
	if res := MatchAsset(Asset{ID: "a", Name: "srv", Software: []Software{said}}, []Vuln{win("windows")}, nil, t0); len(res.New) != 1 {
		t.Fatalf("after Windows: %+v, want the finding", res)
	}
	if res := MatchAsset(a, []Vuln{win("windows", "macos", "linux")}, nil, t0); len(res.New) != 1 || len(res.Unchecked) != 0 {
		t.Fatalf("every system: %+v, want the finding the version decides", res)
	}
}

// The CVE's systems move past what a person said (a list that adds a system, a feed that pins another): the question comes back, and
// its "Another system" says why it is asked again.
func TestPlatformAnswers_AskedAgainWhenTheScopeGrows(t *testing.T) {
	t.Parallel()
	row := Software{ID: "c", Display: "Acme Agent", Vendor: "Acme", Product: "Agent", Version: "5.1", Source: "nmap", KevKeys: []string{"acme|agent"},
		CPE: "cpe:2.3:a:acme:agent:5.1:*:*:*:*:*:*:*", Platform: PlatformSaid{Not: []string{"windows"}, By: "op@acme.example"}}
	v := Vuln{CVE: "CVE-2099-0101", Vendor: "Acme", Product: "Agent", Affected: []Affected{
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:windows:*:*", Range: VersionRange{EndExcl: "6.0"}},
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:android:*:*", Range: VersionRange{EndExcl: "6.0"}},
	}}
	a := Asset{ID: "a", Name: "srv", Software: []Software{row}}
	res := MatchAsset(a, []Vuln{v}, nil, t0)
	if len(res.Unchecked) != 1 {
		t.Fatalf("result %+v, want the question again", res)
	}
	as := res.Unchecked[0].answers
	other := as[len(as)-1]
	if !strings.HasPrefix(other.Says, "Asked again: op@acme.example said it runs on none of Windows, and CVE-2099-0101 now also affects Android.") ||
		!slices.Equal(other.Platform.Not, []string{"android", "windows"}) {
		t.Fatalf("another system %+v", other)
	}
}
