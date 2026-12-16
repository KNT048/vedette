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
	sw := Asset{ID: "a-ex", Name: "ex4200", OS: "JUNOS 15.1R7.9", SNMPOS: "JUNOS 15.1R7.9", StatedOS: said("JUNOS 15.1R7.9"), MAC: "3c:8a:b0:9c:85:ff", Software: []Software{row}}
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
	row.Platform = PlatformSaid{Not: other.Platform.Not, By: "op@acme.example", On: "10 Dec 2026"}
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

// An LLDP statement is no evidence of the system (any host can send one); the device's SNMP answer is. Banner text is never trusted: it
// chooses nothing.
func TestPlatformAnswers_OnlyTrustedEvidenceChooses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		a        Asset
		row      Software
		evidence string
	}{
		{"LLDP from a Juniper card: no evidence of the system", Asset{ID: "a", Name: "ex", StatedOS: said("JUNOS 15.1R7.9"), MAC: "3c:8a:b0:9c:85:ff"}, sshRow("6.9", "", "nmap"), ""},
		{"SNMP Junos", Asset{ID: "a", Name: "ex", SNMPOS: "JUNOS 15.1R7.9"}, sshRow("6.9", "", "nmap"), "The device states JUNOS 15.1R7.9 over SNMP."},
		{"LLDP from another card", Asset{ID: "a", Name: "ex", StatedOS: said("JUNOS 15.1R7.9"), MAC: "00:11:22:33:44:55"}, sshRow("6.9", "", "nmap"), ""},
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

// A person's "Another system" never settles a CVE on a device whose own OS (a person's OS, its agent's report, its SNMP answer) states a
// system the CVE affects: the answer is set aside, the CVE is decided or asked as without it, and the note says why.
func TestPlatformAnswers_TheDevicesOwnOSOverridesAnotherSystem(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		a    Asset
	}{
		{"a person's OS", Asset{ID: "a", Name: "host", ManualOS: "Alpine Linux 3.21"}},
		{"the agent's OS", Asset{ID: "a", Name: "host", AgentOS: "Alpine Linux v3.21"}},
		{"the SNMP answer", Asset{ID: "a", Name: "host", SNMPOS: "Alpine Linux 3.21"}},
	} {
		row := sshRow("9.6p1", "", "nmap")
		a := tc.a
		a.Software = []Software{row}
		before := MatchAsset(a, []Vuln{sshhole()}, map[string]bool{"CVE-2026-123158": true}, t0)
		row.Platform = PlatformSaid{Not: []string{"alpine"}, By: "op@acme.example"}
		a.Software = []Software{row}
		after := MatchAsset(a, []Vuln{sshhole()}, map[string]bool{"CVE-2026-123158": true}, t0)
		if len(after.New)+len(after.Existing) != len(before.New)+len(before.Existing) || len(after.Unchecked) != len(before.Unchecked) || len(after.Unchecked)+len(after.New)+len(after.Existing) == 0 {
			t.Errorf("%s: before %+v, after %+v: the answer must change nothing", tc.name, before, after)
			continue
		}
		notes := ""
		for _, m := range slices.Concat(after.Asked, after.New, after.Existing) {
			notes += m.Evidence.Summary
		}
		if !strings.Contains(notes, "op@acme.example said this software runs on another system than Alpine Linux, but the device now states Alpine Linux") {
			t.Errorf("%s: the note does not say the answer was set aside: %q", tc.name, notes)
		}
	}
	// NVD's rows pinned to Linux, an agent that reports Ubuntu: a "not linux" on the line changes nothing either
	row := Software{ID: "c", Display: "Acme Agent", Vendor: "Acme", Product: "Agent", Version: "5.1", Source: "agent", KevKeys: []string{"acme|agent"},
		CPE: "cpe:2.3:a:acme:agent:5.1:*:*:*:*:*:*:*"}
	v := Vuln{CVE: "CVE-2099-0200", Vendor: "Acme", Product: "Agent", Affected: []Affected{
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:linux:*:*", Range: VersionRange{EndExcl: "6.0"}}}}
	row.Platform = PlatformSaid{Not: []string{"linux"}}
	if res := MatchAsset(Asset{ID: "a", Name: "srv", AgentOS: "Ubuntu 24.04.3 LTS", Software: []Software{row}}, []Vuln{v}, nil, t0); len(res.New) != 1 {
		t.Errorf("the agent reports Ubuntu, a 'not linux' answer hid the finding: %+v", res)
	}
	// a scanned line on a device whose person's OS is Linux: the answer is set aside and the question asked again, saying why
	row.Source, row.Platform = "nmap", PlatformSaid{Not: []string{"linux"}, By: "op@acme.example"}
	res := MatchAsset(Asset{ID: "a", Name: "srv", ManualOS: "Ubuntu 24.04", Software: []Software{row}}, []Vuln{v}, nil, t0)
	if len(res.Unchecked) != 1 || len(res.Unchecked[0].answers) == 0 {
		t.Fatalf("result %+v", res)
	}
	if as := res.Unchecked[0].answers; !strings.HasPrefix(as[len(as)-1].Says, "Asked again: op@acme.example said") {
		t.Errorf("another system %+v", as[len(as)-1])
	}
}

// The scope keeps rows whose range Vedette cannot compare with the version (only a row that leaves the version out narrows it), and
// "every system" reads the same rows: Windows and macOS rows that end below the version do not make Linux's CVE every system's.
func TestPlatformAnswers_ScopeAndEverySystemReadTheRowsThatHoldTheVersion(t *testing.T) {
	t.Parallel()
	row := Software{ID: "c", Display: "Acme Agent", Vendor: "Acme", Product: "Agent", Version: "5.1", Source: "nmap", KevKeys: []string{"acme|agent"},
		CPE: "cpe:2.3:a:acme:agent:5.1:*:*:*:*:*:*:*"}
	a := Asset{ID: "a", Name: "srv", Software: []Software{row}}
	for _, end := range []string{"2024-r3", "abc", "1.0-beta"} {
		v := Vuln{CVE: "CVE-2099-0400", Vendor: "Acme", Product: "Agent", Affected: []Affected{
			{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:linux:*:*", Range: VersionRange{EndExcl: "6.0"}},
			{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:windows:*:*", Range: VersionRange{EndExcl: end}},
		}}
		scope, _ := nvdPlatformScope(swInfoOn(row, a), v, keyIDs(v))
		t2, _ := evalAffected(stripPins(rowCPE(t, v.Affected[1].CPE)), v.Affected[1].Range, "5.1", CPE{}, false)
		want := []string{"linux", "windows"} // a row that does not rule the version out narrows nothing
		if t2 == No {
			want = []string{"linux"}
		}
		if !slices.Equal(scope, want) {
			t.Errorf("end %q (Windows' row says %v): scope %v, want %v", end, t2, scope, want)
		}
	}
	v := Vuln{CVE: "CVE-2099-0300", Vendor: "Acme", Product: "Agent", Affected: []Affected{
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:windows:*:*", Range: VersionRange{EndExcl: "1.0"}},
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:macos:*:*", Range: VersionRange{EndExcl: "1.0"}},
		{CPE: "cpe:2.3:a:acme:agent:*:*:*:*:*:linux:*:*", Range: VersionRange{EndExcl: "6.0"}},
	}}
	if res := MatchAsset(a, []Vuln{v}, nil, t0); len(res.New) != 0 || len(res.Unchecked) != 1 || res.Unchecked[0].Attribute != AttrPlatform {
		t.Fatalf("only Linux's rows hold 5.1: %+v, want the platform question", res)
	}
}

// A platform question answered by the generic "not affected" (POST /findings/questions/{id}/answer) keeps its version: a new version is
// asked again, as before. A hand list naming every system limits nothing.
func TestPlatformAnswers_GenericAnswerAndEveryFamilyList(t *testing.T) {
	t.Parallel()
	res := MatchAsset(Asset{ID: "a", Name: "gw", Software: []Software{sshRow("6.9", "", "nmap")}}, []Vuln{sshhole()}, nil, t0)
	qs := questionsOfMatch(res)
	if len(qs) != 1 || qs[0].Kind != QuestionPlatform || qs[0].Detail.Version != "6.9" {
		t.Fatalf("questions %+v", qs)
	}
	q := qs[0]
	q.Answer, q.AnsweredAt = AnswerNotAffected, t0
	if _, ok := answeredFor([]Question{q}, q.SoftwareID, q.CVE, "9.9p1"); ok {
		t.Error("a generic answer about 6.9 holds for 9.9p1")
	}
	if !everyFamily([]string{"windows", "macos", "linux"}) || everyFamily([]string{"windows", "macos", "alpine"}) {
		t.Error("every family")
	}
}

// An answer whose match rests on the product name alone opens no finding (name-only and old CVEs need version evidence): its outcome
// says so, never "affected".
func TestPlatformAnswers_ANameOnlyMatchIsNoFinding(t *testing.T) {
	t.Parallel()
	v := sshhole()
	v.Affected, v.Distro = nil, nil
	res := MatchAsset(Asset{ID: "a", Name: "gw", Software: []Software{sshRow("9.6p1", "", "nmap")}}, []Vuln{v}, nil, t0)
	if len(res.Unchecked) != 1 {
		t.Fatalf("result %+v", res)
	}
	for _, a := range res.Unchecked[0].answers {
		if a.Outcome == AnswerOutcomeAffected {
			t.Errorf("answer %+v says affected on the product name alone", a)
		}
	}
}

func rowCPE(t *testing.T, s string) CPE {
	t.Helper()
	c, err := Affected{CPE: s}.cpe()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
