package cvereadings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func file(readings string) []byte {
	return []byte(`{"schema":"vedette.cve-readings.v1","version":"2026.12.30.1","notice":"n","readings":` + readings + `}`)
}

const one = `{"cve":"CVE-2026-29971","model":"small-model","day":"2026-12-30","affected":[{"vendor":"webfilesys","product":"WebFileSys","versions":[{"version":"0","lessThan":"2.32.0"}]}]}`

func TestParse(t *testing.T) {
	f, left, err := Parse(file("[" + one + "]"))
	if err != nil || left != 0 || len(f.Readings) != 1 || f.Readings[0].Affected[0].Versions[0].LessThan != "2.32.0" {
		t.Fatal(f, left, err)
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if g, left, err := Parse(b); err != nil || left != 0 || len(g.Readings) != 1 {
		t.Fatal(g, left, err)
	}
	for name, bad := range map[string]string{
		"not JSON":      "{",
		"two values":    string(file("[]")) + "{}",
		"other schema":  strings.Replace(string(file("[]")), "readings.v1", "readings.v9", 1),
		"no version":    strings.Replace(string(file("[]")), "2026.12.30.1", "latest", 1),
		"no list":       `{"schema":"vedette.cve-readings.v1","version":"2026.12.30.1"}`,
		"ledger no sum": strings.Replace(string(file("[]")), `"notice":"n"`, `"ledger":"x"`, 1),
	} {
		if _, _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A file of a later feed run may state what this box does not know: only the readings that do not read are left out.
func TestParse_LeavesOutWhatDoesNotRead(t *testing.T) {
	later := strings.Replace(one, `"lessThan":"2.32.0"`, `"lessThan":"2.32.0","note":"new"`, 1)
	noEnd := strings.Replace(strings.Replace(one, "29971", "29972", 1), `,"lessThan":"2.32.0"`, "", 1) // "0" alone states no version
	last := strings.Replace(one, "29971", "129971", 1)
	page := strings.Replace(strings.Replace(one, "29971", "129972", 1), `"affected":[`, `"page":"https://xenbits.xen.org/xsa/advisory-479.html","affected":[`, 1)
	noPage := strings.Replace(strings.Replace(one, "29971", "129973", 1), `"affected":[`, `"page":"http://xenbits.xen.org/","affected":[`, 1)
	f, left, err := Parse(file("[" + strings.Join([]string{later, noEnd, one, last, page, noPage}, ",") + "]")) // one: the same CVE again
	if err != nil || left != 3 || len(f.Readings) != 3 || f.Readings[1].CVE != "CVE-2026-129971" || !strings.HasSuffix(f.Readings[2].Page, "advisory-479.html") {
		t.Fatal(f.Readings, left, err)
	}
}

// The systems an entry is limited to are never lost: one a box does not know leaves the reading out, it does not widen it.
func TestParse_Systems(t *testing.T) {
	with := func(list string) string {
		return strings.Replace(one, `"versions":[`, `"systems":`+list+`,"versions":[`, 1)
	}
	f, left, err := Parse(file("[" + with(`["android","other"]`) + "]"))
	if err != nil || left != 0 || len(f.Readings) != 1 || strings.Join(f.Readings[0].Affected[0].Systems, " ") != SystemAndroid+" "+SystemOther {
		t.Fatal(f.Readings, left, err)
	}
	for _, bad := range []string{`["plan9"]`, `["windows","linux"]`, `["linux","linux"]`, `[""]`} {
		if f, left, err := Parse(file("[" + with(bad) + "]")); err != nil || left != 1 || len(f.Readings) != 0 {
			t.Errorf("%s: %v %d %v", bad, f.Readings, left, err)
		}
	}
}

func TestVersion_Check(t *testing.T) {
	for _, v := range []Version{{Version: "1.0"}, {Version: "0", LessThan: "2.3"}, {Version: "1.2", LessThanOrEqual: "1.2"}, {Version: "10.1(3)", LessThan: "10.1(5)"}, {Version: "16.07.26A1"}} {
		if err := v.Check(); err != nil {
			t.Errorf("%+v: %v", v, err)
		}
	}
	for _, v := range []Version{{}, {Version: "0"}, {Version: "0", LessThan: "0"}, {Version: "2.3", LessThan: "2.3"}, {Version: "1", LessThan: "2", LessThanOrEqual: "2"}, {LessThan: "2"}, {Version: "0", LessThan: "*"}} {
		if v.Check() == nil {
			t.Errorf("%+v reads", v)
		}
	}
}

// What records write in a version's place, taken from real records of 2026.
func TestBound(t *testing.T) {
	for _, s := range []string{"2.32.0", "8.1.0-8017", "7.6-1", "4.35.7M", "17.0.0cu.557_B20221024", "QF8", "10.0.17763.9376", "16-qpr2", "2025.12.r2", "6.15.20+251021", "1.0.0-beta.2", "9.0(3)F1", "3000000"} {
		if !Bound(s) {
			t.Errorf("%q does not read as a release", s)
		}
	}
	for _, s := range []string{"", "*", "n/a", "all", "9aae4c8", "023cc95312ab", "166fcfefabcdef0123456789abcdef0123456789", "1787002056", "8100020261007071200.143e9e98", "0:4.13.4-1.el10_2",
		"4.13.4-1.el10_2", "7.6-2.fc41", "2.15.2-0.3.hum1", "18.0.20-1.redhat_00001.1", "1:9.6p1-3ubuntu13.4", "5.2-1ubuntu2", "2.4.6+deb12u1", "SMR Aug-2026 Release 1", "6092.0 Build 260521 RC.7927n",
		"<2.3", "2.3 and earlier", strings.Repeat("1", MaxBound+1)} {
		if Bound(s) {
			t.Errorf("%q reads as a release", s)
		}
	}
}

func TestStatementAndVersions(t *testing.T) {
	d := file("[]")
	s, err := Statement(VersionOf(d), d)
	if err != nil || !strings.HasPrefix(string(s), StatementHeader+"\nversion 2026.12.30.1\n") || !strings.HasSuffix(string(s), " "+File+"\n") {
		t.Fatal(string(s), err)
	}
	if _, err := Statement("", d); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if !NewerVersion("2026.12.30.10", "2026.12.30.9") || !NewerVersion("2027.01.01.1", "2026.12.31.4") || NewerVersion("2026.12.30.1", "2026.12.30.1") || NewerVersion("x", "2026.12.30.1") {
		t.Fatal("versions do not order")
	}
	if CompareCVE("CVE-2025-99999", "CVE-2026-0001") >= 0 || CompareCVE("CVE-2026-9999", "CVE-2026-10000") >= 0 || CompareCVE("CVE-2026-1000", "CVE-2026-1000") != 0 {
		t.Fatal("CVE ids do not order")
	}
}
