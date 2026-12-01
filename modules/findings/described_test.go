package findings

import (
	"slices"
	"strings"
	"testing"
)

// NVD's descriptions as NVD publishes them (cut after the statement), with the shape of their CPE lists.
const (
	desc2013x2423  = "Unspecified vulnerability in the Java Runtime Environment (JRE) component in Oracle Java SE 7 Update 17 and earlier, and OpenJDK 7, allows remote attackers to affect integrity via unknown vectors related to HotSpot."
	desc2012x1723  = "Unspecified vulnerability in the Java Runtime Environment (JRE) component in Oracle Java SE 7 update 4 and earlier, 6 update 32 and earlier, 5 update 35 and earlier, and 1.4.2_37 and earlier allows remote attackers to affect confidentiality, integrity, and availability via unknown vectors related to Hotspot."
	desc2015x2590  = "Unspecified vulnerability in Oracle Java SE 6u95, 7u80, and 8u45, and Java SE Embedded 7u75 and 8u33 allows remote attackers to affect confidentiality, integrity, and availability via unknown vectors related to Security."
	desc2026x62574 = "Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Install).  Supported versions that are affected are Oracle Java SE: 8u501, 8u501-perf, 11.0.32, 17.0.20, 21.0.12, 25.0.4, 26.0.2; Oracle GraalVM for JDK: 17.0.20 and  21.0.12; Oracle GraalVM Enterprise Edition: 21.3.19. Easily exploitable vulnerability allows low privileged attacker with logon to the infrastructure to compromise Oracle Java SE."
)

func TestDescribedStatements_Read(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		desc string
		want []string // "<the product words end with>|<release>|<earlier>"
	}{
		{desc2013x2423, []string{"oracle java se|7 Update 17|true"}},
		{desc2012x1723, []string{"oracle java se|7 update 4|true", "oracle java se|6 update 32|true", "oracle java se|5 update 35|true", "oracle java se|1.4.2_37|true"}},
		{desc2015x2590, nil}, // an exact list, no "and earlier"
		{desc2026x62574, []string{"oracle java se|8u501|false", "oracle java se|11.0.32|false", "oracle java se|17.0.20|false", "oracle java se|21.0.12|false",
			"oracle java se|25.0.4|false", "oracle java se|26.0.2|false", "oracle graalvm for jdk|17.0.20|false", "oracle graalvm for jdk|21.0.12|false",
			"oracle graalvm enterprise edition|21.3.19|false"}},
		{"Acme Widget versions 3.0.14 and prior allow a remote attacker to read files.", []string{"acme widget|3.0.14|true"}},
		{"A flaw in Acme Gadget 2.1 and earlier and Acme Widget 3.0.12 allows ...", []string{"acme gadget|2.1|true"}},
		{"In Acme Widget 3.0.10 and prior to 3.0.20, a flaw exists.", nil},
		{"Acme Widget 3.0.10 or earlier than 3.0.12 is affected.", nil},
	} {
		got := DescribedStatements(tc.desc)
		ok := len(got) == len(tc.want)
		for i := 0; ok && i < len(got); i++ {
			w := strings.Split(tc.want[i], "|")
			ok = strings.HasSuffix(strings.ToLower(got[i].Product), w[0]) && got[i].Release == w[1] && (w[2] == "true") == got[i].Earlier
		}
		if !ok {
			t.Errorf("%.60s…: %+v, want %q", tc.desc, got, tc.want)
		}
	}
}

// The rule through the whole matcher: a line past the last release NVD's exact list names for its train is decided by the record's own
// description where it states that train's last affected release for the line's product, and stays undecided otherwise.
func TestDescribedJudge_Matrix(t *testing.T) {
	t.Parallel()
	java := func(cpes ...string) []Affected { // rows of a record Oracle assigned
		var out []Affected
		for _, c := range cpes {
			out = append(out, Affected{CPE: c, VendorCNA: true})
		}
		return out
	}
	jre7 := func(upd ...string) []Affected {
		var cpes []string
		for _, u := range upd {
			cpes = append(cpes, "cpe:2.3:a:oracle:jre:1.7.0:"+u+":*:*:*:*:*:*")
		}
		return java(cpes...)
	}
	vuln := func(cve, desc string, exploited bool, aff []Affected) Vuln {
		v := Vuln{CVE: cve, Vendor: "Oracle", Product: "Java SE", Name: "Oracle Java SE flaw", Published: uncNew, Affected: aff, NVDAnswered: true,
			Described: DescribedStatements(desc)}
		if exploited {
			v.DateAdded = uncNew
		}
		return v
	}
	widget := func(cve, desc string, exploited bool, rels ...string) Vuln {
		var aff []Affected
		for _, r := range rels {
			aff = append(aff, Affected{CPE: "cpe:2.3:a:acme:widget:" + r + ":*:*:*:*:*:*:*"})
		}
		v := Vuln{CVE: cve, Vendor: "Acme", Product: "Widget", Name: "Acme Widget flaw", Published: uncNew, Affected: aff, NVDAnswered: true, Described: DescribedStatements(desc)}
		if exploited {
			v.DateAdded = uncNew
		}
		return v
	}
	oracle := func(ver string) Software {
		return Software{ID: "s", Display: "Java 7 Update", Vendor: "Oracle", Product: "Java SE", Version: ver, Source: "agent", KevKeys: []string{"oracle|java se"}}
	}
	jdk := func(ver string) Software {
		return Software{ID: "s", Display: "Java(TM) SE Development Kit " + ver + " (64-bit)", Vendor: "Oracle", Product: "Java SE", Version: ver, Source: "agent", KevKeys: []string{"oracle|java se"}}
	}
	temurin := func(ver string) Software {
		return Software{ID: "s", Display: "Eclipse Temurin JDK with Hotspot " + ver + " (x64)", Vendor: "Eclipse Adoptium", Product: "Temurin", Version: ver, Source: "agent", KevKeys: []string{"oracle|java se"}}
	}
	acme := func(ver string) Software {
		return Software{ID: "s", Display: "Acme Widget", Vendor: "Acme", Product: "Widget", Version: ver, Source: "agent", KevKeys: []string{"acme|widget"}}
	}
	upTo15 := []string{"-", "update1", "update2", "update3", "update4", "update5", "update6", "update7", "update9", "update10", "update11", "update13", "update15"}
	const finding, notAffected, undecided = "finding", "-", "unchecked"
	for _, exploited := range []bool{true, false} {
		v2423 := vuln("CVE-2013-2423", desc2013x2423, exploited, jre7(upTo15...))
		v62574 := vuln("CVE-2026-62574", desc2026x62574, exploited, java("cpe:2.3:a:oracle:jdk:1.8.0:update491:*:*:-:*:*:*", "cpe:2.3:a:oracle:jdk:21.0.11:*:*:*:*:*:*:*",
			"cpe:2.3:a:oracle:jdk:17.0.19:*:*:*:*:*:*:*"))
		equal := vuln("CVE-2099-0001", "Unspecified vulnerability in Oracle Java SE 8 Update 45 and earlier allows remote attackers to execute code.", exploited,
			java("cpe:2.3:a:oracle:jre:1.8.0:update40:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.8.0:update45:*:*:*:*:*:*"))
		v2590 := vuln("CVE-2015-2590", desc2015x2590, exploited, java("cpe:2.3:a:oracle:jre:1.8.0:update45:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.7.0:update80:*:*:*:*:*:*"))
		wholeTrain := equal
		wholeTrain.Affected = append(slices.Clone(equal.Affected), Affected{CPE: "cpe:2.3:a:oracle:jre:1.8.0:*:*:*:*:*:*:*"})
		lags := widget("CVE-2099-0002", "Acme Widget 3.0.14 and earlier allows a remote attacker to read files.", exploited, "3.0.10", "3.0.12")
		same := widget("CVE-2099-0003", "Acme Widget versions 3.0.12 and prior allow a remote attacker to read files.", exploited, "3.0.10", "3.0.12")
		twice := widget("CVE-2099-0004", "Acme Widget 3.0.14 and earlier allows file reads. Acme Widget 3.0.16 and earlier allows file writes.", exploited, "3.0.10", "3.0.12")
		other := widget("CVE-2099-0005", "Acme Gadget 3.0.14 and earlier, as used with Acme Widget 3.0.12, allows file reads.", exploited, "3.0.10", "3.0.12")
		below := widget("CVE-2099-0006", "Acme Widget 3.0.11 and earlier allows file reads.", exploited, "3.0.10", "3.0.12")
		none := widget("CVE-2099-0007", "A flaw in Acme Widget allows file reads.", exploited, "3.0.10", "3.0.12")
		onPlatforms := widget("CVE-2099-0008", "Acme Widget 3.0.14 and earlier on Linux, and 3.0.20 and earlier on Windows allow file reads.", exploited, "3.0.10", "3.0.12")
		onLinux := widget("CVE-2099-0009", "Acme Widget 3.0.14 and earlier on Linux allows file reads.", exploited, "3.0.10", "3.0.12")
		mitre := vuln("CVE-2012-4681", "Multiple vulnerabilities in the Java Runtime Environment (JRE) component in Oracle Java SE 7 Update 17 and earlier allow remote attackers to execute code.", exploited, jre7(upTo15...))
		for i := range mitre.Affected {
			mitre.Affected[i].VendorCNA = false // MITRE assigned it
		}
		priorTo := widget("CVE-2099-0011", "In Acme Widget 3.0.10 and prior to 3.0.20, a flaw exists.", exploited, "3.0.10")
		train := widget("CVE-2099-0012", "Acme Widget 3.0 and earlier allows file reads.", exploited, "2.9.1", "3.0")
		javaOn := vuln("CVE-2099-0010", "Unspecified vulnerability in Oracle Java SE 7 Update 17 and earlier on Windows allows remote attackers to execute code.", exploited, jre7(upTo15...))
		for _, tc := range []struct {
			name string
			row  Software
			v    Vuln
			want string
		}{
			// CVE-2013-2423: NVD lists 7 Update 15 last, its description states 7 Update 17 and earlier
			{"2013-2423 7u15, listed", oracle("7.0.150"), v2423, finding},
			{"2013-2423 7u16, stated", oracle("7.0.160"), v2423, finding},
			{"2013-2423 7u17, stated", oracle("1.7.0_17"), v2423, finding},
			{"2013-2423 7u21, past", oracle("7.0.210"), v2423, notAffected},
			{"2013-2423 Temurin 7u21: Oracle's statement names another build", temurin("1.7.0_21"), v2423, undecided},
			// CVE-2026-62574: NVD one release behind on every train; Oracle's list names the current releases
			{"62574 8u501, the current release", oracle("8.0.5010.9"), v62574, finding},
			{"62574 21.0.12", jdk("21.0.12"), v62574, finding},
			{"62574 8u511: no statement past it", oracle("8.0.5110.7"), v62574, undecided},
			{"62574 Temurin 21.0.12: another build", temurin("21.0.12"), v62574, undecided},
			// the description's last affected release is the list's
			{"equal 8u45, listed", oracle("8.0.450.14"), equal, finding},
			{"equal 8u51, past", oracle("8.0.510.16"), equal, notAffected},
			{"equal, a whole-train row beside", oracle("8.0.510.16"), wholeTrain, ""},
			{"2015-2590: an exact list only", oracle("8.0.4910.10"), v2590, undecided},
			// another vendor, the generic order
			{"widget 3.0.13, stated past the list", acme("3.0.13"), lags, finding},
			{"widget 3.0.14", acme("3.0.14"), lags, finding},
			// "N and earlier" is the last affected release, no fix: past it nothing closes but Oracle's Java (its advisory states the fix)
			{"widget 3.0.15, past", acme("3.0.15"), lags, undecided},
			{"widget 3.1.0, another train", acme("3.1.0"), lags, undecided},
			{"widget equal, 3.0.13 past", acme("3.0.13"), same, undecided},
			{"widget, two statements that disagree", acme("3.0.15"), twice, undecided},
			{"widget, another product's statement", acme("3.0.15"), other, undecided},
			{"widget, the description below the list", acme("3.0.15"), below, undecided},
			{"widget, no statement", acme("3.0.15"), none, undecided},
			// a statement limited to a platform is not read: the line's platform is not compared here
			{"widget, two platforms, 3.0.16", acme("3.0.16"), onPlatforms, undecided},
			{"widget, two platforms, 3.0.13", acme("3.0.13"), onPlatforms, undecided},
			{"widget, Linux only, 3.0.16", acme("3.0.16"), onLinux, undecided},
			{"Java, a platform-limited statement, 7u21", oracle("7.0.210"), javaOn, undecided},
			// a record another CNA assigned: affected up to the stated release, nothing closed past it
			{"MITRE's record, 7u16", oracle("7.0.160"), mitre, finding},
			{"MITRE's record, 7u21", oracle("7.0.210"), mitre, undecided},
			// "N and prior to M" is a range, not the last affected release N
			{"widget, and prior to, 3.0.15", acme("3.0.15"), priorTo, undecided},
			// a two-number release may be the whole train ("9.16 or earlier"): not read
			{"widget, 3.0 and earlier, 3.0.5", acme("3.0.5"), train, undecided},
			{"Java, a platform-limited statement, 7u16", oracle("7.0.160"), javaOn, undecided},
		} {
			got := newerListedOutcome(t, tc.row, []Vuln{tc.v})[tc.v.CVE]
			switch {
			case tc.want == "" && got != notAffected:
			case tc.want == undecided && strings.HasPrefix(got, undecided):
			case got == tc.want:
			default:
				t.Errorf("exploited %v, %s: %q, want %q", exploited, tc.name, got, tc.want)
			}
		}
	}
}

// A version past the description's last affected release is closed only with a proof the closing gate reads: a fix NVD's description
// states, from the release after the one it names, in the product's scheme; the installation's version is read in that scheme too.
func TestDescribedJudge_GateProof(t *testing.T) {
	t.Parallel()
	row := Software{ID: "s", Display: "Java 7 Update", Vendor: "Oracle", Product: "Java SE", Version: "7.0.210", Source: "agent", KevKeys: []string{"oracle|java se"}}
	var aff []Affected
	for _, u := range []string{"update11", "update13", "update15"} {
		aff = append(aff, Affected{CPE: "cpe:2.3:a:oracle:jre:1.7.0:" + u + ":*:*:*:*:*:*", VendorCNA: true})
	}
	v := Vuln{CVE: "CVE-2013-2423", Vendor: "Oracle", Product: "Java SE", Published: uncNew, DateAdded: uncNew, Affected: aff, NVDAnswered: true, Described: DescribedStatements(desc2013x2423)}
	a := Asset{ID: "a", Name: "pc", Software: []Software{row}}
	in := swInfoOn(row, a)
	in.shadow = true
	d := describedJudge(row, in, v)
	if d.verdict != No || d.release != "7u17" || d.scheme != "java" {
		t.Fatalf("%+v", d)
	}
	g := shadowDescribed(v, in, d)
	inst := installationOf(a, row, in, []*gateShadow{g})
	dec := Gate(v.CVE, inst, g.proofs, nil, true)
	if dec.State != GateNotAffected || dec.By.Src.Format != FormatNVDText || dec.By.Scope.Versions.Ranges[0].From != "7u17" || !dec.By.Scope.Versions.Ranges[0].FromExcl {
		t.Errorf("gate %+v by %+v", dec, dec.By)
	}
	// the listed update's own patch build is no later release: the proof does not contain 7u17 b32
	inst.Version.Raw = "1.7.0_17-b32"
	if dec := Gate(v.CVE, inst, g.proofs, nil, true); dec.State == GateNotAffected {
		t.Errorf("7u17 b32 closed: %+v", dec)
	}
	if dec.By.Src.Publisher != "Oracle" {
		t.Errorf("publisher %q, want Oracle (its advisory states the fix)", dec.By.Src.Publisher)
	}
	note := describedNotAffectedNote(a, row, v, d)
	if !strings.Contains(note, "7 Update 17 and earlier") || !strings.Contains(note, "1.7.0_21") || !strings.Contains(note, "1.7.0_15") {
		t.Errorf("%q", note)
	}
	// another vendor's exploited CVE: "3.0.14 and earlier" is its last affected release, not a fix; 3.0.16 gets no verdict and no proof
	widget := Software{ID: "w", Display: "Acme Widget", Vendor: "Acme", Product: "Widget", Version: "3.0.16", Source: "agent", KevKeys: []string{"acme|widget"}}
	w := Vuln{CVE: "CVE-2099-0002", Vendor: "Acme", Product: "Widget", Published: uncNew, DateAdded: uncNew, NVDAnswered: true,
		Described: DescribedStatements("Acme Widget 3.0.14 and earlier allows remote code execution, as exploited in the wild."),
		Affected:  []Affected{{CPE: "cpe:2.3:a:acme:widget:3.0.10:*:*:*:*:*:*:*"}, {CPE: "cpe:2.3:a:acme:widget:3.0.12:*:*:*:*:*:*:*"}}}
	wa := Asset{ID: "b", Name: "pc2", Software: []Software{widget}}
	win := swInfoOn(widget, wa)
	win.shadow = true
	if d := describedJudge(widget, win, w); d.decides() {
		t.Errorf("generic past the stated release decided: %+v", d)
	}
	if got := newerListedOutcome(t, widget, []Vuln{w})[w.CVE]; !strings.HasPrefix(got, "unchecked") {
		t.Errorf("generic exploited past the stated release: %q, want it asked", got)
	}
}
