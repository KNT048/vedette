package findings

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/versionscheme"
)

// Old Java SE CVEs: NVD states the release Oracle's advisory lists as the newest affected of each train by the CPE's version and update
// fields ("jre:1.8.0:update45", "jdk:1.7.0:update_80"), while a Windows PC reports Oracle's Java 8 Update 491 as "8.0.4910.10" and
// other systems as "1.8.0_491" or "8u491". Every spelling is one place in the Java version scheme, so the rows decide: a release up to
// the listed one is affected, any build; a later Oracle release of a listed train is not, by Oracle's convention for its own records
// (the catalogue's vendor_exact: "8u45 and earlier", cumulative updates), and only for Oracle's builds, whose updates Oracle numbers.
// A version the scheme cannot read, after the product's version_map, decides nothing. CPEs as NVD gives them for CVE-2015-2590 (cut).
func javaUpdateVuln(exploited bool, vendorCNA bool, extra ...string) Vuln {
	cpes := append([]string{
		"cpe:2.3:a:oracle:jre:1.8.0:update45:*:*:*:*:*:*", "cpe:2.3:a:oracle:jdk:1.8.0:update_45:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.8.0:update33:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.7.0:update80:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.6.0:update_95:*:*:*:*:*:*",
	}, extra...)
	var aff []Affected
	for _, c := range cpes {
		aff = append(aff, Affected{CPE: c, VendorCNA: vendorCNA})
	}
	v := Vuln{CVE: "CVE-2015-2590", Vendor: "Oracle", Product: "Java SE", Name: "Oracle Java SE flaw", Published: uncNew, Affected: aff, NVDAnswered: true}
	if exploited {
		v.DateAdded = uncNew
	}
	return v
}

func javaUpdRow(display, vendor, product, ver string) Software {
	return Software{ID: "s-java", Display: display, Vendor: vendor, Product: product, Version: ver, Source: "agent", KevKeys: []string{"oracle|java se"}}
}

func TestJavaUpdateRows_DecideEverySpelling(t *testing.T) {
	t.Parallel()
	oracle := func(ver string) Software { return javaUpdRow("Java 8 Update", "Oracle", "Java SE", ver) }
	temurin := func(ver string) Software {
		return javaUpdRow("Eclipse Temurin JDK with Hotspot 8 (x64)", "Eclipse Adoptium", "Temurin", ver)
	}
	const finding, notAffected = "finding", "-"
	for _, exploited := range []bool{true, false} {
		for _, tc := range []struct {
			name string
			row  Software
			want string // finding, "-" (not affected: no finding, nothing asked) or "unchecked"
			v    Vuln
		}{
			{"Windows 8u491, past the listed update", oracle("8.0.4910.10"), notAffected, javaUpdateVuln(exploited, true)},
			{"Windows 8u40, below the listed update", oracle("8.0.400.25"), finding, javaUpdateVuln(exploited, true)},
			{"Windows 8u45, the listed update", oracle("8.0.450.14"), finding, javaUpdateVuln(exploited, true)},
			{"1.8.0_491", oracle("1.8.0_491"), notAffected, javaUpdateVuln(exploited, true)},
			{"8u491", oracle("8u491"), notAffected, javaUpdateVuln(exploited, true)},
			{"1.8.0_40", oracle("1.8.0_40"), finding, javaUpdateVuln(exploited, true)},
			{"8u40", oracle("8u40"), finding, javaUpdateVuln(exploited, true)},
			{"Windows 7u79, below the listed update of Java 7", oracle("7.0.790"), finding, javaUpdateVuln(exploited, true)},
			{"Windows 7u85, past the listed update of Java 7", oracle("7.0.850"), notAffected, javaUpdateVuln(exploited, true)},
			// a version the version_map does not rewrite and the scheme does not read: never compared by its spelling
			{"unmappable 8.0.4910", oracle("8.0.4910"), "unchecked", javaUpdateVuln(exploited, true)},
			{"unmappable 1.8.491.10", oracle("1.8.491.10"), "unchecked", javaUpdateVuln(exploited, true)},
			// another build numbers its updates its own way: past Oracle's newest affected release decides nothing, up to it is affected
			{"Temurin 8u492", temurin("1.8.0_492"), "unchecked", javaUpdateVuln(exploited, true)},
			{"Temurin 8u40", temurin("1.8.0_40"), finding, javaUpdateVuln(exploited, true)},
			// the convention is Oracle's for its own records: a record another CNA assigned is only a list of exact releases
			{"another CNA's record", oracle("8.0.4910.10"), "unchecked", javaUpdateVuln(exploited, false)},
			// a row that names the whole train, or one that does not read, may cover the version: nothing is closed
			{"every update of Java 8 listed too", oracle("8.0.4910.10"), "", javaUpdateVuln(exploited, true, "cpe:2.3:a:oracle:jre:1.8.0:*:*:*:*:*:*:*")},
			{"an unread row", oracle("8.0.4910.10"), "", javaUpdateVuln(exploited, true, "cpe:2.3:a:oracle:jre:1.8.0:update_501a:*:*:*:*:*:*")},
			// a train the CVE does not list (Java 21 against Java 6 to 8): the rows say nothing about it
			{"Java 21, a train not listed", javaUpdRow("Java(TM) SE Development Kit 21.0.7 (64-bit)", "Oracle", "Java SE", "21.0.7"), "", javaUpdateVuln(exploited, true)},
		} {
			got := newerListedOutcome(t, tc.row, []Vuln{tc.v})[tc.v.CVE]
			switch {
			case tc.want == "unchecked" && len(got) > len("unchecked") && got[:len("unchecked")] == "unchecked":
			case tc.want == "" && got != notAffected: // anything but "not affected"
			case got == tc.want:
			default:
				t.Errorf("exploited %v, %s: %q, want %q", exploited, tc.name, got, tc.want)
			}
			a := Asset{ID: "a", Name: "pc", OS: "Microsoft Windows 11 Pro", AgentOS: "Microsoft Windows 11 Pro", Software: []Software{tc.row}}
			r, ok := schemeJudge(a, tc.row, swInfoOn(tc.row, a), tc.v)
			if gotNA := ok && r.verdict.State == versionscheme.NotAffected; gotNA != (tc.want == notAffected) {
				t.Errorf("exploited %v, %s: schemeJudge %+v %v, not affected %v", exploited, tc.name, r.verdict, ok, gotNA)
			}
		}
	}
}

// The note of a release past Oracle's newest affected one names that release and the train, so a person can check it against the
// advisory.
func TestJavaUpdateRows_NotAffectedNote(t *testing.T) {
	t.Parallel()
	row := javaUpdRow("Java 8 Update", "Oracle", "Java SE", "8.0.4910.10")
	a := Asset{ID: "a", Name: "pc", Software: []Software{row}}
	r, ok := schemeJudge(a, row, swInfoOn(row, a), javaUpdateVuln(true, true))
	if !ok {
		t.Fatal("not decided")
	}
	tri, _, note := schemeDecision(a, javaUpdateVuln(true, true), r)
	if tri != No || !strings.Contains(note, "1.8.0_45") || !strings.Contains(note, "release train 8") || !strings.Contains(note, "1.8.0_491-b10") {
		t.Errorf("%v %q", tri, note)
	}
}
