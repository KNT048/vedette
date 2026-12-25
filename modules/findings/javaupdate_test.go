package findings

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/versionscheme"
)

// Old Java SE CVEs: NVD states the releases Oracle's advisory lists by the CPE's version and update fields ("jre:1.8.0:update45",
// "jdk:1.7.0:update_80"), while a Windows PC reports Oracle's Java 8 Update 491 as "8.0.4910.10" and other systems as "1.8.0_491" or
// "8u491". Every spelling is one place in the Java version scheme (after the product's version_map), so a release up to the newest
// listed one of its train is affected, any build, a bundled patch build of the listed update too (8u45 b32). A release past it is no
// verdict: NVD's exact list does not say a later release is not affected (it can stop before Oracle's newest affected release). A
// version the scheme cannot read decides nothing. CPEs as NVD gives them for CVE-2015-2590 (cut).
func javaUpdateVuln(exploited bool) Vuln {
	cpes := []string{
		"cpe:2.3:a:oracle:jre:1.8.0:update45:*:*:*:*:*:*", "cpe:2.3:a:oracle:jdk:1.8.0:update_45:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.8.0:update33:*:*:*:*:*:*", "cpe:2.3:a:oracle:jre:1.7.0:update80:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:jre:1.6.0:update_95:*:*:*:*:*:*",
	}
	var aff []Affected
	for _, c := range cpes {
		aff = append(aff, Affected{CPE: c, VendorCNA: true})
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
	const finding, undecided = "finding", "unchecked"
	for _, exploited := range []bool{true, false} {
		for _, tc := range []struct {
			name string
			row  Software
			want string // finding, or unchecked (asked: never "not affected")
			v    Vuln
		}{
			{"Windows 8u40, below the listed update", oracle("8.0.400.25"), finding, javaUpdateVuln(exploited)},
			{"Windows 8u45, the listed update", oracle("8.0.450.14"), finding, javaUpdateVuln(exploited)},
			{"Windows 8u45 b32, a patch build of the listed update", oracle("8.0.450.32"), finding, javaUpdateVuln(exploited)},
			{"1.8.0_45-b32", oracle("1.8.0_45-b32"), finding, javaUpdateVuln(exploited)},
			{"8u45b32", oracle("8u45b32"), finding, javaUpdateVuln(exploited)},
			{"1.8.0_40", oracle("1.8.0_40"), finding, javaUpdateVuln(exploited)},
			{"8u40", oracle("8u40"), finding, javaUpdateVuln(exploited)},
			{"Windows 7u79, below the listed update of Java 7", oracle("7.0.790"), finding, javaUpdateVuln(exploited)},
			{"Temurin 8u40", temurin("1.8.0_40"), finding, javaUpdateVuln(exploited)},
			// past the listed update: NVD's list does not say it is not affected
			{"Windows 8u491", oracle("8.0.4910.10"), undecided, javaUpdateVuln(exploited)},
			{"1.8.0_491", oracle("1.8.0_491"), undecided, javaUpdateVuln(exploited)},
			{"8u491", oracle("8u491"), undecided, javaUpdateVuln(exploited)},
			{"Windows 7u85", oracle("7.0.850"), undecided, javaUpdateVuln(exploited)},
			{"Temurin 8u492", temurin("1.8.0_492"), undecided, javaUpdateVuln(exploited)},
			// a version the version_map does not rewrite and the scheme does not read: never compared by its spelling
			{"unmappable 8.0.4910", oracle("8.0.4910"), undecided, javaUpdateVuln(exploited)},
			{"unmappable 1.8.491.10", oracle("1.8.491.10"), undecided, javaUpdateVuln(exploited)},
		} {
			got := newerListedOutcome(t, tc.row, []Vuln{tc.v})[tc.v.CVE]
			if got != tc.want && (tc.want != undecided || !strings.HasPrefix(got, undecided)) {
				t.Errorf("exploited %v, %s: %q, want %q", exploited, tc.name, got, tc.want)
			}
			a := Asset{ID: "a", Name: "pc", OS: "Microsoft Windows 11 Pro", AgentOS: "Microsoft Windows 11 Pro", Software: []Software{tc.row}}
			if r, ok := schemeJudge(a, tc.row, swInfoOn(tc.row, a), tc.v); ok && r.verdict.State == versionscheme.NotAffected {
				t.Errorf("exploited %v, %s: the vendor rows say not affected", exploited, tc.name)
			}
		}
	}
}

// A range numbered by the feature release ("before 8") calls Java 8's own "1.8.0_514" 8.0.514, whichever way the build's maker numbers it.
func TestJavaRanges_NumberedByTheFeatureRelease(t *testing.T) {
	t.Parallel()
	row := func(r VersionRange) Affected {
		return Affected{CPE: "cpe:2.3:a:oracle:openjdk:*:*:*:*:*:*:*:*", Range: r}
	}
	line := func(display, version string) Software {
		return Software{ID: "s", Display: display, Vendor: "Oracle", Product: "Java SE", Version: version, Source: "agent"}
	}
	for _, c := range []struct {
		name string
		sw   Software
		row  Affected
		want int
	}{
		{"Java 8 past \"before 8\"", line("Eclipse Temurin JDK with Hotspot 8u514-b01 (x64)", "1.8.0_514"), row(VersionRange{EndExcl: "8"}), 0},
		{"Java 8 as Amazon lists it", line("Amazon Corretto 8", "1.8.0.514"), row(VersionRange{EndExcl: "8"}), 0},
		{"Java 7 before 8", line("Azul Zulu JDK 7.56.0.11 (7u352), 64-bit", "1.7.0_352"), row(VersionRange{EndExcl: "8"}), 1},
		{"Java 8 inside its own range", line("Amazon Corretto 8", "1.8.0.362"), row(VersionRange{StartIncl: "8", EndExcl: "8.0.372"}), 1},
		{"Java 8 past its own range", line("Amazon Corretto 8", "1.8.0.382"), row(VersionRange{StartIncl: "8", EndExcl: "8.0.372"}), 0},
		{"a range in Java's own form", line("Eclipse Temurin JDK with Hotspot 8u362-b09 (x64)", "1.8.0_362"), row(VersionRange{EndIncl: "1.8.0_372"}), 1},
	} {
		if r := MatchAsset(Asset{ID: "a", Name: "pc", Software: []Software{c.sw}}, []Vuln{formsVuln("CVE-2026-0013", "", "", c.row)}, nil, formsNow); len(r.New) != c.want {
			t.Errorf("%s: %d findings, want %d: %+v", c.name, len(r.New), c.want, r.New)
		}
	}
}
