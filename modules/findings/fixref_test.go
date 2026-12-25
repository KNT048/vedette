package findings

import (
	"strings"
	"testing"
)

// javaLineRows are the rows NVD gives a Java SE CVE of Oracle's record that lists the last affected release of every line Oracle
// patches (Java 8, 11, 17, 21, 25 and 27), JDK and JRE, of a record Oracle assigned.
func javaLineRows(lines ...string) []Affected {
	var cpes []string
	for _, p := range []string{"jdk", "jre"} {
		for _, l := range lines {
			cpes = append(cpes, "cpe:2.3:a:oracle:"+p+":"+l+":*:*:*:*:*")
		}
	}
	return silExact(true, cpes...)
}

// Oracle lists one release per Java line it patches: a release of a later line is about that line only. A version past its own line's
// release and every older one, a fix known, is not matched, exploited or not: Oracle's record tags its Critical Patch Update a vendor
// advisory, which states the fix beside that release of the version's own line (the next release of the line ships it). With no
// release of its own line listed, or at or before it, the version stays asked: a line the CVE does not list is not ruled out by the
// releases of the others, and past older lines' releases alone an advisory is no fix (a patch tag still is). Oracle numbers its Java 8
// updates apart from OpenJDK's (8u503 beside 8u504 of the same quarter), so a Java 8 build that is not Oracle's is placed against Oracle's
// Java 8 release only from the next quarter on; Oracle's own build is.
func TestSilence_AJavaVersionPastItsOwnLineIsNotHeldByTheReleasesOfLaterLines(t *testing.T) {
	t.Parallel()
	every := []string{"1.8.0:update503:*", "11.0.32.1:*:*", "17.0.20.1:*:*", "21.0.12.1:*:*", "25.0.4.1:*:*", "27:*:*"}
	noOwnLine := []string{"1.8.0:update503:*", "11.0.32.1:*:*", "21.0.12.1:*:*", "25.0.4.1:*:*", "27:*:*"}
	older := []string{"1.8.0:update503:*"}
	// cpu is Oracle's record of a quarter's CVE: its CNA tags the Critical Patch Update an advisory, a patch, or nothing ("")
	cpu := func(cve, tag string, lines []string) Vuln {
		v := silCVE(cve, tag == "patch", javaLineRows(lines...)...)
		v.FixAdvisory = tag == "advisory"
		return v
	}
	exploited := cpu("CVE-2026-87296", "", every)
	exploited.Vendor, exploited.Product, exploited.Source, exploited.RequiredAction = "Oracle", "Java SE", "cisa-kev", "Apply updates per vendor instructions."
	temurin := func(ver string) Software {
		return silProgram("s-tem", "Eclipse Temurin JDK with Hotspot "+ver+" (x64)", "Eclipse Adoptium", "Temurin", ver, "oracle|java se")
	}
	temurin8 := silProgram("s-tem", "Eclipse Temurin JDK with Hotspot 8u504-b07 (x64)", "Eclipse Adoptium", "Temurin", "1.8.0_504", "oracle|java se")
	temurin8Next := silProgram("s-tem", "Eclipse Temurin JDK with Hotspot 8u514-b01 (x64)", "Eclipse Adoptium", "Temurin", "1.8.0_514", "oracle|java se")
	liberica8 := silProgram("s-lib", "Liberica JDK 8 (64-bit)", "BellSoft", "Liberica JDK", "8.0.514.5", "oracle|java se")
	oracle8 := silProgram("s-java", "Java 8 Update 511", "Oracle", "Java SE", "8.0.5110.10", "oracle|java se")
	for _, tc := range []struct {
		name string
		sw   Software
		v    Vuln
		want string // "ruled out line_after_fix", or "asked" for any question
	}{
		{"Temurin 17.0.21.1 past 17.0.20.1 and the older lines, the advisory linked", temurin("17.0.21.1"), cpu("CVE-2026-87294", "advisory", every), "ruled out line_after_fix"},
		{"Temurin 17.0.21.1 past 17.0.20.1 and the older lines, a patch linked", temurin("17.0.21.1"), cpu("CVE-2026-87305", "patch", every), "ruled out line_after_fix"},
		{"Temurin 17.0.21.1 on an exploited CVE whose list says apply updates", temurin("17.0.21.1"), exploited, "ruled out line_after_fix"},
		{"Temurin 21.0.13 past 21.0.12.1, 27 listed for its own line", temurin("21.0.13"), cpu("CVE-2026-87297", "advisory", every), "ruled out line_after_fix"},
		{"Oracle's own Java 8 Update 511 past its 8u503", oracle8, cpu("CVE-2026-87298", "advisory", every), "ruled out line_after_fix"},
		{"Temurin 8u514, a quarter past Oracle's 8u503", temurin8Next, cpu("CVE-2026-87308", "advisory", every), "ruled out line_after_fix"},
		{"Liberica 8 as Windows lists it, 8.0.514.5, a quarter past Oracle's 8u503", liberica8, cpu("CVE-2026-87309", "advisory", every), "ruled out line_after_fix"},
		{"Temurin 21.0.7 past a CVE of Java 8 only, a patch linked", temurin("21.0.7"), cpu("CVE-2026-87306", "patch", older), "ruled out line_after_fix"},
		// stays asked
		{"Temurin 17.0.21.1 with no fix known", temurin("17.0.21.1"), cpu("CVE-2026-87299", "", every), "asked"},
		{"Temurin 17.0.21.1, its own line not listed", temurin("17.0.21.1"), cpu("CVE-2026-87300", "patch", noOwnLine), "asked"},
		{"Temurin 17.0.19 before its line's 17.0.20.1", temurin("17.0.19"), cpu("CVE-2026-87301", "patch", every), "asked"},
		{"Temurin 17.0.20.1, its line's listed release", temurin("17.0.20.1"), cpu("CVE-2026-87302", "patch", every), "asked"},
		{"Temurin 8u504 against Oracle's 8u503 (numbered apart)", temurin8, cpu("CVE-2026-87303", "patch", every), "asked"},
		{"Temurin 21.0.7 past a CVE of Java 8 only, the advisory alone", temurin("21.0.7"), cpu("CVE-2026-87307", "advisory", older), "asked"},
	} {
		got := silOutcome(t, Asset{ID: "a", Name: "pc", Software: []Software{tc.sw}}, []Vuln{tc.v})[tc.v.CVE]
		if got != tc.want && (tc.want != "asked" || !strings.HasPrefix(got, "asked ")) {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// The sentence of a version ruled out past its own line names the releases of later lines apart, as those lines' own: it is not later
// than every version the CVE lists.
func TestSilence_TheSentenceNamesTheLaterLinesReleasesApart(t *testing.T) {
	t.Parallel()
	sw := silProgram("s-tem", "Eclipse Temurin JDK with Hotspot 17.0.21.1 (x64)", "Eclipse Adoptium", "Temurin", "17.0.21.1", "oracle|java se")
	v := silCVE("CVE-2026-87304", true, javaLineRows("11.0.32.1:*:*", "17.0.20.1:*:*", "21.0.12.1:*:*")...)
	// an open finding of the pair carries the sentence (MatchResult.Unlisted)
	res := MatchAsset(Asset{ID: "a", Name: "pc", Software: []Software{sw}}, []Vuln{v}, map[string]bool{v.CVE: true}, silNow)
	if len(res.Unlisted) != 1 {
		t.Fatalf("ruled out %+v, unchecked %+v", res.Unlisted, res.Unchecked)
	}
	why := res.Unlisted[0].Evidence.Summary
	for _, w := range []string{"17.0.20.1", "11.0.32.1", "21.0.12.1", "later release lines"} {
		if !strings.Contains(why, w) {
			t.Errorf("sentence %q does not name %q", why, w)
		}
	}
}

// The line rule reads Junos releases by line too, yet a Junos release is never later than a listed one (laterThan: its trains do not
// order), so a release of a later Junos line skipped leaves the own line's release unpassed: no Junos version is ruled out by it.
func TestPastEveryAffected_JunosOwnLineIsNeverPassed(t *testing.T) {
	t.Parallel()
	own := silExact(true, "cpe:2.3:o:juniper:junos:22.4:r3-s1:*:*:*:*:*:*", "cpe:2.3:o:juniper:junos:23.2:r2:*:*:*:*:*:*")
	if _, ok := pastEveryAffected(swInfo{}, nil, own, "22.4R3-S2", false); ok {
		t.Error("Junos 22.4R3-S2 past every affected release")
	}
	if _, ok := pastEveryAffected(swInfo{}, nil, own[1:], "22.4R3-S2", false); ok {
		t.Error("Junos 22.4R3-S2 past a later line's release alone")
	}
}

// A vendor's advisory may give a workaround alone, its record listing the last affected release with no fix yet: tagged a vendor
// advisory and nothing else, it states a fix only beside a release of the version's own line the version is past (a product whose rows
// tell lines). A version past the vendor's exact list of another product stays asked; with the patch or release notes linked, it is not
// matched as before.
func TestSilence_AnAdvisoryAloneStatesAFixOnlyPastTheVersionsOwnLine(t *testing.T) {
	t.Parallel()
	const ac = "cpe:2.3:a:acme:widget:"
	sw := silProgram("s-acme", "Acme Widget", "Acme", "Widget", "4.3.0")
	listed := func(cve string) Vuln {
		return silCVE(cve, false, silExact(true, ac+"4.1.0:*:*:*:*:*:*:*", ac+"4.2.1:*:*:*:*:*:*:*")...)
	}
	advisory := listed("CVE-2026-87310")
	advisory.FixAdvisory = true
	patched := listed("CVE-2026-87311")
	patched.FixRefs = true
	got := silOutcome(t, Asset{ID: "a", Name: "pc", Software: []Software{sw}}, []Vuln{advisory, patched})
	if !strings.HasPrefix(got[advisory.CVE], "asked ") {
		t.Errorf("4.3.0 past the listed 4.2.1, an advisory alone: %s, want asked", got[advisory.CVE])
	}
	if got[patched.CVE] != "ruled out line_after_fix" {
		t.Errorf("4.3.0 past the listed 4.2.1, a patch linked: %s, want ruled out line_after_fix", got[patched.CVE])
	}
}
