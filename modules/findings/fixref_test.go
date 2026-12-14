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
// release and every older one, a fix known (Oracle's record links its Critical Patch Update), is not matched, exploited or not. With
// no release of its own line listed, or at or before it, the version stays asked: a line the CVE does not list is not ruled out by
// the releases of the others. Oracle numbers its Java 8 updates apart from OpenJDK's (8u503 beside 8u504 of the same quarter), so a
// Java 8 build that is not Oracle's is never placed against Oracle's Java 8 release; Oracle's own build is.
func TestSilence_AJavaVersionPastItsOwnLineIsNotHeldByTheReleasesOfLaterLines(t *testing.T) {
	t.Parallel()
	every := []string{"1.8.0:update503:*", "11.0.32.1:*:*", "17.0.20.1:*:*", "21.0.12.1:*:*", "25.0.4.1:*:*", "27:*:*"}
	noOwnLine := []string{"1.8.0:update503:*", "11.0.32.1:*:*", "21.0.12.1:*:*", "25.0.4.1:*:*", "27:*:*"}
	cpu := func(cve string, refs bool, lines []string) Vuln { return silCVE(cve, refs, javaLineRows(lines...)...) }
	exploited := cpu("CVE-2026-87296", false, every)
	exploited.Vendor, exploited.Product, exploited.Source, exploited.RequiredAction = "Oracle", "Java SE", "cisa-kev", "Apply updates per vendor instructions."
	temurin := func(ver string) Software {
		return silProgram("s-tem", "Eclipse Temurin JDK with Hotspot "+ver+" (x64)", "Eclipse Adoptium", "Temurin", ver, "oracle|java se")
	}
	temurin8 := silProgram("s-tem", "Eclipse Temurin JDK with Hotspot 8u504-b07 (x64)", "Eclipse Adoptium", "Temurin", "1.8.0_504", "oracle|java se")
	oracle8 := silProgram("s-java", "Java 8 Update 511", "Oracle", "Java SE", "8.0.5110.10", "oracle|java se")
	for _, tc := range []struct {
		name string
		sw   Software
		v    Vuln
		want string // "ruled out line_after_fix", or "asked" for any question
	}{
		{"Temurin 17.0.21.1 past 17.0.20.1 and the older lines, a fix linked", temurin("17.0.21.1"), cpu("CVE-2026-87294", true, every), "ruled out line_after_fix"},
		{"Temurin 17.0.21.1 on an exploited CVE whose list says apply updates", temurin("17.0.21.1"), exploited, "ruled out line_after_fix"},
		{"Temurin 21.0.13 past 21.0.12.1, 27 listed for its own line", temurin("21.0.13"), cpu("CVE-2026-87297", true, every), "ruled out line_after_fix"},
		{"Oracle's own Java 8 Update 511 past its 8u503", oracle8, cpu("CVE-2026-87298", true, every), "ruled out line_after_fix"},
		// stays asked
		{"Temurin 17.0.21.1 with no fix known", temurin("17.0.21.1"), cpu("CVE-2026-87299", false, every), "asked"},
		{"Temurin 17.0.21.1, its own line not listed", temurin("17.0.21.1"), cpu("CVE-2026-87300", true, noOwnLine), "asked"},
		{"Temurin 17.0.19 before its line's 17.0.20.1", temurin("17.0.19"), cpu("CVE-2026-87301", true, every), "asked"},
		{"Temurin 17.0.20.1, its line's listed release", temurin("17.0.20.1"), cpu("CVE-2026-87302", true, every), "asked"},
		{"Temurin 8u504 against Oracle's 8u503 (numbered apart)", temurin8, cpu("CVE-2026-87303", true, every), "asked"},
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
	if _, _, ok := pastEveryAffected(swInfo{}, nil, own, "22.4R3-S2", false); ok {
		t.Error("Junos 22.4R3-S2 past every affected release")
	}
	if _, _, ok := pastEveryAffected(swInfo{}, nil, own[1:], "22.4R3-S2", false); ok {
		t.Error("Junos 22.4R3-S2 past a later line's release alone")
	}
}
