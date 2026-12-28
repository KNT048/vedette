package findings

import "testing"

// earlyRead is what a match says of a line: found, closed (a finding of it closes), asked, or silent (ruled out with no proof).
func earlyRead(t *testing.T, s Software, v Vuln) string {
	t.Helper()
	res := MatchAsset(formsAsset(s), []Vuln{v}, map[string]bool{v.CVE: true}, formsNow)
	switch {
	case len(res.New)+len(res.Existing) > 0:
		return "found"
	case len(res.NotAffected) > 0:
		return "closed"
	case len(res.Unchecked)+len(res.NameOnly) > 0:
		return "asked"
	}
	return "silent"
}

// NVD lists the early builds of a coming release one by one beside the ranges of the releases before it: they say the flaw was fixed before
// that release came out, not that it holds one.
func TestMatch_AReleaseBesideItsListedEarlyBuilds(t *testing.T) {
	t.Parallel()
	early := func(rel, update string) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:quillstore:" + rel + ":" + update + ":*:*:*:*:*:*"}
	}
	before := Affected{CPE: "cpe:2.3:a:quillstack:quillstore:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.0.0", EndExcl: "10.0.12"}}
	next := []Affected{before, early("11.0.0", "preview1"), early("11.0.0", "preview2"), early("11.0.0", "rc1")}
	for _, c := range []struct {
		name, ver string
		rows      []Affected
		want      string
	}{
		{"the release itself", "11.0.0", next, "closed"},
		{"a later one of its line", "11.0.3", next, "closed"},
		{"a listed early build", "11.0.0-preview.2", next, "found"},
		{"an early build that is not listed", "11.0.0-rc.2", next, "asked"},
		{"the line before it, at its fix", "10.0.12", next, "closed"},
		{"the line before it, below its fix", "10.0.11", next, "found"},
		{"the early build stated in the version", "11.0.3", []Affected{before, {CPE: "cpe:2.3:a:quillstack:quillstore:11.0.0a1:*:*:*:*:*:*:*"}}, "closed"},
		{"an early build of a release after the version", "11.0.3", []Affected{before, early("11.0.4", "rc1")}, "asked"},
		{"a release of the line beside them", "11.0.3", append(next[:len(next):len(next)], early("11.0.1", "*")), "asked"},
		{"early builds alone say nothing of the release", "11.0.3", next[1:], "asked"},
	} {
		s := formsLine("agent", "Quillstack", "Quillstore", c.ver)
		if got := earlyRead(t, s, formsVuln("CVE-2026-0011", "", "", c.rows...)); got != c.want {
			t.Errorf("%s (%s): %s, want %s", c.name, c.ver, got, c.want)
		}
	}
}

// A program that reports the numbers of the release and says in its name which early build of it it is: read by that build where the rows name
// early builds, by the numbers elsewhere.
func TestMatch_AnEarlyBuildSaidByTheName(t *testing.T) {
	t.Parallel()
	row := func(rel, update string, r VersionRange) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:quillstore:" + rel + ":" + update + ":*:*:*:*:*:*", Range: r}
	}
	older := row("*", "*", VersionRange{StartIncl: "10.0.0", EndExcl: "10.0.12"})
	for _, c := range []struct {
		name, display string
		rows          []Affected
		want          string
	}{
		{"NVD lists it", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{older, row("11.0.0", "preview1", VersionRange{}), row("11.0.0", "preview2", VersionRange{})}, "found"},
		{"NVD lists other ones", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{older, row("11.0.0", "preview1", VersionRange{}), row("11.0.0", "rc1", VersionRange{})}, "asked"},
		{"the release beside the listed ones", "Quillstore 11.0.0 (x64)", []Affected{older, row("11.0.0", "preview1", VersionRange{}), row("11.0.0", "preview2", VersionRange{})}, "closed"},
		{"a range of early builds that holds it", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{row("*", "*", VersionRange{StartIncl: "11.0.0-preview.1", EndIncl: "11.0.0-rc.2"})}, "found"},
		{"a range of later early builds", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{row("*", "*", VersionRange{StartIncl: "11.0.0-preview.3", EndExcl: "11.0.0"})}, "closed"},
		{"a range from the release on", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{older, row("*", "*", VersionRange{StartIncl: "11.0.0", EndExcl: "11.0.5"})}, "found"},
		{"ranges of other lines", "Quillstore 11.0.0 Preview 2 (x64)", []Affected{older}, "closed"},
	} {
		s := formsLine("agent", "Quillstack", c.display, "11.0.0.36331")
		s.Product = "Quillstore"
		if got := earlyRead(t, s, formsVuln("CVE-2026-0014", "", "", c.rows...)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// the update is the release it came before, unless that is listed too
	rows := []Affected{older, row("11.0.0", "preview1", VersionRange{}), row("11.0.0", "preview2", VersionRange{})}
	for _, c := range []struct {
		ver  string
		rows []Affected
		want Fix
	}{
		{"11.0.0.36331", rows, Fix{Kind: FixUpdate, Version: "11.0.0"}},
		{"11.0.0-preview.2", rows, Fix{Kind: FixUpdate, Version: "11.0.0"}},
		{"11.0.0.36331", append(rows[:3:3], row("11.0.0", "-", VersionRange{})), Fix{Kind: FixUnknown}},
	} {
		s := formsLine("agent", "Quillstack", "Quillstore 11.0.0 Preview 2 (x64)", c.ver)
		s.Product = "Quillstore"
		if got := FixOf(formsAsset(s), s, formsVuln("CVE-2026-0014", "", "", c.rows...)); got != c.want {
			t.Errorf("%s with %d rows: fix %+v, want %+v", c.ver, len(c.rows), got, c.want)
		}
	}
}

// An early build whose numbers are past a fix of its own major line has it, as the release would; near a bound, or on a major line of its own, its
// place says nothing.
func TestMatch_AnEarlyBuildPastAFix(t *testing.T) {
	t.Parallel()
	rows := func(start, end string) []Affected {
		return []Affected{{CPE: "cpe:2.3:a:quillstack:quillstore:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: start, EndExcl: end}}}
	}
	for _, c := range []struct {
		name, ver string
		rows      []Affected
		want      string
	}{
		{"of a later release", "1.150.0-beta", rows("", "1.141.3"), "closed"},
		{"of a later release, the range from version 0", "1.150.0-rc.2", rows("0", "1.141.3"), "closed"},
		{"of the release after the fix", "1.141.4-beta", rows("1.0.0", "1.141.3"), "closed"},
		{"of the fix", "1.141.3-beta", rows("1.0.0", "1.141.3"), "found"},
		{"of the release the range starts at", "1.150.0-beta", rows("1.150.0", "1.150.4"), "asked"},
		{"of a new major line", "3.0.0-RC3", rows("", "2.10.40"), "asked"},
		{"of the release a row that only says affected starts at", "2.0.0-preview.8", append(rows("2.0.1", "2.0.9"),
			Affected{CPE: "cpe:2.3:*:quillstack:quillstore:*:*:*:*:*:*:*:*", AffectedOnly: true, CNARow: true, Range: VersionRange{StartIncl: "2.0.0", EndExcl: "2.0.9"}}), "asked"},
		{"inside the range", "1.140.0-beta", rows("1.0.0", "1.141.3"), "found"},
	} {
		s := formsLine("agent", "Quillstack", "Quillstore", c.ver)
		if got := earlyRead(t, s, formsVuln("CVE-2026-0012", "", "", c.rows...)); got != c.want {
			t.Errorf("%s (%s): %s, want %s", c.name, c.ver, got, c.want)
		}
	}
}

// Mozilla's early builds are of the normal release, never of an ESR, whatever name the program has.
func TestMozillaEdition_EarlyBuilds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ display, ver, want string }{
		{"Firefox Developer Edition (x64 en-US)", "151.0", mozillaPlain},
		{"Firefox Developer Edition (x64 en-US)", "153.0", mozillaPlain}, // an ESR major
		{"Mozilla Firefox (x64 en-US)", "153.0", ""},
		{"Mozilla Firefox (x64 en-US)", "147.0b1", mozillaPlain},
		{"Mozilla Firefox (x64 en-US)", "153.0b4", mozillaPlain},
		{"Mozilla Firefox (x64 en-US)", "153.0rc1", ""}, // the candidate of both
		{"Mozilla Thunderbird Beta (x64 en-US)", "162.0", mozillaPlain},
		{"Mozilla Firefox ESR (x64 en-US)", "140.17.0", mozillaESR},
		{"Mozilla Thunderbird (x64 en-US)", "166.1.0", mozillaESR}, // an ESR later than the ones the table lists
		{"Mozilla Thunderbird (x64 en-US)", "147.1.0", ""},
	} {
		if got, _ := mozillaEdition(c.display, c.ver); got != c.want {
			t.Errorf("%s %s: edition %q, want %q", c.display, c.ver, got, c.want)
		}
	}
	rows := []Affected{
		{CPE: "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", Range: VersionRange{EndExcl: "157.0"}},
		{CPE: "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", Range: VersionRange{StartIncl: "140.0", EndExcl: "140.17.0"}},
	}
	s := formsLine("agent", "Mozilla", "Firefox Developer Edition (x64 en-US)", "151.0")
	if got := earlyRead(t, s, formsVuln("CVE-2026-0013", "", "", rows...)); got != "found" {
		t.Errorf("Firefox Developer Edition 151.0: %s, want found (a further name of the line finds the product's rule)", got)
	}
}
