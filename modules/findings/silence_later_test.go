package findings

import (
	"testing"
	"time"
)

// A package its distribution built, of which the fresh data says nothing for the CVE, is ruled out once the upstream release it
// carries is past every stated fix; every guard keeps it asked.
func TestSilence_ADistributionsPackagePastTheUpstreamFix(t *testing.T) {
	t.Parallel()
	const cpe = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
	sw := func(full string) Software {
		return silPkg("s-1", "Acme", "Widget", "2.0", full, "acme-widget", "acme|widget")
	}
	cve := func(end string, rows []DistroFix, also ...string) Vuln {
		v := silCVE("CVE-2026-63001", true, Affected{CPE: cpe, Range: VersionRange{EndExcl: end}, VendorCNA: true})
		// published within the triage grace, so the data's silence alone rules nothing out (INV-14)
		v.Vendor, v.Product, v.Source, v.Published, v.Distro = "Acme", "Widget", "cisa-kev", silContent.Add(-time.Hour), rows
		return silFresh(v, also...)
	}
	other := []DistroFix{silRow("ubuntu", "26.04", "acme-other", "fixed", "1-1ubuntu1")}
	older := []DistroFix{silRow("ubuntu", "24.04", "acme-widget", "fixed", "1.8-1ubuntu0.1")}
	const out = "ruled out line_after_fix"
	for _, c := range []struct {
		name string
		full string
		v    Vuln
		out  bool
	}{
		{"not listed", "2.0-1ubuntu3", cve("1.9", nil), true},
		{"other packages only", "2.0-1ubuntu3", cve("1.9", other), true},
		{"other releases only", "1:2.0-1ubuntu3", cve("1.9", older), true},
		{"a patch level reads as its release", "2.0p1-1ubuntu3", cve("2.0", nil), true},
		{"a repack's mark", "2.0+dfsg-1ubuntu3", cve("1.9", nil), true},
		{"below the fix", "2.0-1ubuntu3", cve("2.1", nil), false},
		{"a triage", "2.0-1ubuntu3", cve("1.9", []DistroFix{silRow("ubuntu", "26.04", "acme-widget", distroTriage, "")}), false},
		{"a pre-release", "2.0~rc1-1ubuntu3", cve("1.9", nil), false},
		{"a distribution's own numbering", "20240101ubuntu1", cve("1.9", nil), false},
		{"another release patched the same upstream release higher", "2.0-1ubuntu3",
			cve("1.9", []DistroFix{silRow("ubuntu", "24.04", "acme-widget", "fixed", "2.0-1ubuntu9")}), false},
		{"data not fresh", "2.0-1ubuntu3", func() Vuln { v := cve("1.9", nil); v.DistroFresh = nil; return v }(), false},
		{"release not listed by the files", "2.0-1ubuntu3", func() Vuln {
			v := cve("1.9", nil)
			f := v.DistroFresh["ubuntu"]
			f.Releases = []string{"24.04"}
			v.DistroFresh["ubuntu"] = f
			return v
		}(), false},
		{"rows kept for other packages", "2.0-1ubuntu3", func() Vuln {
			v := cve("1.9", nil)
			v.DistroKept = map[string][]string{"ubuntu": {"acme-other"}}
			return v
		}(), false},
	} {
		a := Asset{ID: "d-1", Name: "host-01", OS: silUbuntu, AgentOS: silUbuntu, Software: []Software{sw(c.full)}}
		got := silOutcome(t, a, []Vuln{c.v})[c.v.CVE]
		if (got == out) != c.out {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

// A version past every listed one, no fix named, whose release line first came out 180 days or more after the CVE is ruled out,
// unless any row of the product, of any origin, may reach it. The pair opens nothing and an open finding of it is held.
func TestSilence_AReleaseLineOutLongAfterTheCVE(t *testing.T) {
	t.Parallel()
	published := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	ref := ProductRef{Vendor: "acme", Product: "widget"}
	cve := func(after int, ends ...ProductEnds) Vuln {
		v := silCVE("CVE-2025-64001", false, silExact(false, "cpe:2.3:a:acme:widget:3.4.2:*:*:*:*:*:*:*")...)
		v.Vendor, v.Product, v.Source, v.Published = "Acme", "Widget", "cisa-kev", published
		v.Releases = relLines("acme", "widget", ReleaseLine{Line: "3", Released: published.AddDate(-2, 0, 0)},
			ReleaseLine{Line: "4", Released: published.AddDate(0, 0, after)})
		v.Ends = ends
		return v
	}
	ended := ProductEnds{Product: ref, UpTo: []string{"3.4.2"}}
	for _, c := range []struct {
		name string
		ver  string
		v    Vuln
		out  bool
	}{
		{"181 days", "4.0.1", cve(181, ended), true},
		{"180 days", "4.0.1", cve(180, ended), true},
		{"179 days", "4.0.1", cve(179, ended), false},
		{"the ends were not read", "4.0.1", cve(181), false},
		{"another origin's open row", "4.0.1", cve(181, ProductEnds{Product: ref, UpTo: []string{"3.4.2"}, Open: true}), false},
		{"another origin's row reaches the version", "4.0.1", cve(181, ProductEnds{Product: ref, UpTo: []string{"3.4.2", "4.0.1"}}), false},
		{"another origin's fix above the version", "4.0.1", cve(181, ProductEnds{Product: ref, Before: []string{"4.2.0"}, UpTo: []string{"3.4.2"}}), false},
		{"a bound that does not compare", "4.0.1", cve(181, ProductEnds{Product: ref, UpTo: []string{"3.4.2", "nightly"}}), false},
		{"the version's line came before", "3.5.0", cve(181, ended), false},
	} {
		a := Asset{ID: "d-1", Name: "host-01", Software: []Software{silProgram("s-1", "Acme Widget", "Acme", "Widget", c.ver, "acme|widget")}}
		got := silOutcome(t, a, []Vuln{c.v})[c.v.CVE]
		if (got == "ruled out line_after_fix") != c.out {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	w := newSilWorld(t, "", silProgram("s-1", "Acme Widget", "Acme", "Widget", "3.4.2", "acme|widget"))
	if fs, _ := w.pass(t, cve(181, ended)); len(fs) != 1 || fs[0].State != StateOpen {
		t.Fatalf("setup: %+v", fs)
	}
	w.dev.Software[0].Version = "4.0.1"
	fs, _ := w.pass(t, cve(181, ended))
	if len(fs) != 1 || fs[0].State != StateOpen || fs[0].held() != CauseLineAfterFix {
		t.Fatalf("an open finding is held, never closed: %+v (held %q)", fs, fs[0].held())
	}
}

// An end names a whole release: Java 8 Update 340 is not past "1.8.0" because the row beside it names update 333.
func TestLineCameLater_AnEndIsAWholeRelease(t *testing.T) {
	t.Parallel()
	published := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	v := Vuln{Published: published, Ends: []ProductEnds{{Product: ProductRef{Vendor: "oracle", Product: "jre"}, UpTo: []string{"1.7.0", "1.8.0"}}},
		Releases: relLines("oracle", "jre", ReleaseLine{Line: "8", Released: published.AddDate(1, 0, 0)}, ReleaseLine{Line: "21", Released: published.AddDate(1, 0, 0)})}
	own := silExact(false, "cpe:2.3:a:oracle:jre:1.8.0:update333:*:*:*:*:*:*")
	if _, _, ok := lineCameLater(v, own, "8.0.3400.10"); ok {
		t.Error("Java 8 Update 340 was ruled out by a row of Java 8")
	}
	if line, _, ok := lineCameLater(v, own, "21.0.8"); !ok || line != "21" {
		t.Errorf("Java 21: line %q, ok %v", line, ok)
	}
}

// Thunderbird takes its release numbers from Firefox, whose lines alone the release-date source lists: a line of it is no earlier than Firefox's.
func TestLineCameLater_ThunderbirdByFirefoxsDays(t *testing.T) {
	t.Parallel()
	published := time.Date(2010, 10, 28, 0, 0, 0, 0, time.UTC)
	mail := Affected{CPE: "cpe:2.3:a:mozilla:thunderbird:3.1.5:*:*:*:*:*:*:*"}
	v := Vuln{Published: published, Affected: []Affected{mail}, Ends: []ProductEnds{{Product: mozillaMail, UpTo: []string{"3.0.9", "3.1.5"}}},
		Releases: []ProductReleases{{Product: mozillaBrowser, Lines: []ReleaseLine{{Line: "4", Released: published.AddDate(0, 5, 0)}, {Line: "162", Released: published.AddDate(16, 1, 0)}}}}}
	if line, _, ok := lineCameLater(v, v.Affected, "162.0"); !ok || line != "162" {
		t.Errorf("162.0: %q %v", line, ok)
	}
	if _, _, ok := lineCameLater(v, v.Affected, "4.0"); ok {
		t.Error("4.0 came out within months of the CVE")
	}
	v.Releases[0].Product = ProductRef{Vendor: "acme", Product: "browser"}
	if _, _, ok := lineCameLater(v, v.Affected, "162.0"); ok {
		t.Error("another product's days")
	}
}
