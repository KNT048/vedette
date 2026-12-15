package findings

import (
	"slices"
	"strings"
	"testing"
)

// A vendor's release-line statement as the closing gate reads it: a fix or a last affected release on the line, in the product's
// version scheme where it reads both (Oracle's Java releases: "8.0.5010.8" is 8u501, past 1.8.0_491; a patch build counts only where the
// bound states one); a line the vendor states unaffected; and a convention for lines the source does not list, which no document
// states about this line, held with line_not_stated.
func TestGateLine_StatementsInTheProductsScheme(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-46917"
	rows := []LineRow{oracleRow("8", "affected", "1.8.0_491", true), oracleRow("11", "affected", "11.0.31", true), oracleRow("21", "unaffected", "", false)}
	patchRows := []LineRow{oracleRow("8", "affected", "1.8.0_511-b33", true)}
	stated21 := []LineRow{oracleRow("21", "unaffected", "", true)}
	for _, c := range []struct {
		name     string
		sw       Software
		rows     []LineRow
		would    string
		cause    GateCause
		producer string
	}{
		{"8u501 past the newest affected 8u491", javaRow("Java 8 Update 501 (64-bit)", "8.0.5010.8"), rows, "not_affected", "", prodLineFixed},
		{"11.0.32 past 11.0.31", javaRow("Java SE Development Kit 11.0.32", "11.0.32"), rows, "not_affected", "", prodLineFixed},
		{"8u511 b34 past the patch build b33", javaRow("Java 8 Update 511 (64-bit)", "8.0.5110.34"), patchRows, "not_affected", "", prodLineFixed},
		{"8u521 past 8u511 b33", javaRow("Java 8 Update 521 (64-bit)", "8.0.5210.8"), patchRows, "not_affected", "", prodLineFixed},
		{"line 21 stated unaffected", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), stated21, "not_affected", "", prodLineUnaffected},
		{"line 21 by the convention", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), rows, "undecided", CauseLineNotStated, prodLineConvention},
	} {
		v := Vuln{CVE: cve, Published: oracleDay, NVDAnswered: true, Lines: c.rows, LineCovers: []LineCover{oracleCover}}
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{c.sw}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		in.shadow = true
		m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
		if out != outNotAffected || m.gate == nil {
			t.Fatalf("%s: the line statement no longer rules it out (%v)", c.name, out)
		}
		would, cause, producer := gateWould(a, s, in, v, []*gateShadow{m.gate})
		if would != c.would || cause != c.cause || producer != c.producer {
			t.Errorf("%s: gate %s (%s) by %s, want %s (%s) by %s", c.name, would, cause, producer, c.would, c.cause, c.producer)
		}
	}
}

// Parts of Java the line's build does not ship, as the closing gate reads them: a not_shipped proof of the line source, about this one
// installation (its key: the build is the one the line's own name names), every version of it, from the line the build fact holds from
// (Corretto: line 11 on). It closes an exploited CVE too: the source's own word on where the flaw is, a build fact with its page, and
// the build read from the line's name, never from a version.
func TestGateLine_PartsTheBuildDoesNotShip(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, part, cve string
		sw              Software
		lines           []string
	}{
		{"Temurin 21, Oracle's installer", "Install", "CVE-2026-62574", javaRow("Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"), nil},
		{"Corretto 21, JavaFX from line 11 on", "JavaFX", "CVE-2023-41993", javaRow("Amazon Corretto 21.0.7.6.1", "21.0.7"), []string{"21"}},
	} {
		for _, exploited := range []bool{false, true} {
			v := Vuln{CVE: c.cve, Published: oracleDay, NVDAnswered: true, Lines: []LineRow{oracleRow("8", "affected", "1.8.0_491", true)},
				LineCovers: []LineCover{partsCover(c.part)}}
			if exploited {
				v.Vendor, v.Product, v.Source = "Oracle", "Java SE", "cisa-kev"
			}
			a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{c.sw}}
			s := a.Software[0]
			in := swInfoOn(s, a)
			in.shadow = true
			m, out := matchOne(a, s, in, v, false, nil, true, lineNow)
			if out != outNotAffected || m.gate == nil || len(m.gate.proofs) != 1 {
				t.Fatalf("%s: the parts no longer rule it out (%v)", c.name, out)
			}
			p := m.gate.proofs[0]
			if p.Kind != ProofNotShipped || p.Src.Format != FormatLineSource || p.Scope.Install != storedLine(s.ID) || !p.Scope.Versions.Every ||
				!slices.Equal(p.Scope.Versions.Lines, c.lines) || !strings.Contains(p.Note, "do not include") {
				t.Errorf("%s: proof %+v", c.name, p)
			}
			if would, cause, producer := gateWould(a, s, in, v, []*gateShadow{m.gate}); would != "not_affected" || producer != prodLineNotShipped {
				t.Errorf("%s, exploited=%v: gate %s (%s) by %s", c.name, exploited, would, cause, producer)
			}
		}
	}
}

// A not_shipped proof closes only the installation it names, only as a line source states it, only for every version: one about
// another line of the same product (a sibling Oracle JDK beside Temurin) is another installation, one that names none or names some
// versions only is not that kind of proof, and another format cannot state it. Not a statement about versions, it also closes a
// pre-release channel's build, and an exploited CVE.
func TestGate_NotShippedProvesOnlyItsInstallation(t *testing.T) {
	t.Parallel()
	java := ProductRef{Vendor: "oracle", Product: "jdk"}
	in := Installation{Device: "pc", Line: "java", InstallKey: "java", Product: []ProductRef{java}, Origin: Origin{Kind: OriginUpstream},
		Version: VersionValue{Scheme: SchemeGeneric, Raw: "21.0.7"}, ReleaseLine: "21"}
	proof := func(f Format, install string, vs VersionSet) Proof {
		return Proof{Kind: ProofNotShipped, CVE: mCVE, Says: SaysNotAffected, Src: ProofSource{Format: f, Ref: "https://www.oracle.com/a"},
			Scope: Scope{Product: java, Origin: OriginSet{Upstream: true}, Versions: vs, Platform: PlatformSet{Any: true}, Install: install}}
	}
	every := VersionSet{Every: true}
	for _, c := range []struct {
		name      string
		p         Proof
		in        func(Installation) Installation
		exploited bool
		state     GateState
		cause     GateCause
	}{
		{"its installation", proof(FormatLineSource, "java", every), nil, false, GateNotAffected, ""},
		{"its installation, exploited", proof(FormatLineSource, "java", every), nil, true, GateNotAffected, ""},
		{"its installation, line 21 named", proof(FormatLineSource, "java", VersionSet{Every: true, Lines: []string{"21"}}), nil, false, GateNotAffected, ""},
		{"a pre-release channel's build", proof(FormatLineSource, "java", every), func(i Installation) Installation { i.Channel = "ea"; return i }, false, GateNotAffected, ""},
		{"a sibling line", proof(FormatLineSource, "java", every), func(i Installation) Installation { i.Line, i.InstallKey = "java-2", "java-2"; return i }, false, GateUndecided, CauseOtherInstallation},
		{"another line than the one named", proof(FormatLineSource, "java", VersionSet{Every: true, Lines: []string{"8"}}), nil, false, GateUndecided, CauseLineNotStated},
		{"no installation named", proof(FormatLineSource, "", every), nil, false, GateUndecided, CauseKindNotAllowed},
		{"some versions only", proof(FormatLineSource, "java", VersionSet{Scheme: SchemeGeneric, Ranges: []Span{{From: "21.0.0"}}}), nil, false, GateUndecided, CauseKindNotAllowed},
		{"every version but some", proof(FormatLineSource, "java", VersionSet{Every: true, AllExceptListed: true, Exact: []string{"21.0.1"}}), nil, false, GateUndecided, CauseKindNotAllowed},
		{"stated in CSAF", proof(FormatCSAF, "java", every), nil, false, GateUndecided, CauseKindNotAllowed},
		{"stated in a CVE record", proof(FormatCVE5, "java", every), nil, false, GateUndecided, CauseKindNotAllowed},
	} {
		inst := in
		if c.in != nil {
			inst = c.in(in)
		}
		if d := Gate(mCVE, inst, []Proof{c.p}, nil, c.exploited); d.State != c.state || d.Cause != c.cause {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, d.State, d.Cause, c.state, c.cause)
		}
	}
}
