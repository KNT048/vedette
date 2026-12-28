package findings

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	catalogdata "github.com/knt048/vedette/content/catalog"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// openjdkCover is the OpenJDK advisories' cover of a CVE as feeds gives it: listed last_affected per train, absent unknown, and the
// builds of the shipped line-sources.json (the builds it speaks for: OpenJDK's source built by a vendor whose numbering is known, not
// Oracle's own; those it may call fixed: the same without Corretto), so a change of that data is tested here too.
var (
	openjdkDay   = time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	openjdkCover = func() LineCover {
		var f struct {
			Sources []struct {
				Source     string   `json:"source"`
				Builds     []string `json:"builds"`
				OnlyBuilds []string `json:"only_builds"`
			} `json:"sources"`
		}
		if err := json.Unmarshal(catalogdata.LineSources, &f); err != nil {
			panic(err)
		}
		c := LineCover{Source: "openjdk-advisories", Product: "oracle|java se", Ref: "https://openjdk.org/groups/vulnerability/advisories/2026-11-17",
			Name: "The OpenJDK Vulnerability Group", StatedAt: openjdkDay, Absent: "unknown", Listed: "last_affected"}
		for _, s := range f.Sources {
			if s.Source == c.Source {
				c.Builds, c.OnlyBuilds = s.Builds, s.OnlyBuilds
			}
		}
		return c
	}()
)

// openjdkRPM is a Red Hat family package of OpenJDK the match reads as its upstream build (no package release: as a person might enter
// it, or another party's rpm).
func openjdkRPM(pkg, display, version string) Software {
	return Software{ID: "s-rpm", Display: display, Vendor: "Oracle", Product: "Java SE", Version: version, Source: "agent", PkgSource: pkg, KevKeys: []string{"oracle|java se"}}
}

func openjdkRow(line, status, last string) LineRow {
	return LineRow{Source: openjdkCover.Source, Product: openjdkCover.Product, Line: line, Status: status, LastAffected: last, Explicit: true}
}

// vendorDeb is a vendor's own .deb of Java on Ubuntu as an agent reads it: the row keeps the product's name ("Java SE"), the build is
// in the package's name, the maintainer is the vendor's.
func vendorDeb(pkg, version, full, maint string) Software {
	s := silPkg("s-jdk", "Oracle", "Java SE", version, full, pkg, "oracle|java se")
	s.Meta = observe.PkgMeta{Maint: maint}
	return s
}

// The OpenJDK advisories decide the builds of OpenJDK's source by their trains: a version up to a train's newest affected release is
// affected, one past it fixed for the builds numbered as OpenJDK numbers (Corretto puts its build in the fourth number: fixed when the release
// before it is past), a train the advisory names and the CVE does not mark not affected, a train it does not name nothing. Oracle's own build and a
// build no name tells are not theirs to decide, nor a distribution's own package; a version written with fewer numbers than the
// release it is compared with decides nothing.
func TestLineJudge_OpenJDKAdvisories(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-91001"
	rows := []LineRow{openjdkRow("8", "affected", "1.8.0_504"), openjdkRow("11", "unaffected", ""), openjdkRow("17", "affected", "17.0.20.1"),
		openjdkRow("21", "affected", "21.0.12.1")}
	oob := []LineRow{openjdkRow("17", "affected", "17.0.21.0.3")}
	temurinDeb := func(v, full string) Software { return vendorDeb("temurin-17-jre", v, full, "eclipse.org") }
	for _, tc := range []struct {
		name string
		os   string
		sw   Software
		rows []LineRow
		want lineVerdict
		out  outcome
	}{
		{"Temurin deb 17.0.21.1.0 past 17.0.20.1: fixed", vbNoble, temurinDeb("17.0.21.1.0+2", "17.0.21.1.0+2-0"), rows, lineFixed, outNotAffected},
		{"Temurin deb 17.0.21.1.0 past the out-of-band 17.0.21.0.3: fixed", vbNoble, temurinDeb("17.0.21.1.0+2", "17.0.21.1.0+2-0"), oob, lineFixed, outNotAffected},
		{"Temurin deb 17.0.20.1.0: affected", vbNoble, temurinDeb("17.0.20.1.0+1", "17.0.20.1.0+1-0"), rows, lineAffected, outMatch},
		{"Temurin deb 17.0.21.0.0 below the out-of-band 17.0.21.0.3: affected", vbNoble, temurinDeb("17.0.21.0.0+9", "17.0.21.0.0+9-0"), oob, lineAffected, outMatch},
		{"Zulu deb 17.0.21.1: fixed", vbNoble, vendorDeb("zulu17-ca", "17.0.21.1", "17.0.21.1-1", "azul.com"), rows, lineFixed, outNotAffected},
		{"Microsoft deb 17.0.21: fixed", vbNoble, vendorDeb("msopenjdk-17", "17.0.21", "17.0.21-1", "microsoft.com"), rows, lineFixed, outNotAffected},
		{"Corretto deb 17.0.20.8: past by its number, never fixed by OpenJDK's", vbNoble,
			vendorDeb("java-17-amazon-corretto-jdk", "17.0.20.8", "1:17.0.20.8-1", "amazon.com"), rows, lineNone, outNone},
		{"Corretto deb 17.0.21.10: the release before its build is past 17.0.20.1: fixed", vbNoble,
			vendorDeb("java-17-amazon-corretto-jdk", "17.0.21.10", "1:17.0.21.10-1", "amazon.com"), rows, lineFixed, outNotAffected},
		{"Corretto deb 17.0.21.10 beside the out-of-band 17.0.21.0.3: its build is not that number", vbNoble,
			vendorDeb("java-17-amazon-corretto-jdk", "17.0.21.10", "1:17.0.21.10-1", "amazon.com"), oob, lineNone, outNone},
		{"Corretto 8 on Windows 1.8.0.514, update 514: fixed", "", javaRow("Amazon Corretto 8", "1.8.0.514"), rows, lineFixed, outNotAffected},
		{"Corretto deb 17.0.19.7: affected", vbNoble, vendorDeb("java-17-amazon-corretto-jdk", "17.0.19.7", "1:17.0.19.7-1", "amazon.com"), rows, lineAffected, outMatch},
		{"Temurin on Windows 17.0.20 (17.0.20.1+1 shown as 17.0.20): nothing", "", javaRow("Eclipse Temurin JDK with Hotspot 17.0.20.1+1 (x64)", "17.0.20"), rows, lineNone, outNone},
		{"Temurin on Windows 17.0.19: affected", "", javaRow("Eclipse Temurin JDK with Hotspot 17.0.19+10 (x64)", "17.0.19"), rows, lineAffected, outMatch},
		{"Temurin on Windows 21.0.13: fixed", "", javaRow("Eclipse Temurin JDK with Hotspot 21.0.13+11 (x64)", "21.0.13"), rows, lineFixed, outNotAffected},
		{"Temurin 11: a train the advisory names and leaves empty", "", javaRow("Eclipse Temurin JDK with Hotspot 11.0.20+8 (x64)", "11.0.20"), rows, lineUnaffected, outNotAffected},
		{"Temurin 25: a train the advisory does not name", "", javaRow("Eclipse Temurin JDK with Hotspot 25.0.1+8 (x64)", "25.0.1"), rows, lineNone, outNone},
		{"Temurin 8u512 past 8u504: fixed", "", javaRow("Eclipse Temurin JDK with Hotspot 8u512-b07 (x64)", "1.8.0_512"), rows, lineFixed, outNotAffected},
		{"Oracle's own JDK: OpenJDK's word is not Oracle's", "", javaRow("Java(TM) SE Development Kit 17.0.21 (64-bit)", "17.0.21"), rows, lineNone, outNone},
		{"Oracle's own JDK 11.0.20, a train the advisory leaves empty: still not OpenJDK's to say", "", javaRow("Java(TM) SE Development Kit 11.0.20 (64-bit)", "11.0.20"), rows, lineNone, outNone},
		{"Oracle's own JDK 17.0.19, below the train's release: still not OpenJDK's to say", "", javaRow("Java(TM) SE Development Kit 17.0.19 (64-bit)", "17.0.19"), rows, lineNone, outNone},
		{"a build no name tells", "", javaRow("Java SE", "17.0.21"), rows, lineNone, outNone},
		{"a build no name tells, 11.0.20 on a train left empty", "", javaRow("Java SE", "11.0.20"), rows, lineNone, outNone},
		// the Red Hat family's packages write the build as a fifth number (17.0.21.0.9 is 17.0.21 build 9), and a name of OpenJDK alone
		// says nothing of its numbering (ojdkbuild writes 11.0.15.9): neither is a build the advisories speak for
		{"a Red Hat family rpm read as its upstream build: its numbering is not OpenJDK's", "", openjdkRPM("java-17-openjdk", "Java SE", "17.0.21.0.9"), oob, lineNone, outNone},
		{"the same rpm named by its package", "", openjdkRPM("java-17-openjdk", "java-17-openjdk-headless", "17.0.21.0.9"), oob, lineNone, outNone},
		{"a program named OpenJDK alone", "", javaRow("OpenJDK 17.0.21", "17.0.21"), oob, lineNone, outNone},
		{"Ubuntu's own OpenJDK package: the distribution decides", vbNoble, vbOpenJDK("17.0.21.1+2-1~24.04.1", "ubuntu.com"), rows, lineNone, outNone},
	} {
		v := Vuln{CVE: cve, Published: openjdkDay.AddDate(0, 0, -1), NVDAnswered: true, Lines: tc.rows, LineCovers: []LineCover{openjdkCover}}
		a := Asset{ID: "d-1", Name: "host-01", OS: tc.os, AgentOS: tc.os, Software: []Software{tc.sw}}
		s := a.Software[0]
		in := swInfoOn(s, a)
		if got := lineJudge(a, s, in, v).verdict; got != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, got, tc.want)
		}
		base := v
		base.Lines, base.LineCovers = nil, nil
		_, without := matchOne(a, s, in, base, false, nil, true, lineNow)
		want := tc.out
		if tc.want == lineNone {
			want = without
		}
		if _, got := matchOne(a, s, in, v, false, nil, true, lineNow); got != want {
			t.Errorf("%s: outcome %v, want %v", tc.name, got, want)
		}
	}
}

// Oracle's statement and the OpenJDK advisories are both the vendor's word: on a Temurin build they disagree, the affected side wins;
// on Oracle's own build only Oracle's counts.
func TestLineJudge_OpenJDKBesideOracle(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-91002"
	rows := []LineRow{openjdkRow("17", "affected", "17.0.20.1"), oracleRow("17", "affected", "17.0.21", true)}
	v := Vuln{CVE: cve, Published: openjdkDay.AddDate(0, 0, -1), NVDAnswered: true, Lines: rows, LineCovers: []LineCover{openjdkCover, oracleCover}}
	for _, tc := range []struct {
		name string
		sw   Software
		want lineVerdict
	}{
		{"Temurin 17.0.21: OpenJDK says fixed, Oracle's number says affected", javaRow("Eclipse Temurin JDK with Hotspot 17.0.21+9 (x64)", "17.0.21"), lineAffected},
		{"Oracle 17.0.21: Oracle's word alone", javaRow("Java(TM) SE Development Kit 17.0.21 (64-bit)", "17.0.21"), lineAffected},
		{"Oracle 17.0.22: fixed by Oracle's word", javaRow("Java(TM) SE Development Kit 17.0.22 (64-bit)", "17.0.22"), lineFixed},
	} {
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{tc.sw}}
		s := a.Software[0]
		r := lineJudge(a, s, swInfoOn(s, a), v)
		if r.verdict != tc.want {
			t.Errorf("%s: verdict %d, want %d", tc.name, r.verdict, tc.want)
		}
		if tc.want == lineAffected && tc.name[:7] == "Temurin" && r.cover.Source != "oracle-cpu-csaf" {
			t.Errorf("%s: decided by %s", tc.name, r.cover.Source)
		}
	}
}

// A version written with fewer numbers than a bound and equal to it on every number it has is neither inside nor past the bound, for
// every line source; any other version compares as before.
func TestLineContains_ShortVersion(t *testing.T) {
	t.Parallel()
	java := mustProduct(t, "openjdk")
	for _, tc := range []struct {
		ver  string
		row  LineRow
		want Tri
	}{
		{"17.0.20", LineRow{LastAffected: "17.0.20.1"}, Unknown},
		{"17.0.21", LineRow{LastAffected: "17.0.21.0.3"}, Unknown},
		{"17.0.19", LineRow{LastAffected: "17.0.20.1"}, Yes},
		{"17.0.21", LineRow{LastAffected: "17.0.20.1"}, No},
		{"17.0.20.1", LineRow{LastAffected: "17.0.20.1"}, Yes},
		{"17.0.20.2", LineRow{LastAffected: "17.0.20.1"}, No},
		{"17.0.20", LineRow{LastAffected: "17.0.20"}, Yes},
		{"17.0.20", LineRow{Introduced: "17.0.20.1", Fixed: "17.0.25"}, Unknown},
		{"17.0.26", LineRow{Introduced: "17.0.20.1", Fixed: "17.0.25"}, No},
		{"1.8.0_511", LineRow{LastAffected: "1.8.0_511-b33"}, Yes}, // a patch build, not a shorter release: as before
	} {
		if got := lineContains(java, tc.row, tc.ver); got != tc.want {
			t.Errorf("%s in %+v: %v, want %v", tc.ver, tc.row, got, tc.want)
		}
	}
	node := mustProduct(t, "nodejs")
	if got := lineContains(node, LineRow{Introduced: "22.0.0", Fixed: "22.12.1"}, "22.12"); got != Unknown {
		t.Errorf("Node.js 22.12 against 22.12.1: %v", got)
	}
	if got := lineContains(node, LineRow{Introduced: "22.0.0", Fixed: "22.12.1"}, "22.11.0"); got != Yes {
		t.Errorf("Node.js 22.11.0: %v", got)
	}
}

func mustProduct(t *testing.T, id string) productid.Product {
	t.Helper()
	p, ok := productid.ByID(id)
	if !ok {
		t.Fatalf("no catalogue product %s", id)
	}
	return p
}

// Temurin's Windows name of a patch release, "Eclipse Temurin JDK with Hotspot 17.0.20.1+1", reads as 17.0.20.1 (the agent's intake and
// inventory read the release from the name through the catalogue): against the out-of-band advisory whose newest affected release is
// 17.0.20 it is past it, against 17.0.20.1 it is that release. A name that keeps three numbers would read 17.0.20, the release itself,
// and open a finding the patch release does not have.
func TestLineJudge_OpenJDKPatchReleaseName(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		display, want string
	}{
		{"Eclipse Temurin JDK with Hotspot 17.0.20.1+1 (x64)", "17.0.20.1"},
		{"Eclipse Temurin JDK with Hotspot 21.0.7+6 (x64)", "21.0.7"},
		{"Microsoft Build of OpenJDK with Hotspot 11.0.32.1+1 (x64)", "11.0.32.1"},
		{"Azul Zulu JDK 17.62.17 (17.0.20.1)", "17.0.20.1"},
		{"Amazon Corretto 17.0.16.8", "17.0.16"}, // Corretto's fourth number is its build: not read
		{"Java(TM) SE Development Kit 17.0.20 (64-bit)", "17.0.20"},
	} {
		p, ok := productid.Resolve(productid.Windows, tc.display, "", "")
		if !ok || p.Version != tc.want {
			t.Errorf("%q reads %q (%v), want %q", tc.display, p.Version, ok, tc.want)
		}
	}
	p, _ := productid.Resolve(productid.Windows, "Eclipse Temurin JDK with Hotspot 17.0.20.1+1 (x64)", "", "")
	sw := javaRow("Eclipse Temurin JDK with Hotspot 17.0.20.1+1 (x64)", p.Version)
	for _, tc := range []struct {
		last string
		want lineVerdict
	}{{"17.0.20", lineFixed}, {"17.0.20.1", lineAffected}} {
		v := Vuln{CVE: "CVE-2026-91003", Published: openjdkDay.AddDate(0, 0, -1), NVDAnswered: true, Lines: []LineRow{openjdkRow("17", "affected", tc.last)},
			LineCovers: []LineCover{openjdkCover}}
		a := Asset{ID: "pc", Name: "pc.example.com", Software: []Software{sw}}
		if got := lineJudge(a, sw, swInfoOn(sw, a), v).verdict; got != tc.want {
			t.Errorf("Temurin 17.0.20.1 against %s: verdict %d, want %d", tc.last, got, tc.want)
		}
	}
	if slices.Contains(openjdkCover.OnlyBuilds, "Oracle") || slices.Contains(openjdkCover.Builds, "Corretto") || len(openjdkCover.Builds) == 0 {
		t.Errorf("line-sources.json builds %v, only_builds %v", openjdkCover.Builds, openjdkCover.OnlyBuilds)
	}
}
