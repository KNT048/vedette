package findings

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

var formsNow = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func formsVuln(cve, vendor, product string, rows ...Affected) Vuln {
	vs := []Vuln{{CVE: cve, Vendor: vendor, Product: product, Published: formsNow.AddDate(0, -1, 0), DateAdded: formsNow.AddDate(0, -1, 0), Affected: rows,
		HasTemplate: true}} // as CVEs with a scan check: a finding on the product stays without a comparable version
	ParseCPEs(vs)
	return vs[0]
}

// sharePointVuln is an exploited CVE listed under a shorter name than the program calls itself, with NVD's rows under the longer one.
func sharePointVuln() Vuln {
	return formsVuln("CVE-2025-53770", "Microsoft", "SharePoint",
		Affected{CPE: "cpe:2.3:a:microsoft:sharepoint_server:2019:*:*:*:*:*:*:*"},
		Affected{CPE: "cpe:2.3:a:microsoft:sharepoint_server:*:*:*:*:subscription:*:*:*", Range: VersionRange{EndExcl: "16.0.18526.20508"}})
}

// zimbraVuln is an exploited CVE whose lists write one more word than the program does.
func zimbraVuln() Vuln {
	return formsVuln("CVE-2024-45519", "Synacor", "Zimbra Collaboration Suite (ZCS)",
		Affected{CPE: "cpe:2.3:a:synacor:zimbra_collaboration_suite:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "10.0.0", EndExcl: "10.0.9"}})
}

func formsLine(source, vendor, product, version string) Software {
	return Software{ID: "s-1", Display: product, Vendor: vendor, Product: product, Version: version, Source: source,
		KevKeys: []string{productid.Key(vendor, product)}}
}

func formsAsset(s Software) Asset { return Asset{ID: "a-1", Name: "box", Software: []Software{s}} }

func sharePointLine(release, version string) Software {
	return formsLine("agent", "Microsoft Corporation", "Microsoft SharePoint Server "+release, version)
}

func zimbraLine(version string) Software {
	return formsLine("manual", "Synacor", "Zimbra Collaboration", version)
}

// A program or picked line whose name differs from the list's by a release, an edition, what its installer writes after its version, its
// maker's longer name, or a project filed under its own name opens the finding.
func TestMatch_AFurtherNameOfTheLineOpensTheFinding(t *testing.T) {
	t.Parallel()
	row := func(vendor, product, end string) Vuln {
		return formsVuln("CVE-2026-0003", "", "", Affected{CPE: "cpe:2.3:a:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}})
	}
	for _, c := range []struct {
		name string
		s    Software
		v    Vuln
	}{
		{"a release year after the name", sharePointLine("2019", "16.0.10417.20027"), sharePointVuln()},
		{"an edition after the name", sharePointLine("Subscription Edition", "16.0.18526.20424"), sharePointVuln()},
		{"a last word the lists write", zimbraLine("10.0.8"), zimbraVuln()},
		{"words after the version", formsLine("agent", "Quillstack Inc.", "Quillstore 7.0.4 2008R2Plus SSL (64 bit)", "7.0.4"), row("quillstack", "quillstore", "7.0.14")},
		{"the maker's longer name", formsLine("agent", "Quillstack Web Services", "Fernwheel", "2.1.0"), row("quillstack", "fernwheel", "2.1.4")},
		{"a project under its own name", formsLine("agent", "Jo Doe", "Fernwheel Studio", "2.1.0"), row("fernwheelstudio", "fernwheel_studio", "2.1.4")},
		{"the list's word for the desktop build", formsLine("agent", "Quillstack Inc.", "Fernwheel", "2.1.0"), row("quillstack", "fernwheel_desktop", "2.1.4")},
		{"the maker's desktop app by the maker's name", formsLine("agent", "Quillstack Messenger, LLC", "Quillstack", "2.1.0"), row("quillstack", "quillstack-desktop", "2.1.4")},
	} {
		res := MatchAsset(formsAsset(c.s), []Vuln{c.v}, nil, formsNow)
		if got := newCVEs(res); !slices.Equal(got, []string{c.v.CVE}) {
			t.Errorf("%s: findings %v, want %s", c.name, got, c.v.CVE)
		}
		// every reader that picks the entries of a device takes the pair: a pair one of them leaves out is silent for good
		a := formsAsset(c.s)
		cpe, _ := c.v.Affected[0].cpe()
		cv, cp, _ := cpe.normNames()
		if !NewMatchScope([]Asset{a}, nil).Keep(cv, cp, false) {
			t.Errorf("%s: the scope does not ask the catalogue for %s:%s", c.name, cv, cp)
		}
		unlisted := c.v
		unlisted.Vendor, unlisted.Product = "", ""
		if got := newMatchSet([]Vuln{unlisted}).forDevice(a); len(got) != 1 {
			t.Errorf("%s: the pass does not compare the entry with the device", c.name)
		}
	}
	// a person who picks a product by its maker's name may mean the server
	if res := MatchAsset(formsAsset(formsLine("manual", "Quillstack", "Quillstack", "2.1.0")), []Vuln{row("quillstack", "quillstack-desktop", "2.1.4")}, nil, formsNow); len(res.New) != 0 {
		t.Errorf("a picked product: findings %v, want none", newCVEs(res))
	}
	// a finding whose version was compared under the longer name says how NVD writes the product
	res := MatchAsset(formsAsset(zimbraLine("10.0.8")), []Vuln{zimbraVuln()}, nil, formsNow)
	if len(res.New) != 1 || !strings.Contains(res.New[0].Evidence.Summary, "writes this product as synacor:zimbra_collaboration_suite;") {
		t.Errorf("the evidence does not say how NVD writes the product: %+v", res.New)
	}
	// and one a spelling alone reaches keeps the sentence for a spelling
	s := formsLine("agent", "Acme, Inc.", "Acme Widget Suite 12.1.3", "12.1.3")
	v := formsVuln("CVE-2024-0002", "", "", Affected{CPE: "cpe:2.3:a:acme:widget_suite:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "13.0"}})
	if n := foldNote(rowInfo(s, formsAsset(s)), v); !strings.Contains(n, "legal-form words") {
		t.Errorf("a line its spelling reaches says %q", n)
	}
}

// An exploited-list entry reaches a line by its further names, its vendor's "Multiple Products" by none.
func TestKeyedBy_AFurtherName(t *testing.T) {
	t.Parallel()
	s := formsLine("agent", "Quillstack Web Services", "Fernwheel Studio Community 2022", "2.1.0")
	keys := rowKeys(s, newSWInfo(s, ""))
	for _, c := range []struct {
		vendor, product string
		want            bool
	}{
		{"Quillstack", "Fernwheel Studio", true},
		{"Quillstack", "Fernwheel", false},
		{"Quillstack", "Multiple Products", false},
		{"Otherworks", "Fernwheel Studio", false},
	} {
		if got := keyedBy(keys, keyOf(Vuln{Vendor: c.vendor, Product: c.product})); got != c.want {
			t.Errorf("%s|%s: keyed %v, want %v", c.vendor, c.product, got, c.want)
		}
	}
}

// What a further name opened it also closes: after the update the line is not affected, proved by the rows that name it, and the closing
// gate lets the finding go; a release still inside the range keeps it.
func TestMatch_AFurtherNameClosesWhatItOpened(t *testing.T) {
	t.Parallel()
	store := func(version string) Software {
		return formsLine("agent", "Quillstack Inc.", "Quillstore "+version+" 2008R2Plus SSL (64 bit)", version)
	}
	storeVuln := formsVuln("CVE-2026-0004", "", "", Affected{CPE: "cpe:2.3:a:quillstack:quillstore:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "7.0.0", EndExcl: "7.0.14"}})
	for _, c := range []struct {
		name          string
		before, after Software
		fixed         bool
		v             Vuln
	}{
		{"words after the version", store("7.0.4"), store("7.0.14"), true, storeVuln},
		{"a last word the lists write", zimbraLine("10.0.8"), zimbraLine("10.0.9"), true, zimbraVuln()},
		{"another release inside the range", zimbraLine("10.0.7"), zimbraLine("10.0.8"), false, zimbraVuln()},
	} {
		open := MatchAsset(formsAsset(c.before), []Vuln{c.v}, nil, formsNow)
		if len(open.New) != 1 {
			t.Fatalf("%s: findings %+v, want one", c.name, open.New)
		}
		a, s := formsAsset(c.after), c.after
		res := MatchAsset(a, []Vuln{c.v}, map[string]bool{c.v.CVE: true}, formsNow)
		if gone := len(res.New)+len(res.Existing) == 0 && len(res.NotAffected) == 1; gone != c.fixed {
			t.Errorf("%s: new %v, existing %v, not affected %v after the update", c.name, res.New, res.Existing, res.NotAffected)
		}
		would, cause, _ := gateWould(a, s, rowInfo(s, a), c.v, gateStepsOf(a, c.v, nil, storedLine(s.ID), formsNow))
		if got := would == gateWouldNotAffected; got != c.fixed {
			t.Errorf("%s: the gate says %s (%s)", c.name, would, cause)
		}
	}
}

// Where the line's own names say anything, the further names change nothing: the answer is the one read without them.
func TestMatch_AnExactNamesAnswerIsNeverChanged(t *testing.T) {
	t.Parallel()
	exact := func(end string) Affected {
		return Affected{CPE: "cpe:2.3:a:synacor:zimbra_collaboration:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}}
	}
	longer := func(end string) Affected {
		return Affected{CPE: "cpe:2.3:a:synacor:zimbra_collaboration_suite:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}}
	}
	for _, c := range []struct {
		name string
		rows []Affected
		want outcome
	}{
		{"affected by its own name", []Affected{exact("10.1.0"), longer("10.0.1")}, outMatch},
		{"not affected by its own name", []Affected{exact("10.0.1"), longer("10.1.0")}, outNotAffected},
	} {
		v := formsVuln("CVE-2024-45519", "Synacor", "Zimbra Collaboration", c.rows...)
		s := zimbraLine("10.0.8")
		a := formsAsset(s)
		in := rowInfo(s, a)
		keys := rowKeys(s, in)
		if in.further == nil {
			t.Fatal("the line has no further name: the test compares nothing")
		}
		named := nvdCandidates([]Software{s}, []swInfo{in}, []Vuln{v})[0][0]
		m, out, _, _ := readNames(a, s, in, v, keys, keyOf(v), nil, named, formsNow)
		m0, out0 := matchOne(a, s, in.exact(), v, keyedBy(keys.own(), keyOf(v)), keyIDs(v), named, formsNow)
		if out != c.want || out != out0 || !reflect.DeepEqual(m, m0) {
			t.Errorf("%s: outcome %v and %+v, want outcome %v as without the further names (%v, %+v)", c.name, out, m, c.want, out0, m0)
		}
	}
}

// The fix named is one of the product the finding rests on: where the line's own name meets the entry, the rows of a further name name none.
func TestFixOf_FollowsTheNameTheFindingRestsOn(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2024-0001", "Microsoft", "Visual Studio 2019",
		Affected{CPE: "cpe:2.3:a:microsoft:visual_studio_2019:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "16.0", EndExcl: "16.11.30"}},
		Affected{CPE: "cpe:2.3:a:microsoft:visual_studio:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "15.0", EndExcl: "17.8.0"}})
	s := formsLine("agent", "Microsoft Corporation", "Visual Studio 2019", "16.11.5")
	a := formsAsset(s)
	if newSWInfo(s, "").further == nil {
		t.Fatal("the line has no further name: the test compares nothing")
	}
	if f := FixOf(a, s, v); f.Kind != FixUpdate || f.Version != "16.11.30" {
		t.Errorf("the fix is %+v, want the release of the line's own name", f)
	}
	for name, f := range map[string]*FixedIn{"on the line": FixedInOn(a, s, v), "for the device": FixedInFor(a, v)} {
		if f == nil || f.Fixed != "16.11.30" {
			t.Errorf("fixed in, %s: %+v, want 16.11.30", name, f)
		}
	}
	z := zimbraLine("10.0.8") // only a further name meets the entry: its rows name the fix
	if f := FixOf(formsAsset(z), z, zimbraVuln()); f.Kind != FixUpdate || f.Version != "10.0.9" {
		t.Errorf("the fix of a finding a further name opened is %+v, want 10.0.9", f)
	}
}

// A rule that opens nothing (a version past every affected one, evidence too old) rules the pair out whichever name reached it.
func TestMatch_AFurtherNamesReadingIsRuledOutAsAnyOther(t *testing.T) {
	t.Parallel()
	aged := sharePointVuln()
	aged.Published, aged.EvidenceAt = formsNow.AddDate(-EvidenceAge-1, 0, 0), formsNow.AddDate(-EvidenceAge-1, 0, 0)
	s := sharePointLine("Subscription Edition", "16.0.18526.20424")
	res := MatchAsset(formsAsset(s), []Vuln{aged}, nil, formsNow)
	if len(res.New) != 0 || len(res.Unchecked) != 0 || len(res.Silenced) != 1 {
		t.Errorf("evidence too old: new %+v, unchecked %+v, silenced %+v, want the pair silenced alone", res.New, res.Unchecked, res.Silenced)
	}
}

// Only a program the agent read or a line a person gave has further names: a distribution's package, a device's firmware, an operating
// system, hardware and a guess have none, neither as names nor as keys.
func TestFurtherNames_OnlyProgramsAndPickedLines(t *testing.T) {
	t.Parallel()
	base := sharePointLine("2019", "16.0.10417.20027")
	if in := newSWInfo(base, ""); in.further == nil || rowKeys(base, in).further == nil {
		t.Fatal("an installed program has no further name: the test tells nothing apart")
	}
	for name, change := range map[string]func(*Software){
		"a package":           func(s *Software) { s.Packaged = true },
		"a firmware line":     func(s *Software) { s.Product += " firmware" },
		"an operating system": func(s *Software) { s.CPE = "cpe:2.3:o:microsoft:sharepoint_server_2019:-:*:*:*:*:*:*:*" },
		"hardware":            func(s *Software) { s.CPE = "cpe:2.3:h:microsoft:sharepoint_server_2019:-:*:*:*:*:*:*:*" },
		"a guess":             func(s *Software) { s.Guess = true },
		"a scan's line":       func(s *Software) { s.Source = "nmap" },
	} {
		s := base
		change(&s)
		if in := newSWInfo(s, ""); in.further != nil || rowKeys(s, in).further != nil {
			t.Errorf("%s has further names", name)
		}
	}
}

// A part of an installation, registered beside the program at its version, says nothing of its own: the program's line has the finding, and
// the device has it once. Alone, or at another version, the line is read as the product.
func TestMatch_APartLeavesTheProductToTheProgramsLine(t *testing.T) {
	t.Parallel()
	line := func(id, vendor, product, version string) Software {
		s := formsLine("agent", vendor, product, version)
		s.ID = id
		return s
	}
	row := func(product, end string) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: end}}
	}
	for _, c := range []struct {
		name  string
		lines []Software
		v     Vuln
		want  []string
	}{
		{"beside the line whose own name it is", []Software{line("part", "Quillstack Inc.", "Quillstore Enterprise 2024", "7.0.4"), line("program", "Quillstack Inc.", "Quillstore", "7.0.4")},
			formsVuln("CVE-2026-0005", "", "", row("quillstore", "7.0.14")), []string{"program"}},
		{"on the exploited list", []Software{line("part", "Quillstack Inc.", "Quillstore Enterprise 2024", "7.0.4"), line("program", "Quillstack Inc.", "Quillstore", "7.0.4")},
			formsVuln("CVE-2026-0005", "Quillstack", "Quillstore", row("quillstore", "7.0.14")), []string{"program"}},
		{"beside the line its name starts with", []Software{line("part", "Quillstack Web Services", "Fernwheel Enterprise 2024", "2.1.0"), line("program", "Quillstack Web Services", "Fernwheel", "2.1.0")},
			formsVuln("CVE-2026-0005", "", "", row("fernwheel", "2.1.4")), []string{"program"}},
		{"of another version", []Software{line("part", "Quillstack Inc.", "Quillstore Enterprise 2024", "7.0.3"), line("program", "Quillstack Inc.", "Quillstore", "7.0.4")},
			formsVuln("CVE-2026-0005", "", "", row("quillstore", "7.0.14")), []string{"part", "program"}},
		{"alone", []Software{line("part", "Quillstack Inc.", "Quillstore Enterprise 2024", "7.0.4")},
			formsVuln("CVE-2026-0005", "", "", row("quillstore", "7.0.14")), []string{"part"}},
		{"beside another product", []Software{line("part", "Quillstack Inc.", "Quillstore Enterprise 2024", "7.0.4"), line("program", "Quillstack Inc.", "Quillpress", "7.0.4")},
			formsVuln("CVE-2026-0005", "", "", row("quillstore", "7.0.14")), []string{"part"}},
	} {
		a := Asset{ID: "a-1", Name: "box", Software: c.lines}
		var got []string
		for _, m := range MatchAsset(a, []Vuln{c.v}, nil, formsNow).New {
			got = append(got, m.SoftwareID)
			for _, l := range m.Lines {
				got = append(got, l.SoftwareID)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: findings on %v, want %v", c.name, got, c.want)
		}
	}
}

// vendorPackageLine is package pkg at version of quillstack.example's own repository, as an agent reads it.
func vendorPackageLine(id, pkg, version string) Software {
	return Software{ID: id, Display: pkg, Vendor: pkg, Product: pkg, Version: version, Source: "agent", Packaged: true, PkgVersion: version + "-1", PkgSource: pkg,
		PkgOrigin: PkgOriginVendor, Meta: observe.PkgMeta{Origin: observe.OriginVendor, Maint: "quillstack.example"}, KevKeys: []string{productid.Key(pkg, pkg)}}
}

// A package a vendor built is read by the product its name and its maker say, on every system: it opens the finding, on the exploited list
// too, and "not affected" outside the range. The distribution's package of that name is never read so.
func TestMatch_AVendorsPackageIsItsMakersProduct(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2026-0006", "", "", Affected{CPE: "cpe:2.3:a:quillstack:fernwheel:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "2.0.0", EndExcl: "2.1.4"}})
	kev := formsVuln("CVE-2026-0006", "Quillstack", "Fernwheel", v.Affected...)
	record := func(vendor, product, start, end string) Vuln {
		return formsVuln("CVE-2025-61667", "", "", Affected{CPE: "cpe:2.3:*:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: start, EndExcl: end}, CNARow: true})
	}
	distribution := vendorPackageLine("s", "fernwheel-server", "2.1.0")
	distribution.PkgOrigin, distribution.Meta.Origin = PkgOriginDistribution, observe.OriginDistribution
	for _, c := range []struct {
		name string
		os   string
		s    Software
		v    Vuln
		want int
	}{
		{"on Debian", "Debian GNU/Linux 12 (bookworm)", vendorPackageLine("s", "fernwheel-server", "2.1.0"), v, 1},
		{"on Ubuntu", "Ubuntu 24.04.1 LTS", vendorPackageLine("s", "fernwheel-server", "2.1.0"), v, 1},
		{"on a system whose data is not read", "SUSE Linux Enterprise Server 15 SP6", vendorPackageLine("s", "fernwheel-server", "2.1.0"), v, 1},
		{"on the exploited list", "Debian GNU/Linux 12 (bookworm)", vendorPackageLine("s", "fernwheel-server", "2.1.0"), kev, 1},
		{"at the fixed release", "Debian GNU/Linux 12 (bookworm)", vendorPackageLine("s", "fernwheel-server", "2.1.4"), kev, 0},
		{"the maker's other program", "Debian GNU/Linux 12 (bookworm)", vendorPackageLine("s", "fernwheel-client", "2.1.0"), kev, 0},
		{"the distribution's package", "Debian GNU/Linux 12 (bookworm)", distribution, v, 0},
		// packages the reviewed table once called another product than their own
		{"the Datadog Agent", "Ubuntu 24.04.1 LTS", vendorPackageLine("s", "datadog-agent", "7.66.1"), record("datadog", "agent", "7.65.0", "7.71.0"), 1},
		{"a release line in the package's name", "Ubuntu 24.04.1 LTS", vendorPackageLine("s", "prosody-13.0", "13.0.2"), record("prosody", "prosody", "1.0.0", "13.0.5"), 1},
		{"its nightly builds, numbered another way", "Ubuntu 24.04.1 LTS", vendorPackageLine("s", "prosody-trunk", "1.0"), record("prosody", "prosody", "1.0.0", "13.0.5"), 0},
	} {
		a := Asset{ID: "a-1", Name: "box", OS: c.os, Software: []Software{c.s}}
		r := MatchAsset(a, []Vuln{c.v}, nil, formsNow)
		if len(r.New) != c.want {
			t.Errorf("%s: %d findings, want %d (%+v)", c.name, len(r.New), c.want, r.New)
		}
		if set := newMatchSet([]Vuln{c.v}); c.want > 0 && len(set.forDevice(a)) == 0 {
			t.Errorf("%s: the pass never reads the entry for the device", c.name)
		}
	}
}

// Of the packages one product is split into, one line has the finding.
func TestMatch_OneLineOfAProductsPackages(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2026-0007", "", "", Affected{CPE: "cpe:2.3:a:quillstack:fernwheel:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.1.4"}})
	a := Asset{ID: "a-1", Name: "box", OS: "Debian GNU/Linux 12 (bookworm)", Software: []Software{
		vendorPackageLine("common", "fernwheel-common-static", "2.1.0"), vendorPackageLine("server", "fernwheel-server", "2.1.0"), vendorPackageLine("client", "fernwheel-client", "2.1.0")}}
	r := MatchAsset(a, []Vuln{v}, nil, formsNow)
	if len(r.New) != 1 || r.New[0].SoftwareID != "server" || len(r.New[0].Lines) != 0 {
		t.Errorf("findings %+v, want one on the server's line", r.New)
	}
}

// An entry that names the line's edition beside the plain product is read by the edition alone: its fix is another release. Two names of
// one product, no edition of each other, are both read.
func TestMatch_AnEntryNamesTheLinesEditionApart(t *testing.T) {
	t.Parallel()
	row := func(product, start, end string) Affected {
		return Affected{CPE: "cpe:2.3:a:quillstack:" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: start, EndExcl: end}}
	}
	for _, c := range []struct {
		name, version string
		rows          []Affected
		want          int
	}{
		{"past the edition's fix", "2.1.9", []Affected{row("fernwheel_enterprise", "2.1.0", "2.1.9"), row("fernwheel", "2.0.0", "2.2.5")}, 0},
		{"inside the edition's range", "2.1.8", []Affected{row("fernwheel_enterprise", "2.1.0", "2.1.9"), row("fernwheel", "2.0.0", "2.2.5")}, 1},
		{"the plain product alone", "2.1.9", []Affected{row("fernwheel", "2.0.0", "2.2.5")}, 1},
		{"another name of the product", "2.1.9", []Affected{row("fernwheel_enterprise_server_2024", "3.0.0", "3.0.4"), row("fernwheel", "2.0.0", "2.2.5")}, 1},
	} {
		s := formsLine("agent", "Quillstack Web Services", "Fernwheel Enterprise", c.version)
		if r := MatchAsset(formsAsset(s), []Vuln{formsVuln("CVE-2026-0007", "", "", c.rows...)}, nil, formsNow); len(r.New) != c.want {
			t.Errorf("%s: %d findings, want %d (%+v)", c.name, len(r.New), c.want, r.New)
		}
	}
}

// The reviewed names also say which list name is another product: the app that runs Ubuntu on Windows is not the package set a record files
// under Canonical's "Ubuntu", whichever spelling of the maker leads there.
func TestMatch_ANameReviewedAsAnotherProductIsNot(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2026-0011", "", "", Affected{CPE: "cpe:2.3:*:canonical:ubuntu:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2700.1.0"}})
	s := formsLine("agent", "Canonical Group Limited", "Ubuntu", "2604.1.75.0")
	if r := MatchAsset(formsAsset(s), []Vuln{v}, nil, formsNow); len(r.New)+len(r.Unchecked) != 0 {
		t.Errorf("findings %+v, questions %+v, want none", r.New, r.Unchecked)
	}
}

// A line whose version compares with no row of a CVE is not asked about each CVE of the product a further name leads to; an exploited one is
// still told, or waits for the version.
func TestMatch_AnUnreadableVersionIsNotAskedAboutByAFurtherName(t *testing.T) {
	t.Parallel()
	rows := []Affected{{CPE: "cpe:2.3:a:quillstack:fernwheel:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.1.4"}}}
	years := []Affected{{CPE: rows[0].CPE, Range: VersionRange{EndExcl: "2026.1.4"}}}
	line := func(version string) Software {
		return formsLine("agent", "Quillstack Web Services", "Fernwheel Professional Nightly", version)
	}
	for _, c := range []struct {
		name, version string
		v             Vuln
		found, asked  int
	}{
		{"unreadable", "N-129410-g7deb6639f9-20261130", formsVuln("CVE-2026-0008", "", "", rows...), 0, 0},
		{"unreadable, exploited", "N-129410-g7deb6639f9-20261130", formsVuln("CVE-2026-0008", "Quillstack", "Fernwheel", rows...), 1, 0},
		{"readable", "2.1.0", formsVuln("CVE-2026-0008", "", "", rows...), 1, 0},
		{"no version", "", formsVuln("CVE-2026-0008", "", "", rows...), 0, 0},
		{"the rows are numbered by the year", "10.0.5", formsVuln("CVE-2026-0008", "", "", years...), 0, 0},
		{"the rows are numbered by the year, exploited", "10.0.5", formsVuln("CVE-2026-0008", "Quillstack", "Fernwheel", years...), 1, 0},
	} {
		if r := MatchAsset(formsAsset(line(c.version)), []Vuln{c.v}, nil, formsNow); len(r.New) != c.found || len(r.Unchecked) != c.asked {
			t.Errorf("%s: %d findings and %d questions, want %d and %d (%+v)", c.name, len(r.New), len(r.Unchecked), c.found, c.asked, r.Unchecked)
		}
	}
}

// The catalogue shows an access point's system by the words the controller has on a computer. Only the computer's program is the controller.
func TestMatch_APickedSystemIsNoProgramShownByItsWords(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2026-77535", "", "", Affected{CPE: "cpe:2.3:*:ubiquiti:unifi_network_application:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{EndExcl: "10.5.67"}})
	picked := Software{ID: "s-1", Display: "Ubiquiti UniFi", Vendor: "Ubiquiti", Product: "UniFi OS", Version: "6.7.57.15670", Source: "manual"}
	res := MatchAsset(formsAsset(picked), []Vuln{v}, nil, formsNow)
	if got := newCVEs(res); len(got) != 0 || len(res.Unchecked) != 0 {
		t.Errorf("the access point: findings %v, questions %v, want none", got, res.Unchecked)
	}
	program := Software{ID: "s-1", Display: "Ubiquiti UniFi", Vendor: "Ubiquiti Inc.", Product: "Ubiquiti UniFi", Version: "9.3.45", Source: "agent"}
	if got := newCVEs(MatchAsset(formsAsset(program), []Vuln{v}, nil, formsNow)); !slices.Equal(got, []string{v.CVE}) {
		t.Errorf("the controller on a computer: findings %v, want %s", got, v.CVE)
	}
}

// Every entry of the catalogue a person can pick for what a device itself runs: no list's word for a program's build makes a program of it.
func TestFurtherNames_EveryPickedSystem(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../content/catalog/curated.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Display, Vendor, Product string }
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	systems := 0
	for _, r := range rows {
		if !productid.DeviceSystem(r.Vendor, r.Product) {
			continue
		}
		systems++
		n := furtherNames(Software{Display: r.Display, Vendor: r.Vendor, Product: r.Product, Version: "1.2.3", Source: "manual"}, false)
		for _, tail := range []string{" App", " Desktop", " for Windows", " Client", " Network Application"} {
			if l := productid.ListedNameOf(r.Vendor, r.Product+tail); n.reaches(&l) {
				t.Errorf("%s is known as %q", r.Display, r.Product+tail)
			}
		}
	}
	if systems < 50 {
		t.Errorf("%d systems of %d entries: the catalogue's marks are not read", systems, len(rows))
	}
}

// An exploited CVE a safe check reads stays a finding on the line's own name without a comparable version. A further name alone, which a rule or a
// table gave the line, opens one only where the version decides: here the list stops above it, and says nothing of what it leaves out.
func TestMatch_AFurtherNameAloneIsAskedAbout(t *testing.T) {
	t.Parallel()
	partial := func(vendor, product string) Vuln {
		v := formsVuln("CVE-2026-143945", vendor, product, Affected{CPE: "cpe:2.3:*:" + vendor + ":" + product + ":*:*:*:*:*:*:*:*", CNARow: true,
			Range: VersionRange{StartIncl: "26.0.0", EndExcl: "26.15.1"}})
		v.RangesFrom, v.Origin = RangesCVEOrgPartial, RangeCNA
		return v
	}
	line := func(version string) Asset {
		return formsAsset(formsLine("agent", "Quillstack Web Services", "Fernwheel", version))
	}
	res := MatchAsset(line("22.19.0"), []Vuln{partial("quillstack", "fernwheel")}, nil, formsNow)
	if got := newCVEs(res); len(got) != 0 || len(res.Unchecked) != 1 {
		t.Errorf("by a further name: findings %v, %d questions, want one question", got, len(res.Unchecked))
	}
	beside := partial("quillstack", "fernwheel") // the record's rows read beside NVD's list, which names another product only
	beside.RangesFrom, beside.Origin, beside.Affected[0].AffectedOnly = "", "", true
	beside.Affected = append(beside.Affected, Affected{CPE: "cpe:2.3:a:othermaker:otherthing:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "3"}})
	vs := []Vuln{beside}
	ParseCPEs(vs)
	res = MatchAsset(line("22.19.0"), vs, nil, formsNow)
	if got := newCVEs(res); len(got) != 0 || len(res.Unchecked) != 1 {
		t.Errorf("by a further name, beside NVD's list: findings %v, %d questions, want one question", got, len(res.Unchecked))
	}
	if got := newCVEs(MatchAsset(line("26.3.0"), []Vuln{partial("quillstack", "fernwheel")}, nil, formsNow)); len(got) != 1 {
		t.Errorf("a version inside the list: findings %v, want one", got)
	}
	if got := newCVEs(MatchAsset(line("22.19.0"), []Vuln{partial("quillstack web services", "fernwheel")}, nil, formsNow)); len(got) != 1 {
		t.Errorf("by its own name: findings %v, want the one the safe check confirms or clears", got)
	}
}

// A picked Linux kernel is known by the name its own CVE records give it.
func TestMatch_APickedKernelIsTheRecordsLinux(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2026-145930", "Linux", "Linux", Affected{CPE: "cpe:2.3:*:linux:linux:*:*:*:*:*:*:*:*", CNARow: true, Range: VersionRange{StartIncl: "6.1", EndExcl: "6.1.170"}})
	picked := Software{ID: "s-1", Display: "Linux kernel", Vendor: "Linux", Product: "Kernel", Version: "6.1.100", Source: "manual", KevKeys: []string{"linux|kernel"}}
	if got := newCVEs(MatchAsset(formsAsset(picked), []Vuln{v}, nil, formsNow)); !slices.Equal(got, []string{v.CVE}) {
		t.Errorf("findings %v, want %s", got, v.CVE)
	}
}

// A list may write one flaw of a maker's side product under its main product's name: the reviewed table ties that name to the one entry, which
// names the program itself, and no other CVE filed under it is the program's (Docker Engine's, for Docker Desktop).
func TestMatch_ANameOfOneEntryOnly(t *testing.T) {
	t.Parallel()
	row := func(before string) Affected {
		return Affected{CPE: "cpe:2.3:a:docker:docker:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: before}}
	}
	vs := []Vuln{formsVuln("CVE-2019-15752", "Docker", "Desktop Community Edition", row("2.1.0.1")), formsVuln("CVE-2019-5736", "", "", row("18.09.2"))}
	for version, want := range map[string][]string{"2.0.0.3": {"CVE-2019-15752"}, "4.56.0": nil} {
		s := formsLine("agent", "Docker", "Desktop", version)
		s.Display, s.KevKeys = "Docker Desktop", []string{"docker|desktop", "docker|desktop community edition"}
		if res := MatchAsset(formsAsset(s), vs, nil, formsNow); !slices.Equal(newCVEs(res), want) || len(res.Unchecked) != 0 {
			t.Errorf("%s: findings %v and %d questions, want %v and none", version, newCVEs(res), len(res.Unchecked), want)
		}
	}
}

// A desktop app an installer registers under the very name of the server it opens is not that server; a server a person picked is.
func TestMatch_ADesktopAppIsNotTheServerOfItsName(t *testing.T) {
	t.Parallel()
	before := VersionRange{EndExcl: "6.5.0"}
	server := formsVuln("CVE-2022-1385", "", "", Affected{CPE: "cpe:2.3:a:nextcloud:talk:*:*:*:*:*:*:*:*", Range: before})
	record := formsVuln("CVE-2022-1386", "", "", Affected{CPE: "cpe:2.3:*:nextcloud:talk:*:*:*:*:*:*:*:*", Range: before, CNARow: true})
	listed := formsVuln("CVE-2022-1387", "Nextcloud", "Talk", Affected{CPE: "cpe:2.3:a:nextcloud:talk:*:*:*:*:*:*:*:*", Range: before})
	app := formsVuln("CVE-2022-1388", "", "", Affected{CPE: "cpe:2.3:a:nextcloud:talk_desktop:*:*:*:*:*:*:*:*", Range: before})
	vs := []Vuln{server, record, listed, app}
	if res := MatchAsset(formsAsset(formsLine("agent", "Nextcloud GmbH", "Nextcloud Talk", "2.0.2")), vs, nil, formsNow); !slices.Equal(newCVEs(res), []string{app.CVE}) || len(res.Unchecked) != 0 {
		t.Errorf("the installed app: findings %v, questions %+v, want %s alone", newCVEs(res), res.Unchecked, app.CVE)
	}
	picked := newCVEs(MatchAsset(formsAsset(formsLine("manual", "Nextcloud", "Talk", "6.4.3")), vs, nil, formsNow))
	for _, v := range vs[:3] {
		if !slices.Contains(picked, v.CVE) {
			t.Errorf("a picked server: findings %v, want %s too", picked, v.CVE)
		}
	}
	// a maker that files both under the server's name: the app reads the entries feeds filed under its own name by their words
	// (productid.SharedName), and the catalogue is asked for the shared name too
	chat := formsAsset(formsLine("agent", "Mattermost, Inc.", "Mattermost", "6.3.2.0"))
	for product, found := range map[string]int{"mattermost": 0, "mattermostdesktop": 1, "mattermost_desktop": 1} {
		v := formsVuln("CVE-2026-121591", "", "", Affected{CPE: "cpe:2.3:*:mattermost:" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{EndIncl: "6.3.2"}, CNARow: true})
		if res := MatchAsset(chat, []Vuln{v}, nil, formsNow); len(res.New) != found || len(res.Unchecked) != 0 {
			t.Errorf("mattermost:%s: findings %v, questions %+v, want %d", product, newCVEs(res), res.Unchecked, found)
		}
		if sc := NewMatchScope([]Asset{chat}, nil); !sc.Keep("mattermost", product, true) || !sc.KeepOld("mattermost", product, true) {
			t.Errorf("the match does not ask for mattermost:%s", product)
		}
	}
}

// A person who corrects the version of a program an agent found says which version runs there, not that it is another program: it keeps the
// names of the installed app. The same product picked by a person for a line no agent reads is what they picked.
func TestMatch_ACorrectedVersionKeepsTheProgramsNames(t *testing.T) {
	t.Parallel()
	entry := func(cve, product string) Vuln {
		return formsVuln(cve, "", "", Affected{CPE: "cpe:2.3:a:" + product + ":*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "10.9.0"}})
	}
	server, client := entry("CVE-2026-0031", "owncloud:owncloud"), entry("CVE-2026-0032", "owncloud:owncloud_client")
	brand, registry := entry("CVE-2026-0033", "quillstack:quillstack-desktop"), entry("CVE-2026-0034", "harbor:harbor")
	vs := []Vuln{server, client, brand, registry}
	for _, c := range []struct {
		source, reported, vendor, product string
		want                              []string
		wrong                             Vuln // the entry of another product
		taken                             bool // which is a wrong match, taken back
	}{
		{"agent", "", "ownCloud GmbH", "ownCloud", []string{client.CVE}, server, true},
		{"manual", "agent", "ownCloud GmbH", "ownCloud", []string{client.CVE}, server, true},
		{"manual", "", "ownCloud", "ownCloud", []string{server.CVE, client.CVE}, server, false},
		{"agent", "", "harbor", "Harbor", nil, registry, true},
		{"manual", "agent", "harbor", "Harbor", nil, registry, true},
		{"manual", "", "harbor", "Harbor", []string{registry.CVE}, registry, false},
		{"agent", "", "Quillstack Messenger, LLC", "Quillstack", []string{brand.CVE}, server, false},
		{"manual", "agent", "Quillstack Messenger, LLC", "Quillstack", []string{brand.CVE}, server, false},
		{"manual", "", "Quillstack Messenger, LLC", "Quillstack", nil, server, false},
	} {
		line := formsLine(c.source, c.vendor, c.product, "5.2.1")
		line.ReportedSource = c.reported
		a := formsAsset(line)
		if got := newCVEs(MatchAsset(a, vs, nil, formsNow)); !slices.Equal(got, c.want) {
			t.Errorf("%s from %q (read by %q): findings %v, want %v", c.product, c.source, c.reported, got, c.want)
		}
		if got := misnamedNote(a, line, c.wrong) != ""; got != c.taken {
			t.Errorf("%s from %q (read by %q): %s is taken back %v, want %v", c.product, c.source, c.reported, c.wrong.CVE, got, c.taken)
		}
	}
}

// A row about an extension of another program, or about a package of a language's collection, is no program of a like name.
func TestMatch_AnExtensionOrAPackageIsNoProgramOfItsName(t *testing.T) {
	t.Parallel()
	s := formsLine("agent", "Jo Doe", "Fernwheel Studio", "2.1.0")
	for cpe, found := range map[string]bool{
		"cpe:2.3:a:fernwheel_studio_project:fernwheel_studio:*:*:*:*:*:*:*:*":       true,
		"cpe:2.3:a:fernwheel_studio_project:fernwheel_studio:*:*:*:*:*:node.js:*:*": false,
		"cpe:2.3:a:fernwheel_studio:fernwheel_studio:*:*:*:*:*:node.js:*:*":         true, // a program written in a language
		"cpe:2.3:a:fernwheel_studio:fernwheel_studio:*:*:*:*:*:wordpress:*:*":       false,
		"cpe:2.3:a:fernwheel_studio:fernwheel_studio:*:*:*:*:*:chrome:*:*":          false,
		"cpe:2.3:a:fernwheel_studio:fernwheel_studio:*:*:*:*:*:docker:*:*":          true,
	} {
		res := MatchAsset(formsAsset(s), []Vuln{formsVuln("CVE-2026-0012", "", "", Affected{CPE: cpe, Range: VersionRange{EndExcl: "2.1.4"}})}, nil, formsNow)
		if got := len(res.New)+len(res.Unchecked) == 1; got != found { // a row for a system the device does not state is asked about
			t.Errorf("%s: a finding or a question %v, want %v", cpe, got, found)
		}
	}
	// both rows of one name are read each by its own word
	vs := []Vuln{
		formsVuln("CVE-2026-0013", "", "", Affected{CPE: "cpe:2.3:a:fernwheel_studio_project:fernwheel_studio:*:*:*:*:*:node.js:*:*", Range: VersionRange{EndExcl: "2.1.4"}}),
		formsVuln("CVE-2026-0014", "", "", Affected{CPE: "cpe:2.3:a:fernwheel_studio_project:fernwheel_studio:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.1.4"}})}
	if got := newMatchSet(vs).forDevice(formsAsset(s)); len(got) != 1 || got[0].CVE != "CVE-2026-0014" {
		t.Errorf("the pass offers the device %d entries, want the program's alone", len(got))
	}
}

// A device's match reads the entries of a product its program was once taken for, whoever makes it: they open nothing, and what they opened
// before is taken back.
func TestMatch_AnEntryOfAnotherProductIsReadToTakeItBack(t *testing.T) {
	t.Parallel()
	v := formsVuln("CVE-2025-2068", "", "", Affected{CPE: "cpe:2.3:*:filez:client:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "11.0.0.10"}, CNARow: true})
	s := formsLine("agent", "FileZilla", "FileZilla Client", "3.66.5")
	s.Display = "FileZilla 3.66.5"
	a := formsAsset(s)
	if got := newMatchSet([]Vuln{v}).forDevice(a); len(got) != 1 {
		t.Errorf("the pass offers the device %d entries, want the one to take back", len(got))
	}
	if res := MatchAsset(a, []Vuln{v}, nil, formsNow); len(res.New)+len(res.Unchecked) != 0 {
		t.Errorf("findings %+v, questions %+v, want none", res.New, res.Unchecked)
	}
	if want := `"filez client" in the vulnerability lists is another product than FileZilla 3.66.5, or`; !strings.Contains(misnamedNote(a, s, v), want) {
		t.Errorf("the note %q does not hold %q", misnamedNote(a, s, v), want)
	}
	// a row of the record whose version text no CPE can hold still says which product it is about
	for product, taken := range map[string]bool{"filez:client": true, "filezilla:filezilla_client": false} {
		w := v
		w.VendorRecord = []Affected{{CPE: "cpe:2.3:*:" + product + `:10.x\ 10.4:*:*:*:*:*:*:*`, CNARow: true}}
		if got := misnamedNote(a, s, w) != ""; got != taken {
			t.Errorf("beside a row of %s in its maker's own words: taken back %v, want %v", product, got, taken)
		}
	}
	other := formsLine("agent", "Acme", "Acme Relay", "3.66.5")
	if got := newMatchSet([]Vuln{v}).forDevice(formsAsset(other)); len(got) != 0 {
		t.Errorf("another program is offered %d entries, want none", len(got))
	}
}
