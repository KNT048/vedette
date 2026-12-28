package feeds

import (
	"slices"
	"strings"
	"testing"
)

// However a record writes the fix of each release line, a fix closes its own line and no other: a version past its line's fix is not affected, and
// one of a line no fix names is.
func TestParseCVERecord_TheFixOfEachReleaseLine(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, def string
		versions  []string
		want      []string
	}{
		{"ranges that name their ends", "unknown", []string{"affected 0 |<| 7.8.6", "affected 0 |<| 7.9.8", "affected 0 |<| 8.0.2"}, []string{"<7.8.6", ">=7.9 <7.9.8", ">=7.10 <8.0.2"}},
		{"lines of one number", "unknown", []string{"affected 0 |<| 15.8.2", "affected 0 |<| 26.7.2", "affected 0 |<| 27.2"}, []string{"<15.8.2", ">=16 <26.7.2", ">=27 <27.2"}},
		{"last affected releases", "unknown", []string{"affected 14.0.3 and earlier", "affected 2026.1 and earlier"}, []string{"<=14.0.3", ">=15 <=2026.1"}},
		{"two ends of one line: the higher", "unknown", []string{"affected 0 |<| 14.8.5", "affected 0 |<| 26.3", "affected 0 |<| 26.4"}, []string{"<14.8.5", ">=15 <26.4"}},
		{"last affected releases that are their line's first: the whole line", "unknown", []string{"affected 0.0.0 |<=| 4.33.9M", "affected 4.34.0 |<=| 4.34.7.1M", "affected 0 |<=| 4.32.0", "affected 0 |<=| 4.31.0"},
			[]string{"<=4.33.9M", ">=4.34.0 <=4.34.7.1M", "<=4.32.0", "<=4.31.0"}},
		{"whole lines", "unknown", []string{"affected 0 |<| 10.1.*", "affected 0 |<| 11.3.*"}, []string{"<10.2", "<11.4"}},
		{"a line that some mean to its start and some to its end", "unknown", []string{"affected 0 |<| 8.117.x.x", "affected 0 |<| 9.2"}, []string{"<9.2 part"}},
		{"two fixes of each of two lines", "unknown", []string{"affected 4.1.0 |<| 4.1.3", "affected 4.1.0 |<| 4.1.2.1", "affected 4.0.0 |<| 4.0.10", "affected 4.0.0 |<| 4.0.9.1"},
			[]string{">=4.1.0 <4.1.2.1", ">=4.0.0 <4.0.9.1"}},
		{"a line fixed at its first release", "unknown", []string{"affected 0 |<| 7.9.8", "affected 0 |<| 8.0.0"}, []string{"<7.9.8"}},
		{"a line fixed before its first release", "unknown", []string{"affected 0 |<| 5.0.8", "affected 0 |<| 6.0.0-alpha8"}, []string{"<5.0.8", ">=6.0.0-0 <6.0.0-alpha8"}},
		{"from zeros", "unknown", []string{"affected 0.0.0 |<| 10.6.13", "affected 11.3.0 |<| 11.3.14", "affected 0.0.0 |<| 11.1.*", "affected 0.0.0 |<| 11.2.*"}, []string{"<10.6.13", ">=11.3.0 <11.3.14", ">=11 <11.3"}},
		{"from one release", "unknown", []string{"affected 9.3.0.0 |<=| 9.3.0.41 LTS", "affected 9.3.0.0 |<=| 9.3.5.1 CD"}, []string{">=9.3.0.0 <=9.3.0.41", ">=9.3.1 <=9.3.5.1"}},
		{"a line's range inside one with a start", "unknown", []string{"affected 15.0 |<| 15.84", "affected 15.64.0 |<| 15.64.11", "affected 14.7.0 |<| 14.7.48879"},
			[]string{">=15.65 <15.84", ">=15.0 <15.64.11", ">=14.7.0 <14.7.48879"}},
		{"a line's last affected release inside one with a start: both hold", "unknown", []string{"affected 5.0 |<=| 5.9.9", "affected 5.3.0 |<=| 5.3.4"}, []string{">=5.0 <=5.9.9", ">=5.3.0 <=5.3.4"}},
		{"a whole line beside its last release", "unknown", []string{"affected 6.2.0 |<=| 6.2.12", "affected 6.2.0 |<| 6.2.*", "affected 6.4.0 |<=| 6.4.9"}, []string{">=6.2.0 <=6.2.12", ">=6.2.0 <6.3", ">=6.4.0 <=6.4.9"}},
		{"later lines with fixes of their own beside every later version", "unknown", []string{"unaffected 21.1.0 |<| *", "affected 21.0.0 |<| 21.0.0.1", "affected 17.1.0 |<| 17.1.3.1", "affected 16.1.0 |<| *"},
			[]string{">=21.0.0 <21.0.0.1", ">=17.1.0 <17.1.3.1", ">=16.1.0"}},
		{"a line's range inside a longer one", "unknown", []string{"affected 0 |<| 15.82", "affected 15.64.0 |<| 15.64.10"}, []string{">=15.65 <15.82", "<15.64.10"}},
		{"one release inside a range closes nothing", "unknown", []string{"affected 0 |<| 4.7.0", "affected 3.1.2"}, []string{"<4.7.0", ">=3.1.2 <=3.1.2"}},
		{"ranges with their starts: as written", "unknown", []string{"affected 7.8.0 |<| 7.8.6", "affected 7.9.0 |<| 7.9.8"}, []string{">=7.8.0 <7.8.6", ">=7.9.0 <7.9.8"}},

		{"a range, and the fixed release of older lines", "unknown", []string{"affected 0 |<=| 11.11.7", "unaffected 11.7.12", "unaffected 11.10.3"}, []string{"<11.7.12", ">=11.8 <11.10.3", ">=11.11 <=11.11.7"}},
		{"every later version, and the fixed releases", "unknown", []string{"unaffected < 8.0.0", "affected >= 8.0.0", "affected >= 8.0.1", "unaffected >= 8.3.3", "unaffected >= 8.4.3", "unaffected >= 8.5.2"},
			[]string{">=8.0.0 <8.3.3", ">=8.4 <8.4.3", ">=8.5 <8.5.2"}},
		{"an unaffected range", "unknown", []string{"affected 0 |<| 26.12.18044.8", "unaffected 26.8.16330.11 |<=| 26.8.16330.*"}, []string{"<26.8.16330.11", ">=26.8.16331 <26.12.18044.8"}},
		{"a fixed release that is no plain release", "unknown", []string{"affected 1.0 |<| 2.0", "unaffected 1.5.3-hotfix"}, []string{}},
		{"a fixed release on the line the range ends on: it says two things", "unknown", []string{"affected 0 |<=| 11.11.7", "unaffected 11.11.1"}, []string{}},
		{"a fixed release where the range starts", "unknown", []string{"affected 7.5.0 |<| 7.12.3", "unaffected 7.5.0"}, []string{}},

		{"the fixed releases alone, everything else affected", "affected", []string{"unaffected 12.11.0.0", "unaffected 12.10.0.1", "unaffected 12.9.0.3"}, []string{"<12.9.0.3", ">=12.10 <12.10.0.1"}},
		{"one fixed release, everything else affected", "affected", []string{"unaffected 2026.2"}, []string{"<2026.2"}},
		{"a fixed release beside its range, everything else affected", "affected", []string{"affected 5.0.0 |<=| 5.7.5", "affected 6.0.0 |<=| 6.2.1", "unaffected 6.2.2"},
			[]string{">=5.0.0 <=5.7.5", ">=6.0.0 <=6.2.1", "<=5.0.0"}},
		{"a package's version, everything else affected", "affected", []string{"unaffected 37.1ubuntu0~20.04.1"}, []string{}},
	} {
		if got := readVersions(t, c.def, c.versions...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q read as %q, want %q", c.name, c.versions, got, c.want)
		}
	}
}

// An unaffected release right after the last affected one of its train is that train's fix, wherever the entry's other rows end.
func TestParseCVERecord_TheFixOfEachTrain(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		versions []string
		want     []string // each row, and its fix
	}{
		{"a fix a train", []string{"affected 10.2.0 |<=| 10.2.6", "affected 11.3.0 |<=| 11.3.11", "unaffected 10.2.7", "unaffected 11.3.12"},
			[]string{">=10.2.0 <=10.2.6 fixed 10.2.7", ">=11.3.0 <=11.3.11 fixed 11.3.12"}},
		{"in words", []string{"affected 10.2.0 to 10.2.6", "affected 11.3.0 to 11.3.11", "unaffected 10.2.8 to 10.2.9", "unaffected 11.3.12 to 11.3.13"},
			[]string{">=10.2.0 <=10.2.6 fixed 10.2.8", ">=11.3.0 <=11.3.11 fixed 11.3.12"}},
		{"the first fixed release of a train", []string{"affected 10.2.0 |<=| 10.2.6", "affected 11.3.0 |<=| 11.3.11", "unaffected 10.2.9", "unaffected 10.2.7"},
			[]string{">=10.2.0 <=10.2.6 fixed 10.2.7", ">=11.3.0 <=11.3.11"}},
		{"the highest row's own train before a later one", []string{"affected 11.2.0 |<=| 11.2.1", "affected 11.8.0 |<=| 11.8.3", "unaffected 11.9.0", "unaffected 11.8.4", "unaffected 11.2.2"},
			[]string{">=11.2.0 <=11.2.1 fixed 11.2.2", ">=11.8.0 <=11.8.3 fixed 11.8.4"}},
		{"affected again later on the train", []string{"affected 10.2.1", "affected 10.2.8", "affected 11.3.1", "unaffected 10.2.5"},
			[]string{">=10.2.1 <=10.2.1", ">=10.2.8 <=10.2.8", ">=11.3.1 <=11.3.1"}},
		{"a release after the fix a row ends at", []string{"affected 4.19.0 |<| 4.22.1", "unaffected 4.23.0"}, []string{">=4.19.0 <4.22.1"}},
		{"a release of a train no row is of", []string{"affected 10.2.0 |<=| 10.2.6", "affected 11.3.0 |<=| 11.3.11", "unaffected 10.4.1"},
			[]string{">=10.2.0 <=10.2.6", ">=11.3.0 <=11.3.11"}},
	} {
		got, err := ParseCVERecord(record(gatewayEntry("unknown", c.versions...)), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		rows := genericRows(got.Ranges)
		texts := rowTexts(rows)
		for i, r := range rows {
			if r.Fixed != "" {
				texts[i] += " fixed " + r.Fixed
			}
		}
		if !slices.Equal(texts, c.want) {
			t.Errorf("%s: %q read as %q, want %q", c.name, c.versions, texts, c.want)
		}
	}
}

// The versions of a package a distribution ships are the package's: none is a release of the distribution, however it is written.
func TestParseCVERecord_APackageOfADistributionIsNotTheDistribution(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		entry string
		want  []string
	}{
		{`{"vendor":"SUSE","product":"SUSE Linux Enterprise Server 15 SP7","packageName":"glib2","versions":[{"version":"?","lessThan":"2.78.6-150600.4.16.1","status":"affected","versionType":"custom"}]}`, []string{}},
		{`{"vendor":"Canonical","product":"Ubuntu 26.04 LTS","packageName":"snapd","defaultStatus":"affected","versions":[{"version":"2.76","status":"unaffected"}]}`, []string{}},
		{`{"vendor":"SUSE","product":"rancher","packageName":"github.com/rancher/rancher","versions":[{"version":"?","lessThan":"2.13.4","status":"affected","versionType":"custom"}]}`, []string{"<2.13.4"}},
	} {
		got, err := ParseCVERecord(record(c.entry), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		if rows := rowTexts(genericRows(got.Ranges)); !slices.Equal(rows, c.want) {
			t.Errorf("%s read as %q, want %q", c.entry, rows, c.want)
		}
	}
}

// The fixed releases alone are the CNA's word on the lines it names, and NVD's rows of the CVE name the others: beside them that word is passed
// over, or a device at a fix the CNA left out would be called affected.
func TestMatchRows_FixesAloneArePassedOverBesideNVD(t *testing.T) {
	t.Parallel()
	got, err := ParseCVERecord(record(`{"vendor":"Acme","product":"Gateway","defaultStatus":"affected","versions":[{"version":"12.5.0.1","status":"unaffected"}]}`), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	if rows := matchRows(slices.Clone(got.Ranges)); !slices.Equal(rowTexts(rows), []string{"<12.5.0.1"}) {
		t.Errorf("without NVD's rows: %q", rowTexts(rows))
	}
	nvd := Range{CVE: "CVE-2026-1000", Origin: OriginNVD, Part: "a", Vendor: "acme", Product: "gateway", CPE: "cpe:2.3:a:acme:gateway:*:*:*:*:*:*:*:*", EndExcl: "11.12.0.5"}
	line := nvd
	line.StartIncl, line.EndExcl = "12.4.0.0", "12.4.0.2"
	if rows := matchRows(append(slices.Clone(got.Ranges), nvd, line)); !slices.Equal(rowTexts(rows), []string{"<11.12.0.5", ">=12.4.0.0 <12.4.0.2"}) {
		t.Errorf("beside NVD's rows: %q", rowTexts(rows))
	}
}

// The releases of another package, or of another product whose name reads alike, are not this one's lines.
func TestParseCVERecord_LinesOfOnePackage(t *testing.T) {
	t.Parallel()
	entry := func(product, pkg, end string) string {
		return `{"vendor":"Acme","product":"` + product + `","packageName":"` + pkg + `","versions":[{"version":"0","lessThan":"` + end + `","status":"affected"}]}`
	}
	for _, c := range []struct {
		name    string
		entries []string
		want    []string
	}{
		{"two packages", []string{entry("Gateway", "acme.common", "5.1.1"), entry("Gateway", "acme.farm", "6.9.1")}, []string{"<5.1.1", "<6.9.1"}},
		{"two spellings", []string{entry("ruby-lsp", "", "0.26.9"), entry("Acme.ruby-lsp", "", "0.10.2")}, []string{"<0.26.9", "<0.10.2"}},
		{"one package", []string{entry("Gateway", "acme.common", "5.1.1"), entry("Gateway", "acme.common", "6.9.1")}, []string{"<5.1.1", ">=6 <6.9.1"}},
		{"two parts of one product", []string{entry("Gateway", "", "5.423.7"), strings.Replace(entry("Gateway", "", "5.444.119"), `"versions"`, `"modules":["Portal"],"versions"`, 1)},
			[]string{"<5.423.7", "<5.444.119"}},
		{"two majors of one Go module", []string{entry("gateway", "github.com/acme/gateway/v2", "2.6.2"), entry("gateway", "github.com/acme/gateway/v3", "3.0.4")}, []string{"<2.6.2", ">=3 <3.0.4"}},
	} {
		got, err := ParseCVERecord(record(strings.Join(c.entries, ",")), "CVE-2026-1000")
		if err != nil {
			t.Fatal(err)
		}
		if rows := rowTexts(genericRows(got.Ranges)); !slices.Equal(rows, c.want) {
			t.Errorf("%s: %q, want %q", c.name, rows, c.want)
		}
	}
}

// Ranges are read as lines within one set of systems: another system's build has its own numbers.
func TestParseCVERecord_LinesPerSystem(t *testing.T) {
	t.Parallel()
	entry := func(system, end string) string {
		return `{"vendor":"Acme","product":"Driver","platforms":["` + system + `"],"versions":[{"version":"All versions prior to ` + end + `","status":"affected"}]}`
	}
	got, err := ParseCVERecord(record(strings.Join([]string{entry("Windows(R580)", "582.53"), entry("Windows(R595)", "596.36"), entry("Linux(R595)", "595.71.05"), entry("Linux(R580)", "580.159.03")}, ",")), "CVE-2026-1000")
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for i, s := range rowTexts(genericRows(got.Ranges)) {
		rows = append(rows, strings.Join(got.Ranges[i].Platforms, ",")+" "+s)
	}
	if want := []string{"windows <582.53", "windows >=583 <596.36", "linux >=581 <595.71.05", "linux <580.159.03"}; !slices.Equal(rows, want) {
		t.Errorf("%q, want %q", rows, want)
	}
}
