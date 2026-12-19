package advisoryfacts

import (
	"errors"
	"strings"
	"testing"
)

func fact() Fact {
	return Fact{Source: "hpe-bulletins", URL: "https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbhf04366en_us", Date: "2022-11-15",
		CVE: "CVE-2022-0778", Product: "hp|integrated lights-out 4", Fixed: "2.81"}
}

func TestEncodeParse_RoundTrip(t *testing.T) {
	t.Parallel()
	a := fact()
	b := a
	b.Product, b.Fixed = "hp|integrated lights-out 5", "2.72"
	c := a
	c.Fixed, c.Introduced, c.LastAffected = "", "2.70", "2.70"
	data, err := Encode(Facts{Schema: Schema, Version: "2026.12.19.1", Facts: []Fact{c, a, b}})
	if err == nil {
		t.Fatal("facts out of order were written")
	}
	data, err = Encode(Facts{Schema: Schema, Version: "2026.12.19.1", Facts: []Fact{a, c, b}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil || len(f.Facts) != 3 || f.Facts[1] != c || VersionOf(data) != "2026.12.19.1" {
		t.Fatalf("%v %+v", err, f)
	}
	st, err := Statement(f.Version, data)
	if err != nil || !strings.HasPrefix(string(st), StatementHeader+"\nversion 2026.12.19.1\n") || !strings.HasSuffix(string(st), " "+File+"\n") {
		t.Fatalf("%q %v", st, err)
	}
}

func TestParse_RefusesBadFacts(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(*Fact){
		"http url":       func(f *Fact) { f.URL = "http://support.hpe.com/x" },
		"fragment":       func(f *Fact) { f.URL += "#x" },
		"bad day":        func(f *Fact) { f.Date = "2022-13-01" },
		"bad cve":        func(f *Fact) { f.CVE = "CVE-22-1" },
		"spaced brand":   func(f *Fact) { f.Product = "hewlett packard|ilo 4" },
		"upper case":     func(f *Fact) { f.Product = "hp|iLO 4" },
		"no product":     func(f *Fact) { f.Product = "hp|" },
		"no bound":       func(f *Fact) { f.Fixed = "" },
		"fixed and last": func(f *Fact) { f.LastAffected = "2.80" },
		"from is fix":    func(f *Fact) { f.Introduced = "2.81" },
		"spaced release": func(f *Fact) { f.Fixed = "2.81 build 3" },
		"bad source":     func(f *Fact) { f.Source = "HPE" },
	} {
		f := fact()
		mod(&f)
		if err := f.Check(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{
		`{"schema":"vedette.advisories.v1","version":"2026.12.19.1"}`,
		`{"schema":"vedette.bulletins.v1","version":"2026.12.19.1","facts":[]}`,
		`{"schema":"vedette.advisories.v1","version":"2026-12-19","facts":[]}`,
		`{"schema":"vedette.advisories.v1","version":"2026.12.19.1","facts":[],"extra":1}`,
		`{"schema":"vedette.advisories.v1","version":"2026.12.19.1","facts":[]} {}`,
	} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestFactProduct(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ maker, product, want string }{
		{"HPE", "HPE Integrated Lights-Out 4 (iLO 4)", "hp|integrated lights-out 4"},
		{"Hewlett Packard Enterprise", "Hewlett Packard Enterprise Integrated Lights-Out 5 (iLO 5) for HPE Gen10 Servers", "hp|integrated lights-out 5 for hpe gen10 servers"},
		{"Siemens", "SCALANCE X204-2", "siemens|scalance x204-2"},
		{"Palo Alto Networks", "PAN-OS", "paloalto|pan-os"},
		{"Schneider Electric", "Schneider Electric  Modicon M340", "schneiderelectric|modicon m340"},
		{"Cisco", "Cisco", ""}, // the maker's name alone names no product
		{"Siemens", "SIMATIC S7-1500 Software Controller CPU 1507S F incl. SIPLUS variants for every panel", "siemens|simatic s7-1500 software controller cpu 1507s f"}, // cut at a word to 60,
		{"", "PAN-OS", ""},
	} {
		got, ok := FactProduct(c.maker, c.product)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%q %q: %q %v, want %q", c.maker, c.product, got, ok, c.want)
		}
	}
}

func TestNewerVersion(t *testing.T) {
	t.Parallel()
	if !NewerVersion("2026.12.19.10", "2026.12.19.9") || NewerVersion("2026.12.19.1", "2026.12.19.1") || !NewerVersion("2026.01.01.1", "") {
		t.Error("version order")
	}
}
