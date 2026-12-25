package findings

import (
	"slices"
	"testing"
	"time"
)

// A program's publisher is the maker's legal name and its name carries a bitness note: NVD's zabbix:zabbix_agent is the same product,
// so the pass reaches the row (the scope keeps it, the device's index holds it) and the range decides, both ways.
func TestMatch_ALooseNameReachesTheMakersRows(t *testing.T) {
	t.Parallel()
	line := func(ver string) Asset {
		return Asset{ID: "pc", Name: "pc", Software: []Software{{ID: "s-z", Display: "Zabbix Agent (64-bit)", Vendor: "Zabbix SIA",
			Product: "Zabbix Agent (64-bit)", Version: ver, Source: "agent"}}}
	}
	v := catalogueOnly("CVE-2026-71001", "cpe:2.3:a:zabbix:zabbix_agent:*:*:*:*:*:*:*:*", "6.0.0", "6.0.5")
	ParseCPEs([]Vuln{v})
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	sc := NewMatchScope([]Asset{line("6.0.1")}, nil)
	if !sc.Keep("zabbix", "zabbix_agent", false) || sc.Keep("zabbix", "zabbix_server", false) {
		t.Error("the scope does not keep the publisher's product under NVD's name only")
	}
	set := newMatchSet([]Vuln{v})
	if got := set.forDevice(line("6.0.1")); len(got) != 1 {
		t.Fatalf("the device's entries %d, want NVD's row of the maker under its other spelling", len(got))
	}
	if res := MatchAsset(line("6.0.1"), []Vuln{v}, nil, now); len(res.New) != 1 || res.New[0].Basis != BasisVersion {
		t.Errorf("6.0.1: new %+v, want one finding by version", res.New)
	}
	if res := MatchAsset(line("6.0.7"), []Vuln{v}, map[string]bool{v.CVE: true}, now); len(res.New)+len(res.Existing) != 0 || len(res.NotAffected) != 1 {
		t.Errorf("6.0.7: new %d existing %d not affected %d, want the finding the name opened closed by its range", len(res.New), len(res.Existing), len(res.NotAffected))
	}
}

// Another word is another product: FortiClient EMS is not FortiClient, and Fortra is not Fortinet.
func TestMatch_ALooseNameIsNoOtherProduct(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "pc", Name: "pc", Software: []Software{{ID: "s-f", Display: "FortiClient EMS", Vendor: "Fortinet Technologies Inc",
		Product: "FortiClient EMS", Version: "7.0.1", Source: "agent"}}}
	vs := []Vuln{
		catalogueOnly("CVE-2026-71002", "cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:*:*:*", "", "7.0.5"),
		catalogueOnly("CVE-2026-71003", "cpe:2.3:a:fortra:forticlient_ems:*:*:*:*:*:*:*:*", "", "7.0.5"),
		catalogueOnly("CVE-2026-71004", "cpe:2.3:a:fortinet:forticlient_enterprise_management_server:*:*:*:*:*:*:*:*", "", "7.0.5"),
	}
	ParseCPEs(vs)
	if res := MatchAsset(a, vs, nil, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)); len(res.New) != 0 {
		t.Errorf("new %+v, want none", res.New)
	}
}

// CISA's key "Fortinet|FortiOS" is the line a program's publisher writes "Fortinet Technologies Inc", and "Fortinet|Multiple Products"
// reaches every line of the maker under any spelling.
func TestKeyedTo_TheListsKeyUnderEverySpellingOfTheMaker(t *testing.T) {
	t.Parallel()
	s := Software{Vendor: "Fortinet Technologies Inc", Product: "FortiOS", KevKeys: []string{"fortinet technologies inc|fortios"}}
	for _, tc := range []struct {
		v    Vuln
		want bool
	}{
		{Vuln{Vendor: "Fortinet", Product: "FortiOS"}, true},
		{Vuln{Vendor: "Fortinet", Product: "Multiple Products"}, true},
		{Vuln{Vendor: "Fortinet", Product: "FortiClient"}, false},
		{Vuln{Vendor: "Fortra", Product: "FortiOS"}, false},
		{Vuln{Vendor: "Fortra", Product: "Multiple Products"}, false},
	} {
		if got := keyedTo(s, newSWInfo(s, ""), tc.v); got != tc.want {
			t.Errorf("%s|%s: keyed %v, want %v", tc.v.Vendor, tc.v.Product, got, tc.want)
		}
		if got := keyedBy(rowKeys(s, newSWInfo(s, "")), keyOf(tc.v)); got != tc.want {
			t.Errorf("%s|%s: keyedBy %v, want %v", tc.v.Vendor, tc.v.Product, got, tc.want)
		}
	}
	if keys := rowKeys(s, newSWInfo(s, "")).keys; !slices.Contains(keys, "fortinet technologies inc|fortios") {
		t.Errorf("row keys %q lost the line's own key", keys)
	}
}

// The AI's research reads the rows of the product a question is about under any spelling of its maker.
func TestKeyProduct_ARowOfTheMakersOtherSpelling(t *testing.T) {
	t.Parallel()
	own := keyProduct("fortinet technologies inc|forticlient vpn")
	if !own(ProductRef{Vendor: "fortinet", Product: "forticlient_vpn"}) || own(ProductRef{Vendor: "fortinet", Product: "forticlient_ems"}) {
		t.Error("the research reads another product, or misses the product under NVD's spelling")
	}
}

// A product the maker writes with a spelling of its own name in front ("HPE OneView" of Hewlett Packard Enterprise) is NVD's hpe:oneview:
// only whole words that spell the maker are cut, never the class key "hp" out of "hpe".
func TestMatch_ALooseNameCutsTheMakersWholeWordOnly(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "srv", Name: "srv", Software: []Software{{ID: "s-ov", Display: "HPE OneView", Vendor: "Hewlett Packard Enterprise",
		Product: "HPE OneView", Version: "6.0.1", Source: "agent"}}}
	v := catalogueOnly("CVE-2026-71010", "cpe:2.3:a:hpe:oneview:*:*:*:*:*:*:*:*", "6.0.0", "6.0.5")
	ParseCPEs([]Vuln{v})
	if !NewMatchScope([]Asset{a}, nil).Keep("hpe", "oneview", false) {
		t.Error("the scope does not keep hpe:oneview")
	}
	if res := MatchAsset(a, []Vuln{v}, nil, time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)); len(res.New) != 1 {
		t.Errorf("new %+v, want the finding of hpe:oneview", res.New)
	}
}
