package main

import (
	"maps"
	"slices"
	"testing"
)

// iLO 4's two NVD names (integrated_lights-out_4 and its _firmware, both titled "(iLO 4)") and its hardware are one stem: the alias stays.
// A title's firmware code, part number or word is no alias, nor is a token that is not the product's initials.
func TestModelAliases_IlO4SurvivesItsOwnSpellings(t *testing.T) {
	t.Parallel()
	got, dropped := build([]name{
		{part: "o", vendor: "hp", product: "integrated_lights-out_4", titles: []string{"HP Integrated Lights-Out 4 (iLO 4)"}},
		{part: "o", vendor: "hp", product: "integrated_lights-out_4_firmware", titles: []string{"HP Integrated Lights-Out 4 (iLO 4) Firmware 2.77"}},
		{part: "h", vendor: "hp", product: "integrated_lights-out_4", titles: []string{"HP Integrated Lights-Out 4 (iLO 4)"}},
		{part: "o", vendor: "zyxel", product: "ex5510-b0_firmware", titles: []string{"Zyxel EX5510-B0 Firmware (ABQX10)"}},
		{part: "h", vendor: "hpe", product: "aruba_cx_4100i_24_port_jl818a", titles: []string{"HPE Aruba CX 4100i 24-port (JL818A)"}},
		{part: "o", vendor: "canon", product: "eos_d60_firmware", titles: []string{"Canon EOS D60 Firmware (Initial Release)"}},
		{part: "o", vendor: "acme", product: "gate_7_firmware", titles: []string{"Acme Gate 7 Firmware (v2.1)"}},
	})
	if want := map[string]string{"hp|ilo4": "integratedlightsout4"}; !maps.Equal(got, want) || dropped != 0 {
		t.Errorf("aliases %v (dropped %d), want %v", got, dropped, want)
	}
}

// A token that names two products of one maker (two stems, also under two spellings of the maker: hp and hpe) names neither: it is
// dropped.
func TestModelAliases_AnAliasOnTwoStemsIsDropped(t *testing.T) {
	t.Parallel()
	got, dropped := build([]name{
		{part: "o", vendor: "acme", product: "secure_access_700_firmware", titles: []string{"Acme Secure Access 700 (SA700) Firmware"}},
		{part: "o", vendor: "acme", product: "storage_array_700_firmware", titles: []string{"Acme Storage Array 700 (SA700) Firmware"}},
		{part: "o", vendor: "acme", product: "secure_access_2000_firmware", titles: []string{"Acme Secure Access 2000 (SA2000) Firmware"}},
		{part: "o", vendor: "hp", product: "integrated_lights-out_9_firmware", titles: []string{"HP Integrated Lights-Out 9 (iLO 9) Firmware"}},
		{part: "o", vendor: "hpe", product: "insight_lights-out_9_firmware", titles: []string{"HPE Insight Lights-Out 9 (iLO 9) Firmware"}},
	})
	if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, []string{"acme|sa2000"}) || dropped != 2 {
		t.Errorf("aliases %v (dropped %d), want only acme|sa2000 and two dropped", got, dropped)
	}
}

// Only device names are read: hardware and a device's firmware, never an operating system.
func TestModelAliases_OnlyDevices(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		part, product string
		want          bool
	}{{"h", "integrated_lights-out_4", true}, {"o", "x_firmware", true}, {"o", "windows_server_2008", false}, {"a", "x_firmware", false}} {
		if got := device(c.part, c.product); got != c.want {
			t.Errorf("device(%s, %s) = %v", c.part, c.product, got)
		}
	}
}

// A CPE name's escaped colon stays inside its field, so the product name list never holds a name cut at it.
func TestSplitCPE_EscapedColon(t *testing.T) {
	t.Parallel()
	got := splitCPE(`cpe:2.3:a:acme:widget\:pro:1.0:*:*:*:*:*:*:*`)
	if len(got) != 13 || got[3] != "acme" || got[4] != `widget\:pro` {
		t.Errorf("fields %q", got)
	}
}

// A picker row names the maker as the dictionary's title writes it (never NVD's lower-case vendor key, which stays the row's vendor),
// and a title that says the maker twice loses its head: the product's own name keeps the maker once.
func TestDeviceProducts_MakerShownOnceAsTitlesWriteIt(t *testing.T) {
	t.Parallel()
	names := []name{
		{part: "o", vendor: "dell", product: "integrated_dell_remote_access_controller_9_firmware", titles: []string{"Dell Integrated Dell Remote Access Controller 9 (iDRAC9) Firmware 4.40"}},
		{part: "o", vendor: "hp", product: "integrated_lights-out_4_firmware", titles: []string{"HP Integrated Lights-Out 4 (iLO 4) Firmware 2.77"}},
		{part: "o", vendor: "ui", product: "unifi_dream_router_7_firmware", titles: []string{"Ubiquiti UniFi Dream Router 7 Firmware (UDR7)"}},
		{part: "o", vendor: "acme", product: "green_access_gate_7_firmware", titles: []string{"Green Access Gate 7 Firmware (GAG7) by Acme"}},
	}
	aliases, _ := build(names)
	got := map[string]deviceRow{}
	for _, r := range deviceProducts(names, aliases) {
		got[r.Product] = r
	}
	for product, want := range map[string][3]string{
		"integrated_dell_remote_access_controller_9_firmware": {"Integrated Dell Remote Access Controller 9 (iDRAC9)", "Dell", "dell"},
		"integrated_lights-out_4_firmware":                    {"HP Integrated Lights-Out 4 (iLO 4)", "HP", "hp"},
		"unifi_dream_router_7_firmware":                       {"Ubiquiti UniFi Dream Router 7 Firmware (UDR7)", "Ubiquiti", "ui"},
		"green_access_gate_7_firmware":                        {"Green Access Gate 7 Firmware (GAG7) by Acme", "acme", "acme"},
	} {
		r, ok := got[product]
		if !ok {
			t.Errorf("%s: no row (rows %v, aliases %v)", product, got, aliases)
			continue
		}
		if r.Display != want[0] || r.Maker != want[1] || r.Vendor != want[2] {
			t.Errorf("%s: display %q maker %q vendor %q, want %q", product, r.Display, r.Maker, r.Vendor, want)
		}
	}
}
