package productid

import (
	"slices"
	"strings"
	"testing"
)

func TestMakerBrandAndSameMaker(t *testing.T) {
	for in, want := range map[string]string{
		"Grandstream Networks, Inc.":                     "grandstream",
		"Hangzhou Hikvision Digital Technology Co.,Ltd.": "hikvision",
		"Ubiquiti Inc":                        "ubiquiti",
		"Ubiquiti Networks, Inc.":             "ubiquiti",
		"Hewlett Packard":                     "hp",
		"Hewlett Packard Enterprise":          "hp",
		"HPE":                                 "hp",
		"TP-Link Systems Inc.":                "tplink",
		"D-Link Corporation":                  "dlink",
		"Shenzhen Tenda Technology Co., Ltd.": "tenda",
		"":                                    "",
	} {
		if got := MakerBrand(in); got != want {
			t.Errorf("MakerBrand(%q) = %q, want %q", in, got, want)
		}
	}
	for _, tc := range []struct {
		maker, vendor string
		want          bool
	}{
		{"Grandstream Networks, Inc.", "grandstream", true},
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "hikvision", true},
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "hangzhou", false}, // a place is no maker
		{"Hangzhou Hikvision Digital Technology Co.,Ltd.", "digital", false},
		{"Hewlett Packard", "hpe", true},
		{"Hewlett Packard", "hp", true},
		{"Ubiquiti Inc", "ubnt", true},
		{"Ubiquiti Inc", "ui", true},
		{"Grandstream Networks, Inc.", "grandstreamx", false},
		{"Grandstream Networks, Inc.", "wpscan", false}, // an assigner of CVEs is no maker
		{"TP-Link Systems Inc.", "tp-link", true},
		{"TP-Link Systems Inc.", "d-link", false},
		{"", "grandstream", false},
	} {
		if got := SameMaker(tc.maker, tc.vendor); got != tc.want {
			t.Errorf("SameMaker(%q, %q) = %v, want %v", tc.maker, tc.vendor, got, tc.want)
		}
	}
}

func TestCardIsMaker(t *testing.T) {
	for _, tc := range []struct {
		mac, maker string
		want       bool
	}{
		{"00:0b:82:e1:cf:26", "Grandstream Networks, Inc.", true},
		{"bc:ba:c2:0d:d3:40", "Hangzhou Hikvision Digital Technology Co.,Ltd.", true},
		{"24:5a:4c:11:7f:f8", "Ubiquiti Inc", true},
		{"94:57:a5:68:6c:aa", "Hewlett Packard", true},
		{"00:0b:82:e1:cf:26", "Hangzhou Hikvision Digital Technology Co.,Ltd.", false}, // a forged frame: another maker's card
		{"02:0b:82:e1:cf:26", "Grandstream Networks, Inc.", false},                     // a locally administered card has no maker
		{"", "Grandstream Networks, Inc.", false},
		{"not a mac", "Grandstream Networks, Inc.", false},
	} {
		if got := CardIsMaker(tc.mac, tc.maker); got != tc.want {
			t.Errorf("CardIsMaker(%q, %q) = %v, want %v", tc.mac, tc.maker, got, tc.want)
		}
	}
}

// TestReadFirmware is every string the producers emit for a firmware (the shared reader reads all of them).
func TestReadFirmware(t *testing.T) {
	for in, want := range map[string]string{
		"Grandstream GXP1610 firmware 1.0.4.152":          "1.0.4.152",
		"Hikvision firmware V5.5.83 build 190221":         "V5.5.83 build 190221",
		"Ubiquiti UniFi AP firmware 6.7.57.15670":         "6.7.57.15670",
		"HPE iLO 4 firmware 2.77":                         "2.77",
		"TP-Link firmware 3.0.6 Build 20200805 Rel.55968": "3.0.6 Build 20200805 Rel.55968",
		"FortiAP firmware 7.2.4":                          "7.2.4",
		"Firmware version: 2.1.0":                         "2.1.0",
		"acme firmware v1.2":                              "v1.2",
		"JUNOS 15.1R7.9":                                  "",
		"firmware":                                        "",
		"firmware latest":                                 "",
		"firmware 1.0\x00":                                "",
		"a firmware 1234567890123456789012345678901234567890123456789012345678901234567890": "",
	} {
		got, ok := ReadFirmware(in)
		if got != want || ok != (want != "") {
			t.Errorf("ReadFirmware(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestMatchModel(t *testing.T) {
	for _, tc := range []struct {
		model, product string
		want           ModelRel
	}{
		{"GXP1610", "gxp1610_firmware", ModelExact},
		{"GXP1610", "gxp1610", ModelExact},
		{"GXP1610", "GXP1610", ModelExact},
		{"GXP1610", "gxp1615_firmware", ModelNone},  // another model
		{"GXP1610", "gxp16101_firmware", ModelNone}, // a model that holds the characters of this one
		{"GXP1610", "gxp1610w_firmware", ModelNone},
		{"DS-2CD2423G0-IW", "ds-2cd2423g0-iw_firmware", ModelExact},
		{"DS-2CD2021G1-I", `ds-2cd2021g1-i\(w\)_firmware`, ModelExact}, // the row names I and IW
		{"DS-2CD2021G1-IW", `ds-2cd2021g1-i\(w\)_firmware`, ModelExact},
		{"DS-2CD2021G1-IS", `ds-2cd2021g1-i\(w\)_firmware`, ModelNone},
		{"DS-2CD2026G2-SL", `ds-2cd2026g2-iu\/sl_firmware`, ModelExact},
		{"DS-2CD2026G2-IU", `ds-2cd2026g2-iu\/sl_firmware`, ModelExact},
		{"DS-2CD2026G2-I", `ds-2cd2026g2-iu\/sl_firmware`, ModelNone},
		{"DS-2CD2423G0-IW", "DS-2CD Series", ModelSeries},
		{"DS-2CD2423G0-IW", "ds-2cd2xx3g0", ModelSeries}, // two x stand for two characters
		{"DS-2CD2423G0-IW", "ds-2cd2x3g0", ModelNone},    // one x is a letter
		{"DS-2CD2423G0-IW", "ds-2cd2xx3g0-iw", ModelSeries},
		{"DS-2CD2423G0-IW", "ds-2cd2xx1g0", ModelNone},
		{"DS-2CD6365G0", "ds-2cd63xx_series_firmware", ModelSeries}, // a family named with an x run (CVE-2017-7921)
		{"DS-2DF8225IX", "ds-2dfx_series_firmware", ModelSeries},    // one x before the family word: any model of the family
		{"DS-2CD2423G0-IW", "ds-2cd63xx_series_firmware", ModelNone},
		{"DS-2DE4225IW", "ds-2dfx_series_firmware", ModelNone},
		{"U6-Lite", "u6-lite_firmware", ModelExact},
		{"U6-Lite", "u6-lr_firmware", ModelNone},
		{"U6-Lite", "u6_firmware", ModelNone},
		{"AX1800", "ax1800", ModelExact},
		{"ax", "ax", ModelNone}, // too short to be a model
		{"", "gxp1610", ModelNone},
	} {
		if got := MatchModel(tc.model, tc.product); got != tc.want {
			t.Errorf("MatchModel(%q, %q) = %d, want %d", tc.model, tc.product, got, tc.want)
		}
	}
}

func TestDeriveStatement(t *testing.T) {
	gx, ok := DeriveStatement("Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	if !ok || gx.Version != "1.0.4.152" || gx.Product.Vendor != "grandstream" || gx.Product.Product != "grandstream firmware" || gx.Product.Display != "Grandstream firmware" {
		t.Fatalf("GXP1610: %+v, %v", gx.Product, ok)
	}
	if !gx.OnCard("00:0b:82:e1:cf:26") || gx.OnCard("bc:ba:c2:0d:d3:40") || gx.OnCard("") {
		t.Fatal("the statement counts on the maker's card only")
	}
	if !gx.Orderable() {
		t.Fatal("a dotted firmware is orderable")
	}
	hik, ok := DeriveStatement("Hangzhou Hikvision Digital Technology Co.,Ltd.", "DS-2CD2423G0-IW", "Hikvision firmware V5.5.83 build 190221")
	if !ok || hik.Product.Vendor != "hikvision" || hik.Version != "V5.5.83 build 190221" || hik.Product.Display != "Hikvision firmware" || !IsOwnFirmware(hik.Product.Vendor, hik.Product.Product) {
		t.Fatalf("Hikvision: %+v, %v", hik.Product, ok)
	}
	if _, ok := DeriveStatement("Ubiquiti Inc", "U6-Lite", "Ubiquiti UniFi AP firmware 6.7.57.15670"); !ok {
		t.Fatal("UniFi's text names the maker, the model comes from the device")
	}
	if ilo, ok := DeriveStatement("Hewlett Packard", "iLO 4", "HPE iLO 4 firmware 2.77"); !ok || ilo.Product.Vendor != "hp" {
		t.Fatalf("iLO: %+v, %v", ilo.Product, ok)
	}
	if _, ok := DeriveStatement("Ubiquiti Inc", "U6-Lite", "Ubiquiti U6-Lite firmware 6.7.57.15670"); !ok {
		t.Fatal("a text that names the device's own model")
	}
	if _, ok := DeriveStatement("TP-Link Systems Inc.", "Archer C7", "TP-Link firmware 3.0.6 Build 20200805 Rel.55968"); !ok {
		t.Fatal("a maker written in two words")
	}
	for _, tc := range []struct{ maker, model, text string }{
		{"Grandstream Networks, Inc.", "", "Grandstream GXP1610 firmware 1.0.4.152"},                    // no model
		{"Grandstream Networks, Inc.", "GX", "Grandstream GXP1610 firmware 1.0.4.152"},                  // a model too short
		{"", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152"},                                       // no maker
		{"Grandstream Networks, Inc.", "GXP1610", "JUNOS 15.1R7.9"},                                     // no firmware
		{"Grandstream Networks, Inc.", "GXP1610", "Acme Widget firmware 2.0"},                           // another product's text
		{"Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware junk"},                  // no version
		{"Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1615 firmware 1.0.4.152"},             // the text names another model of the maker
		{"Hewlett Packard Enterprise", "ProLiant DL380 Gen9", "HPE iLO 4 firmware 2.77"},                // the BMC's firmware is not the server's
		{"Grandstream Networks, Inc.", strings.Repeat("GXP1610", 10), "Grandstream firmware 1.0.4.152"}, // no model is that long
		{"Hewlett Packard", "Widget 1", "Touchpad firmware 2.77"},                                       // "hp" inside a word is no maker
	} {
		if _, ok := DeriveStatement(tc.maker, tc.model, tc.text); ok {
			t.Errorf("DeriveStatement(%q, %q, %q) read a statement", tc.maker, tc.model, tc.text)
		}
	}
}

// The line inventory writes is the maker's firmware, whatever model the record gives: the model only decides what the matcher compares
// (DeriveStatement), so a model that changes never changes the line.
func TestReadStatementForIsTheMakersFirmwareWhateverTheModel(t *testing.T) {
	const text = "Grandstream GXP1610 firmware 1.0.4.152"
	var keys []string
	for _, model := range []string{"GXP1610", "LG webOS TV", "X", strings.Repeat("A", 200)} {
		st, ok := ReadStatementFor("Grandstream Networks, Inc.", model, text)
		if !ok || !st.Derived() || st.Version != "1.0.4.152" {
			t.Fatalf("model %.20q: %+v %v", model, st.Product, ok)
		}
		keys = append(keys, st.Product.Key+" "+st.Group())
	}
	if len(slices.Compact(keys)) != 1 {
		t.Errorf("the line moves with the model: %v", keys)
	}
	if _, ok := ReadStatementFor("Grandstream Networks, Inc.", "", text); ok {
		t.Error("a device with no model has no firmware line")
	}
	if _, ok := DeriveStatement("Grandstream Networks, Inc.", "LG webOS TV", text); ok {
		t.Error("the matcher reads no model the text does not name")
	}
	if IsOwnFirmware("grandstream", "GXP1610 firmware") || IsOwnFirmware("acme", "grandstream firmware") || !IsOwnFirmware("hp", "hp firmware") {
		t.Error("IsOwnFirmware")
	}
}

func TestReadStatementForPrefersTheRow(t *testing.T) {
	s, ok := ReadStatementFor("Juniper Networks, Inc.", "EX4200-48T", "JUNOS 15.1R7.9")
	if !ok || s.derived || s.Product.Vendor != "Juniper" {
		t.Fatalf("a network OS row reads its own text: %+v %v", s.Product, ok)
	}
	if s, ok := ReadStatementFor("Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152"); !ok || !s.derived {
		t.Fatalf("no row: the derived statement, got %+v %v", s.Product, ok)
	}
}

func TestDerivedCompare(t *testing.T) {
	a, _ := DeriveStatement("Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	b, _ := DeriveStatement("Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.7.81")
	c, _ := DeriveStatement("Hangzhou Hikvision Digital Technology Co.,Ltd.", "DS-2CD2423G0-IW", "Hikvision firmware V5.5.83 build 190221")
	if r, ok := a.Compare(b); !ok || r != -1 {
		t.Fatalf("two versions of one firmware order: %d %v", r, ok)
	}
	if _, ok := a.Compare(c); ok {
		t.Fatal("two makers' firmware never order")
	}
	if a.Group() != b.Group() || a.Group() == c.Group() {
		t.Fatal("a maker's firmware is one group")
	}
}

// A card of a module, contract or virtual maker says nothing of the device's maker; a whole-device maker's card does.
func TestWholeDeviceCard(t *testing.T) {
	for _, tc := range []struct {
		mac  string
		want bool
	}{
		{"00:1b:a9:00:00:01", true},  // Brother industries
		{"00:05:85:00:00:01", true},  // Juniper Networks
		{"00:50:81:00:00:01", true},  // Murata Machinery: whole printers, not the module maker
		{"18:47:3d:00:00:01", false}, // Chongqing Fugui: a Wi-Fi module
		{"00:4b:12:00:00:01", false}, // Espressif
		{"00:14:a4:00:00:01", false}, // Hon Hai
		{"00:12:f0:00:00:01", false}, // Intel Corporate
		{"00:0e:6d:00:00:01", false}, // Murata Manufacturing
		{"00:0c:29:00:00:01", false}, // VMware
		{"52:54:00:76:6d:02", false}, // QEMU: locally administered, no maker
		{"", false},
	} {
		if got := WholeDeviceCard(tc.mac); got != tc.want {
			t.Errorf("WholeDeviceCard(%q) = %v, want %v (card %q)", tc.mac, got, tc.want, MakerOfCard(tc.mac))
		}
	}
}
