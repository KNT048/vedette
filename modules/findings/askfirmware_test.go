package findings

import (
	"slices"
	"testing"
	"time"
)

// askDevice is a printer whose firmware line inventory wrote from its answer to the box's question (source ask): its card is its Wi-Fi
// module's maker, so an announcement on it would not count; the answer counts without a card check.
func askDevice(model, text, version string) Asset {
	return Asset{ID: "d-prn", Name: "printer", Model: model, MAC: "00:0c:29:9c:85:ff", AskedOS: said(text), Software: []Software{{
		ID: "s-prn", Display: "Brother firmware", Vendor: "brother", Product: "brother firmware", Version: version, Source: "ask"}}}
}

var brotherRow = Affected{CPE: "cpe:2.3:o:brother:dcp-t720dw_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.24"}}

// The printer's answer makes its firmware line the device's own word: every CVE that names the model is compared with it, on any card.
func TestFirmwareStatedFromAsk(t *testing.T) {
	t.Parallel()
	v := fwVuln("CVE-2026-5001", brotherRow)
	if got, _ := fwCVEs(t, askDevice("DCP-T720DW", "Brother DCP-T720DW firmware 1.23", "1.23"), v); !slices.Equal(got, []string{"CVE-2026-5001"}) {
		t.Fatalf("findings %v", got)
	}
	if got, _ := fwCVEs(t, askDevice("DCP-T720DW", "Brother DCP-T720DW firmware 1.24", "1.24"), v); len(got) != 0 {
		t.Fatalf("the fixed firmware: %v", got)
	}
	// an answer of another version than the line's vouches for nothing
	a := askDevice("DCP-T720DW", "Brother DCP-T720DW firmware 1.30", "1.23")
	if firmwareStated(a, a.Software[0]) {
		t.Fatal("an answer of another version vouched for the line")
	}
	// another model's answer is no statement of this model's firmware
	b := askDevice("DCP-T720DW", "Brother DCP-T820DW firmware 1.23", "1.23")
	if firmwareStated(b, b.Software[0]) {
		t.Fatal("another model's answer vouched for the line")
	}
}

// The asked line is the device's statement (stated), named so to a person: never the device's SNMP answer, never verified.
func TestAskLineIsStatedNotVerified(t *testing.T) {
	t.Parallel()
	a := askDevice("DCP-T720DW", "Brother DCP-T720DW firmware 1.23", "1.23")
	rows := withStated(a, a.Software)
	if !rows[0].stated {
		t.Fatal("the asked line is not stated")
	}
	if k := knownVersion(a, a.Software[0]); k == nil || k.Source != VersionByStated {
		t.Fatalf("known version %+v", k)
	}
	if !ownFirmware(a.Software[0]) {
		t.Fatal("an asked line is no own firmware")
	}
}

// A date code a printer answers never compares with a dotted bound: the row says nothing of the device (the side that keeps a finding
// open), and a row in its own notation is read.
func TestAskDatecodeNeverComparesWithDottedBound(t *testing.T) {
	t.Parallel()
	a := Asset{ID: "d-hp", Name: "printer", Model: "M402dn", MAC: "00:0c:29:9c:85:ff", AskedOS: said("HP LaserJet Pro M402dn firmware 20160608"),
		Software: []Software{{ID: "s-hp", Display: "HP firmware", Vendor: "hp", Product: "hp firmware", Version: "20160608", Source: "ask"}}}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	dotted := fwVuln("CVE-2026-5002", Affected{CPE: "cpe:2.3:o:hp:m402dn_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "4.11.2.1"}})
	if res := MatchAsset(a, []Vuln{dotted}, nil, now); slices.Contains(res.Reached, "s-hp") || len(res.New) != 0 {
		t.Fatalf("a dotted bound read a date code: reached %v new %v", res.Reached, res.New)
	}
	same := fwVuln("CVE-2026-5003", Affected{CPE: "cpe:2.3:o:hp:m402dn_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "20170101"}})
	if got, _ := fwCVEs(t, a, same); !slices.Equal(got, []string{"CVE-2026-5003"}) {
		t.Fatalf("a bound in the line's own notation: %v", got)
	}
}
