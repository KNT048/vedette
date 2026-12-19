package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	gxpMAC   = "00:0b:82:e1:cf:26" // an IEEE block of Grandstream Networks
	otherMAC = "00:0c:29:9c:85:ff" // another maker's card
	fwNow    = "2026-12-17T10:00:00Z"
)

// fwDevice is a device whose own firmware is the line inventory writes for it (the maker's firmware: "<brand> firmware" of the maker's
// brand, productid ReadOwnFirmware) and that announced it on mac.
func fwDevice(maker, brand, model, mac, text, version string) Asset {
	return Asset{ID: "d-fw", Name: "phone", Model: model, MAC: mac, StatedOS: said(text), Software: []Software{{
		ID: "s-fw", Display: maker + " firmware", Vendor: brand, Product: brand + " firmware", Version: version, Source: "passive"}}}
}

func fwVuln(cve string, rows ...Affected) Vuln {
	v := Vuln{CVE: cve, Published: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), Affected: rows}
	ParseCPEs([]Vuln{v})
	vs := []Vuln{v}
	ParseCPEs(vs)
	return vs[0]
}

func fwCVEs(t *testing.T, a Asset, vulns ...Vuln) (found, asked []string) {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	res := MatchAsset(a, vulns, nil, now)
	for _, m := range res.New {
		if m.Basis != BasisVersion {
			t.Errorf("%s: basis %s", m.CVE, m.Basis)
		}
		found = append(found, m.CVE)
	}
	for _, m := range res.NameOnly {
		asked = append(asked, m.CVE)
	}
	for _, u := range res.Unchecked {
		asked = append(asked, u.CVE)
	}
	slices.Sort(found)
	return found, asked
}

var (
	gxpNVD = Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.81"},
		Hardware: []string{"grandstream:gxp1610"}, HardwareRead: true}
	gxpCNA = Affected{CPE: "cpe:2.3:*:grandstream:gxp1610:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.80"}, CNARow: true}
)

// The device the owner named: a Grandstream phone that announces its model and firmware on its maker's card is compared with every
// CVE that names it, from NVD's rows and from the CVE record's alike, and a fixed firmware or another model is not.
func TestFirmware_AnnouncedFirmwareMeetsTheCVEsThatNameTheModel(t *testing.T) {
	t.Parallel()
	phone := func(ver string) Asset {
		return fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware "+ver, ver)
	}
	for _, tc := range []struct {
		name string
		a    Asset
		v    Vuln
		want []string
	}{
		{"NVD row", phone("1.0.4.152"), fwVuln("CVE-2026-2329", gxpNVD), []string{"CVE-2026-2329"}},
		{"CVE record row", phone("1.0.4.152"), fwVuln("CVE-2026-2329", gxpCNA), []string{"CVE-2026-2329"}},
		{"both rows, one finding", phone("1.0.4.152"), fwVuln("CVE-2026-2329", gxpNVD, gxpCNA), []string{"CVE-2026-2329"}},
		{"the fixed firmware", phone("1.0.7.81"), fwVuln("CVE-2026-2329", gxpNVD, gxpCNA), nil},
		{"a firmware past the fix", phone("1.0.8.1"), fwVuln("CVE-2026-2329", gxpNVD), nil},
		{"another model", fwDevice("Grandstream", "grandstream", "GXP1615", gxpMAC, "Grandstream GXP1615 firmware 1.0.4.152", "1.0.4.152"),
			fwVuln("CVE-2026-2329", gxpNVD, gxpCNA), nil},
		{"a model that holds the characters of another", fwDevice("Grandstream", "grandstream", "GXP16101", gxpMAC, "Grandstream GXP16101 firmware 1.0.4.152", "1.0.4.152"),
			fwVuln("CVE-2026-2329", gxpNVD, gxpCNA), nil},
	} {
		got, _ := fwCVEs(t, tc.a, tc.v)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The maker must agree, the part must be firmware, and the hardware list must hold the model.
func TestFirmware_GuardsOfTheRowsThatNameTheModel(t *testing.T) {
	t.Parallel()
	a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
	for _, tc := range []struct {
		name string
		row  Affected
		want int
	}{
		{"another maker's product of the same name", Affected{CPE: "cpe:2.3:o:othermaker:gxp1610_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.81"}}, 0},
		{"an assigner is no maker", Affected{CPE: "cpe:2.3:*:wpscan:gxp1610:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.81"}}, 0},
		{"the hardware, not the firmware", Affected{CPE: "cpe:2.3:h:grandstream:gxp1610:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.81"}}, 0},
		{"an application of the name", Affected{CPE: "cpe:2.3:a:grandstream:gxp1610:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.7.81"}}, 0},
		{"a hardware list that does not hold the model", Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*",
			Range: VersionRange{EndExcl: "1.0.7.81"}, Hardware: []string{"grandstream:gxp1625"}, HardwareRead: true}, 0},
		{"a hardware list that holds it", gxpNVD, 1},
		{"a hardware list too long to keep", Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*",
			Range: VersionRange{EndExcl: "1.0.7.81"}, Hardware: []string{"*"}, HardwareRead: true}, 1},
		{"a range in another notation", Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: `5.21\(aazf.10\)c0`}}, 0},
	} {
		got, _ := fwCVEs(t, a, fwVuln("CVE-2026-0001", tc.row))
		if len(got) != tc.want {
			t.Errorf("%s: findings %v, want %d", tc.name, got, tc.want)
		}
	}
}

// A frame names any MAC: a statement on a card of another maker is no word of the device, and a device with no card confirmed has none.
func TestFirmware_OnlyTheMakersCardMakesItTheDevicesWord(t *testing.T) {
	t.Parallel()
	v := fwVuln("CVE-2026-2329", gxpNVD)
	for _, mac := range []string{otherMAC, ""} {
		a := fwDevice("Grandstream", "grandstream", "GXP1610", mac, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
		found, asked := fwCVEs(t, a, v)
		if len(found) != 0 {
			t.Errorf("mac %q: a finding from a statement no card vouches for: %v", mac, found)
		}
		if len(asked) != 1 {
			t.Errorf("mac %q: want the question (version from the network), got %v", mac, asked)
		}
	}
	a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
	a.StatedOS = said("Grandstream GXP1610 firmware 1.0.1.1") // the announcement is not the line's version
	if found, _ := fwCVEs(t, a, v); len(found) != 0 {
		t.Errorf("a statement of another version vouched for the line: %v", found)
	}
}

// Hikvision writes a model family as grammar in NVD; the model itself is read through it. A series row is no finding.
func TestFirmware_HikvisionGrammarAndSeries(t *testing.T) {
	t.Parallel()
	const hikMAC = "bc:ba:c2:0d:d3:40"
	cam := func(model string) Asset {
		return fwDevice("Hikvision", "hikvision", model, hikMAC, "Hikvision firmware V5.5.83 build 190221", "V5.5.83 build 190221")
	}
	grammar := Affected{CPE: `cpe:2.3:o:hikvision:ds-2cd2021g1-i\(w\)_firmware:*:*:*:*:*:*:*:*`, Range: VersionRange{EndExcl: "5.5.90"}}
	exact := Affected{CPE: "cpe:2.3:o:hikvision:ds-2cd2423g0-iw_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "5.5.90"}}
	series := Affected{CPE: "cpe:2.3:*:hikvision:ds-2cd_series:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "5.5.90"}}
	for _, tc := range []struct {
		model string
		row   Affected
		want  int
	}{
		{"DS-2CD2423G0-IW", exact, 1},
		{"DS-2CD2021G1-I", grammar, 1},
		{"DS-2CD2021G1-IW", grammar, 1},
		{"DS-2CD2021G1-IS", grammar, 0},
		{"DS-2CD2423G0-IW", series, 0}, // a family: a question, never a finding
		{"DS-2CD2423G0-IW", grammar, 0},
	} {
		if got, _ := fwCVEs(t, cam(tc.model), fwVuln("CVE-2026-0009", tc.row)); len(got) != tc.want {
			t.Errorf("%s vs %s: findings %v, want %d", tc.model, tc.row.CPE, got, tc.want)
		}
	}
}

// HP's firmware is NVD's "hp" for iLO 4 and "hpe" for iLO 5: one maker.
func TestFirmware_MakerClasses(t *testing.T) {
	t.Parallel()
	a := fwDevice("Hewlett Packard", "hp", "iLO5000", "94:57:a5:68:6c:aa", "HPE iLO5000 firmware 1.1", "1.1")
	for _, vendor := range []string{"hp", "hpe"} {
		row := Affected{CPE: "cpe:2.3:o:" + vendor + ":ilo5000_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.5"}}
		if got, _ := fwCVEs(t, a, fwVuln("CVE-2026-0007", row)); len(got) != 1 {
			t.Errorf("%s: findings %v, want 1", vendor, got)
		}
	}
}

// A row of every version is no finding for a CVE on no exploited list.
func TestFirmware_AllVersionsRowIsNoFindingUnlessExploited(t *testing.T) {
	t.Parallel()
	a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
	every := Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*"}
	if got, _ := fwCVEs(t, a, fwVuln("CVE-2026-0005", every)); len(got) != 0 {
		t.Errorf("every version: %v", got)
	}
	// a CVE record's "every version" (from 0, no end) is the same statement
	fromZero := Affected{CPE: "cpe:2.3:*:grandstream:gxp1610:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: "0"}, CNARow: true}
	if got, _ := fwCVEs(t, a, fwVuln("CVE-2026-0012", fromZero)); len(got) != 0 {
		t.Errorf("a CVE record's every version: %v", got)
	}
	exploited := fwVuln("CVE-2026-0012", fromZero)
	exploited.Vendor, exploited.Product = "Grandstream", "GXP1610"
	if got, _ := fwCVEs(t, a, exploited); len(got) != 1 {
		t.Errorf("a CVE record's every version on an exploited list: %v, want the finding", got)
	}
}

// The scope reaches the rows of the model whatever grammar they are written in, and a row of another model is not kept.
func TestFirmware_ScopeKeepsTheModelsRows(t *testing.T) {
	t.Parallel()
	sc := NewMatchScope([]Asset{fwDevice("Hikvision", "hikvision", "DS-2CD2021G1-I", "bc:ba:c2:0d:d3:40", "Hikvision firmware V5.5.83", "V5.5.83")}, nil)
	for product, want := range map[string]bool{
		`ds-2cd2021g1-i\(w\)_firmware`: true, "ds-2cd2021g1-i_firmware": true, "ds-2cd2021g1-i": true, "ds-2cd2021g1-is_firmware": false,
		"ds-2cd_series": true, "ds-2cd2026g2-iu\\/sl_firmware": false,
	} {
		if got := sc.Keep("hikvision", product, false); got != want {
			t.Errorf("Keep(hikvision, %q) = %v, want %v", product, got, want)
		}
	}
	if sc.Keep("someoneelse", "ds-2cd2021g1-i_firmware", false) {
		t.Error("another maker's row of the same name is kept")
	}
	// devices of one maker share its verdicts, and each model of it is kept
	cams := []Asset{
		fwDevice("Hikvision", "hikvision", "DS-2CD2021G1-I", "bc:ba:c2:0d:d3:40", "Hikvision firmware V5.5.83", "V5.5.83"),
		fwDevice("Hikvision", "hikvision", "DS-2CD2423G0-IW", "bc:ba:c2:0d:d3:41", "Hikvision firmware V5.5.83", "V5.5.83"),
		fwDevice("Hikvision", "hikvision", "DS-2CD2423G0-IW", "bc:ba:c2:0d:d3:42", "Hikvision firmware V5.5.83", "V5.5.83"),
		fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152"),
	}
	site := NewMatchScope(cams, nil)
	for _, r := range [][2]string{{"hikvision", "ds-2cd2021g1-i_firmware"}, {"hikvision", "ds-2cd2423g0-iw_firmware"}, {"grandstream", "gxp1610_firmware"}} {
		if !site.Keep(r[0], r[1], false) {
			t.Errorf("a site's scope does not keep %s:%s", r[0], r[1])
		}
	}
	if site.Keep("grandstream", "ds-2cd2423g0-iw_firmware", false) || site.Keep("hikvision", "gxp1610_firmware", false) {
		t.Error("a model is kept under another maker")
	}
	if len(site.fw) != 2 || len(site.fw["hikvision"].models) != 2 {
		t.Errorf("the scope holds %d makers, want 2 with Hikvision's two models once each", len(site.fw))
	}
	if sc.Empty() {
		t.Error("a scope of a firmware line is not empty")
	}
}

// A list may write the maker with a company word the device's brand lacks ("prosoft-technology" for "prosoft"): its entries are the line's
// candidates all the same.
func TestFirmware_MakerWrittenWithACompanyWord(t *testing.T) {
	t.Parallel()
	a := fwDevice("Prosoft", "prosoft", "ICX35-HWC", "", "", "1.2")
	a.SNMPOS = "Prosoft ICX35-HWC firmware 1.2" // the device's own answer to the box's SNMP read: no card is needed
	row := Affected{CPE: "cpe:2.3:o:prosoft-technology:icx35-hwc_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.3"}}
	if got, _ := fwCVEs(t, a, fwVuln("CVE-2017-0235", row)); len(got) != 1 {
		t.Errorf("findings %v, want 1", got)
	}
}

// A notation of letters and numbers the generic comparison does not read is compared by its numbers when both versions carry the same
// codes (one train); another train's code is no number, and the row says nothing.
func TestFirmware_TrainCodesAreNamesNotNumbers(t *testing.T) {
	t.Parallel()
	phone := func(ver string) Asset {
		a := fwDevice("Zyxel", "zyxel", "USG60", gxpMAC, "", ver)
		a.SNMPOS = "Zyxel USG60 firmware " + ver
		return a
	}
	row := Affected{CPE: "cpe:2.3:o:zyxel:usg60_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: `5.21\(aazf.10\)c0`}}
	for _, tc := range []struct {
		ver  string
		want int
	}{
		{"5.21(AAZF.7)C0", 1},  // the same train, before the fix
		{"5.21(AAZF.10)C0", 0}, // the fix
		{"5.21(AAZF.11)C0", 0},
		{"5.21(ABCD.1)C0", 0}, // another train: no order, no finding
		{"4.1", 0},            // another notation
	} {
		if got, _ := fwCVEs(t, phone(tc.ver), fwVuln("CVE-2023-0010", row)); len(got) != tc.want {
			t.Errorf("%s: findings %v, want %d", tc.ver, got, tc.want)
		}
	}
}

// A pull that adds a row naming the device's model puts that entry in the set the device is matched with, whatever spelling of the maker
// the row uses, so the device's stamp (which hashes the entries it reads) changes and the device is matched again.
func TestFirmware_ARowAddedForTheModelReachesTheDevice(t *testing.T) {
	t.Parallel()
	a := fwDevice("Hewlett Packard", "hp", "iLO5000", "94:57:a5:68:6c:aa", "HPE iLO5000 firmware 1.1", "1.1")
	unrelated := fwVuln("CVE-2026-0100", Affected{CPE: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2"}})
	named := fwVuln("CVE-2026-0101", Affected{CPE: "cpe:2.3:o:hpe:ilo5000_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.5"}})
	before := newMatchSet([]Vuln{unrelated}).devIdx(a)
	after := newMatchSet([]Vuln{unrelated, named}).devIdx(a)
	if len(before) != 0 || len(after) != 1 || after[0] != 1 {
		t.Errorf("entries before %v, after %v; want none, then the added one", before, after)
	}
}

// A row the matcher does not read as the device's (NVD's hardware list without the model, a bound in another notation) is no proof
// either: the closing gate builds nothing from it, so a finding it no longer explains is held, never closed. A row of the model the
// line is past still closes it (the control).
func TestFirmware_ARowTheMatcherRefusesClosesNothing(t *testing.T) {
	t.Parallel()
	a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.6.1", "1.0.6.1")
	s := a.Software[0]
	const cpe = "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*"
	for _, tc := range []struct {
		name  string
		row   Affected
		would string
	}{
		{"a hardware list without the model", Affected{CPE: cpe, Range: VersionRange{EndExcl: "1.0.5"},
			Hardware: []string{"grandstream:gxp1625"}, HardwareRead: true}, "undecided"},
		{"a bound in another notation", Affected{CPE: cpe, Range: VersionRange{EndExcl: `1.0\(aazf.10\)c0`}}, "undecided"},
		{"the model's own row, the line past its fix", Affected{CPE: cpe, Range: VersionRange{EndExcl: "1.0.5"},
			Hardware: []string{"grandstream:gxp1610"}, HardwareRead: true}, "not_affected"},
	} {
		in := swInfoOn(s, a)
		in.shadow = true
		v := fwVuln("CVE-2026-0001", tc.row)
		g := rangeProofs(in, v, keyIDs(v))
		if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{g}); would != tc.would {
			t.Errorf("%s: gate %s (%s), want %s", tc.name, would, cause, tc.would)
		}
	}
}

// The model a device's record gives is the winner of its sources and may change (two passive sources take turns, a frame names the
// device's address with a model of its own). The firmware line holds no model: while another model is read, the statement "Grandstream
// GXP1610 firmware" is no firmware of it and the line is compared with nothing, so the finding the phone's model opened is held, never
// closed, and it is still there when the model comes back.
func TestFirmware_AModelThatChangesClosesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{"d-fw": {ID: "d-fw", Hostname: ptr("phone"), IP: "192.0.2.20", Kind: "phone", Approved: true}}
	e.feeds.vulns = []Vuln{fwVuln("CVE-2026-2329", gxpNVD, gxpCNA)}
	phone := func(model string) Asset {
		a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
		a.Model = model
		return a
	}
	open := func() int {
		t.Helper()
		var n int
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT count(*) FROM fnd_finding WHERE asset_id = 'd-fw' AND cve = 'CVE-2026-2329'
			AND state = 'open'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	e.inv.match = map[string]Asset{"d-fw": phone("GXP1610")}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if open() != 1 {
		t.Fatal("the phone's finding did not open: the test proves nothing")
	}
	for _, model := range []string{"LG webOS TV", "GXP1610", "X", strings.Repeat("A", 200), "GXP1615", "GXP1610"} {
		e.inv.match = map[string]Asset{"d-fw": phone(model)}
		e.advance(ReconcileEvery)
		res, err := e.svc.Reconcile(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if res.Closed != 0 || open() != 1 {
			t.Errorf("model %.20q: closed %d, open %d; want the finding held open", model, res.Closed, open())
		}
	}
}

// A firmware version written as one number (an HP date code "20170728") and a bound written as a dotted release ("4.11.2.1") are two
// notations: the row is not read against the line, so the device is not counted as checked by it and the closing gate proves nothing
// from it. Before, both were "all numbers", the date code read as past the bound, and the printer showed as checked with no findings.
func TestFirmware_ADateCodeIsNoDottedRelease(t *testing.T) {
	t.Parallel()
	a := fwDevice("HP", "hp", "M426fdn", "94:57:a5:68:6c:ab", "HP LaserJet M426fdn firmware 20170728", "20170728")
	s := a.Software[0]
	row := Affected{CPE: "cpe:2.3:o:hp:m426fdn_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "4.11.2.1"}}
	v := fwVuln("CVE-2026-0300", row)
	res := MatchAsset(a, []Vuln{v}, nil, time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	if slices.Contains(res.Reached, s.ID) {
		t.Errorf("the line counts as reached by a row of another notation")
	}
	in := swInfoOn(s, a)
	in.shadow = true
	g := rangeProofs(in, v, keyIDs(v))
	if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{g}); would == "not_affected" {
		t.Errorf("gate %s (%s): a row of another notation proved not affected", would, cause)
	}
	// the control: the same device against a row in its own notation is read, and a date past the bound is outside it
	same := fwVuln("CVE-2026-0301", Affected{CPE: row.CPE, Range: VersionRange{EndExcl: "20160101"}})
	res = MatchAsset(a, []Vuln{same}, nil, time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	if !slices.Contains(res.Reached, s.ID) {
		t.Errorf("a row in the line's own notation did not reach it")
	}
}

// A row in another notation may be about the device: the rows the line can be read against prove nothing beside it, so a finding is
// held, never closed, because only the readable row leaves the version out. A start written as 0 in any number of groups ("0.0") is
// every notation's first version, so the row is read.
func TestFirmware_AnUnreadRowHoldsTheOthersProofs(t *testing.T) {
	t.Parallel()
	const cpe = "cpe:2.3:o:hp:m426fdn_firmware:*:*:*:*:*:*:*:*"
	a := fwDevice("HP", "hp", "M426fdn", "94:57:a5:68:6c:ab", "HP LaserJet M426fdn firmware 4.11.2.1", "4.11.2.1")
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	v := fwVuln("CVE-2026-0302", Affected{CPE: cpe, Range: VersionRange{EndExcl: "4.10"}}, Affected{CPE: cpe, Range: VersionRange{EndExcl: "20180101"}})
	if would, cause, _ := gateWould(a, s, in, v, []*gateShadow{rangeProofs(in, v, keyIDs(v))}); would == "not_affected" {
		t.Errorf("gate %s (%s): the readable row proved not affected beside a row it cannot read", would, cause)
	}
	// a row whose hardware list leaves the model out is about other hardware: it holds nothing, and the model's own row past the fix closes
	other := fwVuln("CVE-2026-0304", Affected{CPE: cpe, Range: VersionRange{EndExcl: "4.10"}, Hardware: []string{"hp:m426fdw"}, HardwareRead: true},
		Affected{CPE: cpe, Range: VersionRange{EndExcl: "20180101"}, Hardware: []string{"hp:m426fdw"}, HardwareRead: true},
		Affected{CPE: cpe, Range: VersionRange{EndExcl: "4.10"}, Hardware: []string{"hp:m426fdn"}, HardwareRead: true})
	if would, cause, _ := gateWould(a, s, in, other, []*gateShadow{rangeProofs(in, other, keyIDs(other))}); would != "not_affected" {
		t.Errorf("gate %s (%s): rows of other hardware held the model's own proof", would, cause)
	}
	dated := fwDevice("HP", "hp", "M426fdn", "94:57:a5:68:6c:ab", "HP LaserJet M426fdn firmware 20170728", "20170728")
	if got, _ := fwCVEs(t, dated, fwVuln("CVE-2026-0303", Affected{CPE: cpe, Range: VersionRange{StartIncl: "0.0", EndExcl: "20180101"}})); len(got) != 1 {
		t.Errorf("a range from 0.0 in the line's own notation: findings %v, want one", got)
	}
}

// A start of 0 in any number of groups with no end is every version, the same statement as "from 0": no finding unless the CVE is on an
// exploited list. A start that is no number ("." alone) is no 0.
func TestFirmware_EveryVersionFromAZeroInAnyGroups(t *testing.T) {
	t.Parallel()
	const cpe = "cpe:2.3:o:hp:m426fdn_firmware:*:*:*:*:*:*:*:*"
	dated := fwDevice("HP", "hp", "M426fdn", "94:57:a5:68:6c:ab", "HP LaserJet M426fdn firmware 20170728", "20170728")
	if got, _ := fwCVEs(t, dated, fwVuln("CVE-2026-0305", Affected{CPE: cpe, Range: VersionRange{StartIncl: "0.0"}, CNARow: true})); len(got) != 0 {
		t.Errorf("every version from 0.0, not exploited: findings %v", got)
	}
	for _, b := range []string{".", "0.", ".0", ""} {
		if zeroStart(b) {
			t.Errorf("zeroStart(%q) = true", b)
		}
	}
	for _, b := range []string{"0", "0.0", "0.0.0"} {
		if !zeroStart(b) {
			t.Errorf("zeroStart(%q) = false", b)
		}
	}
}

// A CVE record writes Brother as one word with its kind of company ("brotherindustries"); a printer that says "Brother" is that maker,
// so the record's row of its model reaches its firmware line (productid.MakerKey).
func TestFirmware_AMakerWrittenAsOneWordWithItsKindOfCompany(t *testing.T) {
	t.Parallel()
	a := fwDevice("Brother", "brother", "HL-L2350DW", "", "", "1.18")
	a.SNMPOS = "Brother HL-L2350DW firmware 1.18"
	row := Affected{CPE: "cpe:2.3:*:brotherindustries:hl-l2350dw:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.20"}, CNARow: true}
	if got, asked := fwCVEs(t, a, fwVuln("CVE-2024-51978", row)); len(got)+len(asked) != 1 {
		t.Errorf("findings %v, questions %v: want the record's row to reach the printer", got, asked)
	}
}
