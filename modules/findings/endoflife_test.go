package findings

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// INV-4n: an exploited entry that states its product end of life, with rows of every version, opens a finding on a line without a
// version too, and the fix of its findings is to replace the product.

const eolAction = "The impacted product is end-of-life and should be disconnected if still in use."

func eolQNAP(action string) Vuln {
	v := everyQNAP()
	v.RequiredAction = action
	return v
}

// Every row of end-of-life.json matches the entry it was seen on, and only at a sentence's start.
func TestEndOfLife_EveryRowMatchesItsExample(t *testing.T) {
	t.Parallel()
	if eolRowsErr != nil || len(eolRows) == 0 {
		t.Fatalf("end-of-life.json: %v (%d rows)", eolRowsErr, len(eolRows))
	}
	for _, r := range eolRows {
		_, text, ok := strings.Cut(r.Seen, ": ")
		if !ok {
			t.Fatalf("row %q: seen %q is not \"<CVE>: <required action>\"", r.Says, r.Seen)
		}
		w, eol := Vuln{CVE: "CVE-2000-0001", Vendor: "v", Product: "p", RequiredAction: text}.endOfLife()
		if !eol || w.Hedged != r.Hedged || !strings.HasPrefix(strings.ToLower(w.Says), strings.ToLower(r.Says)) || w.By != "CISA" {
			t.Errorf("row %q on its own example: %+v %v", r.Says, w, eol)
		}
	}
}

// What is no end of life of the product as a whole: a part of the entry, a condition, some releases only, the list's usual "discontinue
// if mitigations are unavailable", and any CVE on no exploited list.
func TestEndOfLife_OnlyTheWholeProductsEndOfLife(t *testing.T) {
	t.Parallel()
	for _, action := range []string{
		"For Adobe Acrobat and Reader, apply updates per vendor instructions. For Adobe Flash Player, the impacted product is end-of-life and should be disconnected if still in use.",
		"Apply updates per vendor instructions. If the affected device has since entered end-of-life, it should be disconnected if still in use.",
		"As Ivanti CSA 4.6.x has reached End-of-Life status, users are urged to remove CSA 4.6.x from service or upgrade to the 5.0.x line, or later, of supported solution.",
		"Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
		"Apply updates per vendor instructions.",
		"",
	} {
		if w, eol := eolQNAP(action).endOfLife(); eol {
			t.Errorf("%q: read as end of life %+v", action, w)
		}
	}
	off := eolQNAP(eolAction)
	off.Vendor, off.Product = "", ""
	off.Unsupported = true
	if w, eol := off.endOfLife(); eol {
		t.Errorf("a CVE on no exploited list: read as end of life %+v", w)
	}
	// VulnCheck's own action comes after the box's preface; spaces and case do not matter
	vc := eolQNAP("Reported as exploited in the wild by VulnCheck KEV (not on the CISA list yet). First reported exploited 2026-10-13.  THE impacted  product is end-of-life and should be disconnected if still in use.")
	vc.Source = SourceVulnCheck
	if w, eol := vc.endOfLife(); !eol || w.By != "VulnCheck KEV" || !strings.HasPrefix(w.Says, "THE impacted") {
		t.Errorf("VulnCheck's action: %+v %v", w, eol)
	}
	tagged := eolQNAP("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.")
	tagged.Unsupported = true
	if w, eol := tagged.endOfLife(); !eol || w.By != eolByRecord {
		t.Errorf("the CVE record's unsupported-when-assigned tag: %+v %v", w, eol)
	}
}

// The change itself: on a line without a version it can read, the every-version CVE is a finding with the end of life as its evidence,
// not a question; without the statement it stays the question INV-4f asks.
func TestEndOfLife_ALineWithoutAVersionOpensTheFinding(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"", "R7000-V1.0.11.100_10.2.100"} {
		res := MatchAsset(nas(ver), []Vuln{eolQNAP(eolAction)}, nil, t0)
		if len(res.New) != 1 || res.New[0].CVE != "CVE-2022-27593" || res.New[0].SoftwareID != "s-1" || len(everyRows(res)) != 0 || len(res.NameOnly) != 0 {
			t.Fatalf("version %q: new %+v, unchecked %+v, name-only %+v: want one finding and no question", ver, res.New, res.Unchecked, res.NameOnly)
		}
		m := res.New[0]
		if !m.eol || m.every || m.Severity != SeverityHigh || !strings.Contains(m.Evidence.Summary, `CISA states: "The impacted product is end-of-life and should be disconnected if still in use".`) ||
			!strings.Contains(m.Evidence.Summary, "replace it") {
			t.Errorf("version %q: %+v", ver, m)
		}
		if qs := questionsOfMatch(res); len(qs) != 0 {
			t.Errorf("version %q: questions %+v, want none", ver, qs)
		}
	}
	if res := MatchAsset(nas(""), []Vuln{everyQNAP()}, nil, t0); len(res.New) != 0 || len(everyRows(res)) != 1 {
		t.Fatalf("no end of life stated: %+v, want the question", res)
	}
	// an old entry is not dropped by the age rule: the end of life is what a version would have told
	old := eolQNAP(eolAction)
	old.Published, old.DateAdded = t0.AddDate(-2, 0, 0), t0.AddDate(-2, 0, 0)
	old.Ransomware = true
	if res := MatchAsset(nas(""), []Vuln{old}, nil, t0); len(res.New) != 1 || res.New[0].Severity != SeverityCritical || len(res.Aged) != 0 {
		t.Fatalf("an old entry: %+v", res)
	}
	// a bounded row of the line: the version decides, the end of life opens nothing by name
	bounded := eolQNAP(eolAction)
	bounded.Affected = []Affected{{CPE: qnapCPE, Range: VersionRange{EndExcl: "6.1.2"}}}
	if res := MatchAsset(nas(""), []Vuln{bounded}, nil, t0); len(res.New) != 0 {
		t.Fatalf("a bounded row: %+v, want no finding without the version", res)
	}
}

// The fix of every finding of such an entry that names no release is to replace the product; a release that fixes it stays the fix.
func TestEndOfLife_TheFixIsToReplaceTheProduct(t *testing.T) {
	t.Parallel()
	if fx := FixOf(nas(""), nas("").Software[0], eolQNAP(eolAction)); fx.Kind != FixEndOfLife {
		t.Errorf("versionless line: fix %+v", fx)
	}
	if fx := FixOf(nas("6.1.1"), nas("6.1.1").Software[0], eolQNAP(eolAction)); fx.Kind != FixEndOfLife {
		t.Errorf("a version inside every version: fix %+v", fx)
	}
	fixed := eolQNAP(eolAction)
	fixed.Affected = []Affected{{CPE: qnapCPE, Range: VersionRange{EndExcl: "6.1.2"}}}
	if fx := FixOf(nas("6.1.1"), nas("6.1.1").Software[0], fixed); fx.Kind != FixUpdate || fx.Version != "6.1.2" {
		t.Errorf("a release fixes it: fix %+v", fx)
	}
	if fx := FixOf(nas(""), nas("").Software[0], everyQNAP()); fx.Kind == FixEndOfLife {
		t.Errorf("no end of life stated: fix %+v", fx)
	}
	words := FixWords(Fix{Kind: FixEndOfLife}, "Photo Station", "")
	if !strings.HasPrefix(words, "replace Photo Station") || !strings.Contains(words, "end of life") {
		t.Errorf("words %q", words)
	}
}

// Stored: the finding opens with the replacement as its fix, and the line is no "add its version" item for the CVE.
func TestEndOfLife_StoredFindingAndNoVersionItem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := nas("")
	a.Software[0].SeenAt = t0
	res, err := e.svc.UpsertFromMatch(t.Context(), a, []Vuln{eolQNAP(eolAction)})
	if err != nil || len(res.Created) != 1 {
		t.Fatalf("%+v %v: want one finding", res, err)
	}
	f := e.only(t)
	if f.State != StateOpen || f.Fix.Kind != FixEndOfLife || !strings.Contains(f.Evidence.Summary, "end-of-life") {
		t.Errorf("finding %+v", f)
	}
	if qs, err := e.svc.Questions(t.Context(), "a-1"); err != nil || len(qs) != 0 {
		t.Errorf("questions %+v %v, want none", qs, err)
	}
}

// The shape of the exploited end-of-life entries on real data (CVE-2024-40891, CVE-2011-4723, CVE-2018-10561): NVD lists the model's
// firmware with no version ("-") and the model as the hardware it runs on, no row has a bound, and the entry's key ("Multiple Devices")
// names no line. Such an entry opens a finding on a line of the model's firmware a person named without a version, and on the firmware
// the device states with its version; without the end of life it opens nothing; a row of the firmware that ends at a fix leaves the
// version to decide.
func TestEndOfLife_AModelsFirmwareListedWithNoVersion(t *testing.T) {
	t.Parallel()
	na := Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:-:*:*:*:*:*:*:*", Hardware: []string{"grandstream:gxp1610"}, HardwareRead: true}
	entry := func(action string, rows ...Affected) Vuln {
		v := fwVuln("CVE-2026-0040", rows...)
		v.Vendor, v.Product, v.RequiredAction = "Grandstream", "Multiple Devices", action
		return v
	}
	hedged := "The impacted product could be end-of-life (EoL) and/or end-of-service (EoS). Users should discontinue product utilization if a current mitigation is unavailable."
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	named := Asset{ID: "d", Name: "phone", Model: "GXP1610", Software: []Software{{ID: "s1", Display: "Grandstream GXP1610 firmware", Vendor: "Grandstream", Product: "GXP1610 firmware", Source: "manual"}}}
	for _, a := range []Asset{named, fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")} {
		ver := a.Software[0].Version
		res := MatchAsset(a, []Vuln{entry(hedged, na)}, nil, now)
		if len(res.New) != 1 || !res.New[0].eol || !strings.Contains(res.New[0].Evidence.Summary, `CISA states: "The impacted product could be end-of-life (EoL) and/or end-of-service (EoS)".`) ||
			!strings.Contains(res.New[0].Evidence.Summary, "If it is at its end of life") {
			t.Errorf("version %q: new %+v, unchecked %+v, name-only %+v", ver, res.New, res.Unchecked, res.NameOnly)
		}
		if fx := FixOf(a, a.Software[0], entry(hedged, na)); fx.Kind != FixEndOfLife {
			t.Errorf("version %q: fix %+v", ver, fx)
		}
		if res := MatchAsset(a, []Vuln{entry("Apply updates per vendor instructions.", na)}, nil, now); len(res.New) != 0 {
			t.Errorf("version %q, no end of life: new %+v", ver, res.New)
		}
		fixed := Affected{CPE: "cpe:2.3:o:grandstream:gxp1610_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "1.0.4.100"}, Hardware: na.Hardware, HardwareRead: true}
		if res := MatchAsset(a, []Vuln{entry(eolAction, na, fixed)}, nil, now); slices.ContainsFunc(res.New, func(m Match) bool { return m.eol }) {
			t.Errorf("version %q, a row that ends: an end-of-life finding %+v", ver, res.New)
		}
	}
	// another model of the maker is not reached
	other := fwDevice("Grandstream", "grandstream", "GXP2170", gxpMAC, "Grandstream GXP2170 firmware", "")
	if res := MatchAsset(other, []Vuln{entry(eolAction, na)}, nil, now); len(res.New) != 0 {
		t.Errorf("another model: new %+v", res.New)
	}
}

// An application row with no version is no end of life of the line it names: Flash Player's exploited entries (CVE-2015-0311) list
// Microsoft Edge with "-" beside Flash Player's ranges, and the Edge a device runs today is not the product at its end of life.
func TestEndOfLife_AnApplicationRowWithNoVersionIsNotTheProduct(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2015-0311", Vendor: "Adobe", Product: "Flash Player", RequiredAction: eolAction, Affected: []Affected{
		{CPE: "cpe:2.3:a:adobe:flash_player:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "16.0.0.287"}},
		{CPE: "cpe:2.3:a:microsoft:edge:-:*:*:*:*:*:*:*", Platforms: []string{"microsoft:windows_10_1507"}},
	}}
	vs := []Vuln{v}
	ParseCPEs(vs)
	for _, ver := range []string{"", "159.0.4402.55"} {
		a := Asset{ID: "pc", Name: "pc01", OS: "Windows 11", Software: []Software{{ID: "edge", Display: "Microsoft Edge", Vendor: "Microsoft", Product: "Edge", Version: ver, Source: "agent"}}}
		if res := MatchAsset(a, vs, nil, t0); slices.ContainsFunc(res.New, func(m Match) bool { return m.eol }) {
			t.Errorf("Edge %q: an end-of-life finding %+v", ver, res.New)
		}
		if fx := FixOf(a, a.Software[0], vs[0]); fx.Kind == FixEndOfLife {
			t.Errorf("Edge %q: fix %+v", ver, fx)
		}
	}
}
