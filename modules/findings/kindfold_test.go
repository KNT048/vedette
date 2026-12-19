package findings

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const iloCPE = "cpe:2.3:o:hp:integrated_lights-out_4:*:*:*:*:*:*:*:*" // NVD's name of HPE iLO 4 firmware from 2020 on

// iloDevice is an HPE iLO 4 whose page stated its firmware ver to a scan: the line the scan writes (sensor-active iloFirmwareOf), with
// NVD's name of 2019 and before ("integrated_lights-out_4_firmware") and the stated mark.
func iloDevice(ver string) Asset {
	return Asset{ID: "a-1", Name: "ilo", Model: "iLO 4", Software: []Software{{ID: "s-ilo", Display: "HPE iLO 4 firmware", Vendor: "hp",
		Product: "integrated lights-out 4 firmware", Version: ver, CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:" + ver + ":*:*:*:*:*:*:*",
		Source: "nmap", SelfStated: true}}}
}

// nvdRecordVuln reads an NVD CVE API 2.0 record (testdata) as feeds stores it (feeds nvd.go): each vulnerable row of a configuration is an
// entry, with the hardware the configuration names beside it (not vulnerable) as its hardware list.
func nvdRecordVuln(t *testing.T, file string) Vuln {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		ID             string `json:"id"`
		Published      string `json:"published"`
		Configurations []struct {
			Operator string `json:"operator"`
			Nodes    []struct {
				CPEMatch []struct {
					Vulnerable bool   `json:"vulnerable"`
					Criteria   string `json:"criteria"`
					StartIncl  string `json:"versionStartIncluding"`
					StartExcl  string `json:"versionStartExcluding"`
					EndIncl    string `json:"versionEndIncluding"`
					EndExcl    string `json:"versionEndExcluding"`
				} `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	pub, err := time.Parse("2006-01-02T15:04:05.000", rec.Published)
	if err != nil {
		t.Fatal(err)
	}
	v := Vuln{CVE: rec.ID, Published: pub, OutsideWindow: true}
	for _, c := range rec.Configurations {
		var hw []string
		for _, n := range c.Nodes {
			for _, m := range n.CPEMatch {
				if p := strings.Split(m.Criteria, ":"); !m.Vulnerable && len(p) > 4 && p[2] == "h" {
					hw = append(hw, p[3]+":"+p[4])
				}
			}
		}
		for _, n := range c.Nodes {
			for _, m := range n.CPEMatch {
				if m.Vulnerable {
					v.Affected = append(v.Affected, Affected{CPE: m.Criteria, Range: VersionRange{StartIncl: m.StartIncl, StartExcl: m.StartExcl,
						EndIncl: m.EndIncl, EndExcl: m.EndExcl}, Hardware: hw, HardwareRead: true})
				}
			}
		}
	}
	vs := []Vuln{v}
	ParseCPEs(vs)
	return vs[0]
}

// iloVuln is an older iLO 4 CVE as NVD writes it from 2020 on: one row of integrated_lights-out_4 before fix.
func iloVuln(cve, fix string) Vuln {
	vs := []Vuln{{CVE: cve, Published: time.Date(2021, 5, 25, 0, 0, 0, 0, time.UTC), OutsideWindow: true,
		Affected: []Affected{{CPE: iloCPE, Range: VersionRange{EndExcl: fix}}}}}
	ParseCPEs(vs)
	return vs[0]
}

// iloOlderCVEs are the iLO 4 CVEs NVD names under integrated_lights-out_4 with their fixes (NVD, 19 Dec 2026): twelve affect firmware
// 2.77, CVE-2020-7202 (fixed in 2.76) does not.
func iloOlderCVEs(t *testing.T) []Vuln {
	vs := []Vuln{nvdRecordVuln(t, "testdata/nvd-cve-2023-28083.json"), iloVuln("CVE-2022-23704", "2.80"), iloVuln("CVE-2020-7202", "2.76")}
	for _, n := range []string{"29201", "29202", "29204", "29205", "29206", "29207", "29208", "29209", "29210", "29211"} {
		vs = append(vs, iloVuln("CVE-2021-"+n, "2.78"))
	}
	return vs
}

func newCVEs(res MatchResult) []string {
	var out []string
	for _, m := range res.New {
		out = append(out, m.CVE)
	}
	slices.Sort(out)
	return out
}

// The device the owner named: an iLO 4 on firmware 2.77, whose page states it, meets CVE-2023-28083 though the scan writes NVD's older
// name of the product (with "firmware") and NVD's record the newer one (without): one finding from the device's own version, with the fix
// NVD names. Before, both the name and the trust of the reading failed (the stated text lost its version on the way to the store).
func TestMatch_TheILO4FirmwareLineMeetsNVDsNameWithoutTheKindWord(t *testing.T) {
	t.Parallel()
	v := nvdRecordVuln(t, "testdata/nvd-cve-2023-28083.json")
	res := MatchAsset(iloDevice("2.77"), []Vuln{v}, nil, t0)
	if len(res.New) != 1 || res.New[0].CVE != "CVE-2023-28083" || res.New[0].Basis != BasisVersion {
		t.Fatalf("findings %+v, want CVE-2023-28083 on the device's version", res.New)
	}
	if s := res.New[0].Evidence.Summary; !strings.Contains(s, "2.82") || !strings.Contains(s, "NVD writes this product as hp:integrated_lights-out_4;") {
		t.Errorf("summary %q does not name the fix 2.82 and how NVD writes the product", s)
	}
	// all twelve of the older iLO 4 CVEs, and not the one fixed before 2.77
	got := newCVEs(MatchAsset(iloDevice("2.77"), iloOlderCVEs(t), nil, t0))
	if len(got) != 12 || slices.Contains(got, "CVE-2020-7202") || !slices.Contains(got, "CVE-2023-28083") {
		t.Errorf("findings %v, want the twelve iLO 4 CVEs past 2.77 and not CVE-2020-7202", got)
	}
	// the same line read from a banner is no device's word: a CVE on no exploited list is not compared with it
	banner := iloDevice("2.77")
	banner.Software[0].SelfStated = false
	if got := newCVEs(MatchAsset(banner, []Vuln{v}, nil, t0)); len(got) != 0 {
		t.Errorf("a banner's version made findings %v", got)
	}
}

// What the kind fold opened, it closes: once the iLO runs 2.82, NVD's row of integrated_lights-out_4 leaves the version out, which is
// the proof the closing gate reads, and every one of the twelve findings is patched by Vedette with the versions (the match pass reads
// the older CVEs a line holds a finding of in full).
func TestMatch_TheFoldThatOpenedClosesOnUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.feeds.vulns = iloOlderCVEs(t)
	pass := func(ver string) {
		t.Helper()
		e.inv.match = map[string]Asset{"a-1": iloDevice(ver)}
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	pass("2.77")
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = 'a-1' AND state = 'open'`); n != 12 {
		t.Fatalf("%d findings open on 2.77, want 12", n)
	}
	e.advance(ReconcileEvery)
	pass("2.82")
	fs, err := e.svc.Findings(t.Context(), "a-1")
	if err != nil || len(fs) != 12 {
		t.Fatalf("findings %d %v", len(fs), err)
	}
	for _, f := range fs {
		if f.State != StateHandled || f.Resolution != ResolutionPatched || f.Via != ViaVersionMoved || f.FromVersion != "2.77" || f.ToVersion != "2.82" {
			t.Errorf("%s after the update: state %s resolution %s via %s %s -> %s (held %s)", f.CVE, f.State, f.Resolution, f.Via, f.FromVersion,
				f.ToVersion, f.Evidence.Held)
		}
	}
}

// A hardware row is never the firmware line's: NVD writes the firmware as an o row and the hardware it runs on as an h row of the same
// stem, and only the firmware's version is compared with a firmware range. Nor does a line NVD's hardware name is written for take a
// firmware row by the fold.
func TestMatch_AKindFoldNeverReachesAHardwareRow(t *testing.T) {
	t.Parallel()
	hw := fwVuln("CVE-2026-0401", Affected{CPE: "cpe:2.3:h:hp:integrated_lights-out_4:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.82"}})
	res := MatchAsset(iloDevice("2.77"), []Vuln{hw}, nil, t0)
	if len(res.New)+len(res.NameOnly)+len(res.Unchecked) != 0 || slices.Contains(res.Reached, "s-ilo") {
		t.Errorf("a hardware row reached the firmware line: new %d, name only %d, unchecked %d, reached %v", len(res.New), len(res.NameOnly),
			len(res.Unchecked), res.Reached)
	}
	hwLine := iloDevice("2.77")
	hwLine.Software[0].CPE = "cpe:2.3:h:hp:integrated_lights-out_4_firmware:2.77:*:*:*:*:*:*:*"
	if got := newCVEs(MatchAsset(hwLine, []Vuln{iloVuln("CVE-2026-0402", "2.82")}, nil, t0)); len(got) != 0 {
		t.Errorf("a line with a hardware CPE took a firmware row by the fold: %v", got)
	}
	in := swInfoOn(iloDevice("2.77").Software[0], iloDevice("2.77"))
	c, _ := hw.Affected[0].cpe()
	if own, known := in.owns(c, hw.Affected[0]); own || !known {
		t.Errorf("owns of the hardware row = %v, %v; want not the line's, known", own, known)
	}
}

// A row only the fold reaches is read only in the line's notation: a bound in another one ("A1" beside 2.77) is not read, so the line
// is neither affected nor proven out by it. A CVE record's start of 0 is every notation's first version, so a range from "0" is read.
func TestMatch_AKindFoldNeedsOneNotation(t *testing.T) {
	t.Parallel()
	other := fwVuln("CVE-2026-0403", Affected{CPE: iloCPE, Range: VersionRange{EndExcl: "A1"}})
	if got := newCVEs(MatchAsset(iloDevice("2.77"), []Vuln{other}, nil, t0)); len(got) != 0 {
		t.Errorf("a bound in another notation made findings %v", got)
	}
	in := swInfoOn(iloDevice("2.77").Software[0], iloDevice("2.77"))
	c, _ := other.Affected[0].cpe()
	if own, known := in.owns(c, other.Affected[0]); own || known {
		t.Errorf("owns of a row in another notation = %v, %v; want unread (not known)", own, known)
	}
	zero := fwVuln("CVE-2026-0404", Affected{CPE: iloCPE, Range: VersionRange{StartIncl: "0", EndExcl: "2.82"}})
	if got := newCVEs(MatchAsset(iloDevice("2.77"), []Vuln{zero}, nil, t0)); !slices.Equal(got, []string{"CVE-2026-0404"}) {
		t.Errorf("a range from 0 to 2.82: findings %v, want one", got)
	}
}

// A row only the fold reaches that names every version (no bound, or only a start of 0) says nothing: no finding, no question, also
// for a CVE an exploited list names. A name without a kind word is not enough to say a device has a flaw in every version.
func TestMatch_AFoldedEveryVersionRowSaysNothing(t *testing.T) {
	t.Parallel()
	for _, r := range []Affected{{CPE: iloCPE}, {CPE: iloCPE, Range: VersionRange{StartIncl: "0"}}} {
		v := fwVuln("CVE-2026-0405", r)
		listed := v
		listed.Vendor, listed.Product, listed.DateAdded = "Acme", "Gadget", winDay("2026-03-04")
		for _, vv := range []Vuln{v, listed} {
			res := MatchAsset(iloDevice("2.77"), []Vuln{vv}, nil, t0)
			if n := len(res.New) + len(res.NameOnly) + len(res.Unchecked) + len(res.NeedVersion); n != 0 {
				t.Errorf("row %+v (listed %v): %d items, want none", r.Range, vv.Vendor != "", n)
			}
		}
	}
}

// The closing gate reads a row only the fold reaches as the matcher does: one in another notation may be about the line, so the line's
// own row that leaves the version out proves nothing beside it; without it, that row proves the line not affected.
func TestGate_AFoldRowInAnotherNotationBlocksProof(t *testing.T) {
	t.Parallel()
	a := iloDevice("2.82")
	s := a.Software[0]
	in := swInfoOn(s, a)
	in.shadow = true
	own := Affected{CPE: "cpe:2.3:o:hp:integrated_lights-out_4_firmware:*:*:*:*:*:*:*:*", Range: VersionRange{EndExcl: "2.80"}}
	unread := Affected{CPE: iloCPE, Range: VersionRange{EndExcl: "20180101"}}
	both := fwVuln("CVE-2026-0406", own, unread)
	if would, cause, _ := gateWould(a, s, in, both, []*gateShadow{rangeProofs(in, both, keyIDs(both))}); would == "not_affected" {
		t.Errorf("gate %s (%s): the line's own row proved not affected beside a fold row it cannot read", would, cause)
	}
	alone := fwVuln("CVE-2026-0407", own)
	if would, cause, _ := gateWould(a, s, in, alone, []*gateShadow{rangeProofs(in, alone, keyIDs(alone))}); would != "not_affected" {
		t.Errorf("gate %s (%s): the line's own row alone, want not_affected", would, cause)
	}
	folded := fwVuln("CVE-2026-0408", Affected{CPE: iloCPE, Range: VersionRange{EndExcl: "2.80"}})
	if would, cause, _ := gateWould(a, s, in, folded, []*gateShadow{rangeProofs(in, folded, keyIDs(folded))}); would != "not_affected" {
		t.Errorf("gate %s (%s): the fold row in the line's notation, want not_affected", would, cause)
	}
}

// The scope keeps a catalogue row under either spelling of a kind word, both ways and across kind words: the iLO line keeps NVD's
// integrated_lights-out_4, a bare dir-600 line keeps dir-600_firmware, and a firmware line keeps the product's _software name.
func TestMatchScope_KeepsTheOtherSpelling(t *testing.T) {
	t.Parallel()
	sc := NewMatchScope([]Asset{iloDevice("2.77")}, nil)
	for _, p := range []string{"integrated_lights-out_4", "integrated_lights-out_4_firmware", "integrated_lights-out_4_software"} {
		if !sc.KeepOld("hp", p, false) {
			t.Errorf("KeepOld(hp, %s) = false", p)
		}
	}
	if sc.KeepOld("hp", "integrated_lights-out_5", false) || sc.KeepOld("hpe", "integrated_lights-out_4", false) {
		t.Error("the scope keeps another product or vendor")
	}
	bare := NewMatchScope([]Asset{{ID: "d", Software: []Software{{ID: "s", Display: "DIR-600", Vendor: "D-Link", Product: "DIR-600", Version: "2.01", Source: "snmp"}}}}, nil)
	if !bare.KeepOld("dlink", "dir-600_firmware", false) || !bare.KeepOld("d-link", "dir-600_hardware", false) {
		t.Error("a bare line does not keep its _firmware spelling")
	}
	if bare.KeepOld("dlink", "dir-600l_firmware", false) {
		t.Error("the fold kept another model")
	}
}

// Every box fills its older CVEs once under the fold's rule: the scope's products name the rule, also on a box with no line that carries a
// kind word, so feeds finds a name its last fill's scope lacks (feeds TestOldTier_TheRuleMarkerRefetchesOnce).
func TestMatchScope_ProductsNameTheRule(t *testing.T) {
	t.Parallel()
	for _, sc := range []MatchScope{NewMatchScope([]Asset{fortigate()}, nil), NewMatchScope([]Asset{iloDevice("2.77")}, nil)} {
		if got := sc.Products(); !slices.Contains(got, scopeRule) {
			t.Errorf("products %v do not name the rule", got)
		}
	}
	if scopeRule != "rule:kindfold-1" {
		t.Errorf("scopeRule %q: a new rule needs a new name, so every box fills once more", scopeRule)
	}
}

// The other device the owner named: a Grandstream GXP1610 on 1.0.4.152 still meets CVE-2026-2329 through its own firmware line (the fold
// adds nothing to a derived firmware line, which its model's grammar names).
func TestMatch_TheGXP1610KeepsItsFinding(t *testing.T) {
	t.Parallel()
	a := fwDevice("Grandstream", "grandstream", "GXP1610", gxpMAC, "Grandstream GXP1610 firmware 1.0.4.152", "1.0.4.152")
	if got, _ := fwCVEs(t, a, fwVuln("CVE-2026-2329", gxpNVD, gxpCNA)); !slices.Equal(got, []string{"CVE-2026-2329"}) {
		t.Errorf("findings %v, want CVE-2026-2329", got)
	}
}
