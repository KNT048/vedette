package findings

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/productid"
)

// oneStepWorld is a network where each CVE of a device names a different fixed release of the device's own train, the way VMware writes
// them: two ESXi hosts on 8.0 Update 3 (the same machine seen twice, as a scan and an API reading often do) with CVEs fixed in 8.0 U3d,
// U3i, U3j, U3k and in the security patch 8.0 U3se (build 24659227, a build the build table does not list), and a Junos switch on 15.1
// whose two CVEs are fixed in releases of two lines: Juniper's rows of the first name no release of 23.2 at all, and 23.2R2-S7.7 is past
// every release they list.
func oneStepWorld(t *testing.T) *env {
	t.Helper()
	esxiKey, junosKey := productid.Key("VMware", "ESXi"), productid.Key("Juniper", "Junos OS")
	esxi := func(cve string, ends ...string) Vuln {
		var spans [][3]string
		for _, e := range ends {
			spans = append(spans, [3]string{"8.0", e, ""})
		}
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, Schemed: schemedRows(t, "vmware-esxi", esxiKey, spans...)}
	}
	junos := func(cve string, spans ...[3]string) Vuln {
		return Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Schemed: schemedRows(t, "juniper-junos", junosKey, spans...)}
	}
	e := newEnv(t)
	e.feeds.vulns = []Vuln{
		esxi("CVE-2026-93001", "ESXi80U3d-24585383", "ESXi80U2d-24585300"),
		esxi("CVE-2026-93002", "ESXi80U3j-25429389"),
		esxi("CVE-2026-93003", "ESXi80U3se-24659227", "ESXi80U2e-24789317"),
		esxi("CVE-2026-93004", "ESXi80U3i-25205845"),
		esxi("CVE-2026-93005", "ESXi80U3k-25595708"),
		junos("CVE-2026-94001", [3]string{"0", "19.1R3-S9", ""}, [3]string{"19.2", "19.2R3-S7", ""}),
		junos("CVE-2026-94002", [3]string{"0", "23.2R2-S7.7", ""}),
	}
	jx := Asset{ID: "jx-1", Name: "jx-1", Model: "EX4200-48T", Software: []Software{{ID: "s-jx-1", Display: "Juniper Junos OS", Vendor: "Juniper",
		Product: "Junos OS", Version: "15.1R7.9", Source: "snmp"}}}
	devices := []Asset{esxiStated("esx-a", "8.0", "update_3", "24022510"), esxiStated("esx-b", "8.0", "update_3", "24022510"), jx}
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for i, a := range devices {
		e.inv.assets[a.ID] = AssetView{ID: a.ID, Hostname: ptr(a.ID), IP: fmt.Sprintf("192.0.2.%d", 60+i), Kind: "server", Approved: true}
		e.inv.match[a.ID] = a
	}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

// coversAll reports whether release x of line sw on device a clears every CVE of findings fs on that line, judged CVE by CVE the way the
// matcher reads the vendor's rows (rangeParts), never by ordering the findings' own stored fixes: the oracle of the count below.
func coversAll(e *env, a Asset, sw Software, fs []Finding, x string) bool {
	byCVE := map[string]Vuln{}
	for _, v := range e.feeds.vulns {
		byCVE[v.CVE] = v
	}
	for _, f := range fs {
		if f.Fix.Version == x {
			continue
		}
		p := rangeParts(a, sw, swInfoOn(sw, a), byCVE[f.CVE])
		if p == nil {
			if c, ok := compareFix(f.Fix.Kind, productPart(f), x, f.Fix.Version); !ok || c < 0 {
				return false
			}
			continue
		}
		if !p.outside(x) {
			return false
		}
	}
	return true
}

// Class count: device lines that By fix lists in more than one step, so the reader is told to install several releases of one
// software on one device (kien 16 Dec: three Junos rows for one switch). Before: every line whose CVEs need different releases, name
// no release for some, or need a package and an upstream release was split (real data: 20 of 68 and 54 of 150 lines). After: 0, with
// what the step's release is not known to fix said on its row (rest); and every step's release clears every CVE it does not list as
// rest.
func TestOneStep_Count_LinesInSeveralSteps(t *testing.T) {
	t.Parallel()
	e := oneStepWorld(t)
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	type line struct{ asset, software string }
	steps := map[line][]string{}
	wrong := 0
	for _, c := range fx.Items {
		for _, d := range c.Items {
			if d.Software == nil {
				continue
			}
			l := line{d.Device.ID, d.Software.ID}
			steps[l] = append(steps[l], c.Fix.Key)
			if c.Fix.Kind != string(FixUpdate) || c.Fix.Version == nil {
				continue
			}
			a := e.inv.match[l.asset]
			fs, err := e.svc.Findings(t.Context(), l.asset)
			if err != nil {
				t.Fatal(err)
			}
			rest := map[string]bool{}
			for _, r := range d.Rest {
				rest[ptrOr(r.Fix.Version)] = true
			}
			fs = slices.DeleteFunc(fs, func(f Finding) bool { return !f.Open() || f.SoftwareID != l.software || rest[f.Fix.Version] })
			for _, sw := range deviceSoftware(a) {
				if sw.ID == l.software && !coversAll(e, a, sw, fs, *c.Fix.Version) {
					wrong++
					t.Logf("%s: step %s leaves open a CVE it does not list as rest", l.asset, *c.Fix.Version)
				}
			}
		}
	}
	split := 0
	for l, ks := range steps {
		if len(ks) > 1 {
			split++
			t.Logf("%s/%s: %d steps %v", l.asset, l.software, len(ks), ks)
		}
	}
	t.Logf("lines in several steps: %d of %d; steps leaving a claimed CVE open: %d", split, len(steps), wrong)
	if split != 0 || wrong != 0 {
		t.Errorf("%d lines are in several steps, %d steps leave open a CVE they claim", split, wrong)
	}
	if len(steps) != 3 {
		t.Errorf("lines with a step: %d, want 3 (esx-a, esx-b, jx-1)", len(steps))
	}
}

// The ESXi hosts get one step, the newest release of the train (U3k), with the counts of every CVE; the finding page keeps each CVE's
// own fixed release; the Junos switch gets one step too, 23.2R2-S7.7: the release of the one CVE of its own line is also past every release
// the other CVE's rows list, so it clears both and its row has no rest.
func TestOneStep_OneStepPerLineAndItsRestSaysSo(t *testing.T) {
	t.Parallel()
	e := oneStepWorld(t)
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	sum := 0
	for _, c := range fx.Items {
		titles = append(titles, c.Fix.Product+" "+ptrOr(c.Fix.Version))
		sum += c.Findings
	}
	slices.Sort(titles)
	want := []string{"Juniper Junos OS 23.2R2-S7.7", "VMware ESXi 8.0 U3k (build 25595708)"}
	if !slices.Equal(titles, want) {
		t.Errorf("By fix steps %v, want %v", titles, want)
	}
	if sum != fx.Findings || fx.Findings != 12 {
		t.Errorf("By fix counts %d findings in its steps, %d in all, want 12 (5 + 5 + 2)", sum, fx.Findings)
	}
	for _, c := range fx.Items {
		for _, d := range c.Items {
			var rest []string
			for _, r := range d.Rest {
				rest = append(rest, fmt.Sprintf("%s×%d", ptrOr(r.Fix.Version), r.Findings))
			}
			switch {
			case c.Fix.Product == "VMware ESXi" && (len(rest) != 0 || d.LineChange):
				t.Errorf("%s on %s: rest %v, line change %v", ptrOr(c.Fix.Version), d.Device.Name, rest, d.LineChange)
			case c.Fix.Product == "Juniper Junos OS" && (len(rest) != 0 || !d.LineChange):
				// 23.2R2-S7.7 is on another release line than the switch's 15.1R7.9: the row says so
				t.Errorf("%s on %s: rest %v (want none), line change %v (want true)", ptrOr(c.Fix.Version), d.Device.Name, rest, d.LineChange)
			}
		}
	}
	fs, err := e.svc.Findings(t.Context(), "esx-a")
	if err != nil {
		t.Fatal(err)
	}
	own := map[string]string{}
	for _, f := range fs {
		own[f.CVE] = f.Fix.Version
	}
	if !strings.HasPrefix(own["CVE-2026-93003"], "8.0 U3se") || !strings.HasPrefix(own["CVE-2026-93001"], "8.0 U3d") {
		t.Errorf("each finding keeps its own fixed release: %v", own)
	}
}

// A fix version no order reads stays its own block; the line's other fixes still combine into one, instead of every group becoming its
// own block because one of them does not compare.
func TestCombine_AnUnreadableVersionLeavesTheOthersCombined(t *testing.T) {
	t.Parallel()
	g := func(kind FixKind, v string) lineGroup {
		fx := Fix{Kind: kind, Version: v}
		return lineGroup{Asset: "d", Software: "s", Product: "acme|widget", Key: FixKey("acme|widget", fx), Fix: fx, All: 1, N: 1}
	}
	for _, kind := range []FixKind{FixUpdate, FixFeatureUpdate} {
		gs := []lineGroup{g(kind, "2.4.1"), g(kind, "next build"), g(kind, "2.6.0"), g(kind, "2.5.3")}
		combine(gs, nil)
		got := map[string]string{}
		for _, x := range gs {
			got[x.Fix.Version] = x.BlockFix.Version
		}
		want := map[string]string{"2.4.1": "2.6.0", "2.5.3": "2.6.0", "2.6.0": "2.6.0", "next build": "next build"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: blocks %v, want %v", kind, got, want)
		}
	}
}

// crossTrainWorld is a Junos switch on 15.1 with these CVEs (each a list of spans of Junos OS rows).
func crossTrainWorld(t *testing.T, cves map[string][][3]string, lost ...string) *env {
	t.Helper()
	junosKey := productid.Key("Juniper", "Junos OS")
	e := newEnv(t)
	e.feeds.vulns = nil
	for cve, spans := range cves {
		v := Vuln{CVE: cve, NVDAnswered: true, Origin: RangeCNA, RangesFrom: RangesCVEOrg, Schemed: schemedRows(t, "juniper-junos", junosKey, spans...)}
		if slices.Contains(lost, cve) { // a row of the record's the reader could not keep: its rows are not its whole word on the product
			v.Affected = []Affected{{CPE: "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", Lost: true}}
		}
		e.feeds.vulns = append(e.feeds.vulns, v)
	}
	a := Asset{ID: "jx-1", Name: "jx-1", Model: "EX4200-48T", Software: []Software{{ID: "s-jx-1", Display: "Juniper Junos OS", Vendor: "Juniper",
		Product: "Junos OS", Version: "15.1R7.1", CPE: "cpe:2.3:o:juniper:junos:15.1r7.1:*:*:*:*:*:*:*", Source: "snmp"}}}
	e.inv.assets = map[string]AssetView{a.ID: {ID: a.ID, Hostname: ptr(a.ID), IP: "192.0.2.80", Kind: "server", Approved: true}}
	e.inv.match = map[string]Asset{a.ID: a}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

// stepAgrees checks the step By fix lists for the line of crossTrainWorld against the matcher: the switch run on the step's release must
// match none of the CVEs the step does not list as its rest (a silenced reading is no match).
func stepAgrees(t *testing.T, e *env) {
	t.Helper()
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	step, rest := ptrOr(fx.Items[0].Fix.Version), map[string]bool{}
	for _, r := range fx.Items[0].Items[0].Rest {
		rest[ptrOr(r.Fix.Version)] = true
	}
	fs, err := e.svc.Findings(t.Context(), "jx-1")
	if err != nil {
		t.Fatal(err)
	}
	a := e.inv.match["jx-1"]
	a.Software = slices.Clone(a.Software)
	a.Software[0].Version, a.Software[0].CPE = step, "cpe:2.3:o:juniper:junos:"+strings.ToLower(step)+":*:*:*:*:*:*:*"
	have := map[string]bool{}
	for _, f := range fs {
		if f.Open() && !rest[f.Fix.Version] {
			have[f.CVE] = true
		}
	}
	res := MatchAsset(a, e.feeds.vulns, have, t0)
	for _, m := range slices.Concat(res.New, res.Existing) {
		if have[m.CVE] && m.silenced == "" {
			t.Errorf("step %s is said to clear %s, which the matcher still matches on it", step, m.CVE)
		}
	}
}

// stepAndRest is the one step By fix lists for the line of crossTrainWorld, its findings and its rest.
func stepAndRest(t *testing.T, e *env) string {
	t.Helper()
	fx, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil {
		t.Fatal(err)
	}
	if len(fx.Items) != 1 || len(fx.Items[0].Items) != 1 {
		t.Fatalf("want one step on one device, got %d steps", len(fx.Items))
	}
	c, d := fx.Items[0], fx.Items[0].Items[0]
	var rest []string
	for _, r := range d.Rest {
		rest = append(rest, fmt.Sprintf("%s×%d", ptrOr(r.Fix.Version), r.Findings))
	}
	return fmt.Sprintf("%s %d %v", ptrOr(c.Fix.Version), d.Findings, rest)
}

// A line whose findings are fixed in several release trains gets the one release that clears the most of them across the trains: a
// release past every release a CVE's rows list as affected is not matched by it (the vendor's rows may never name the release's own
// train), so the step does not read as the fix of a third of the line. Before: the step "23.2R2-S7.7" cleared the one CVE fixed in its own train and the rest was the
// five others in their own groups.
func TestOneStep_ALineFixedInSeveralTrainsGetsTheReleaseThatClearsThemAll(t *testing.T) {
	t.Parallel()
	e := crossTrainWorld(t, map[string][][3]string{
		"CVE-2026-95001": {{"0", "19.1R3-S9", ""}},
		"CVE-2026-95002": {{"0", "20.4R3-S10", ""}},
		"CVE-2026-95003": {{"0", "21.2R3-S9", ""}},
		"CVE-2026-95004": {{"0", "21.2R3-S9", ""}, {"22.1", "22.1R3-S2", ""}, {"14.1X53", "14.1X53-D51", ""}}, // a special release of an older line
		"CVE-2026-95005": {{"0", "23.2R2-S7.7", ""}},
	})
	if got, want := stepAndRest(t, e), "23.2R2-S7.7 5 []"; got != want {
		t.Errorf("step, findings and rest %q, want %q", got, want)
	}
	stepAgrees(t, e)
}

// A release the rows of a CVE still cover is never named as clearing it: 23.2R2-S7.7 is inside the rows of one CVE, so the step is the
// release that clears the most (21.2R3-S9, past the rows of three) and the CVE only 23.2R2-S7.7 fixes stays in the rest.
func TestOneStep_AReleaseInsideACVEsRowsDoesNotClearIt(t *testing.T) {
	t.Parallel()
	e := crossTrainWorld(t, map[string][][3]string{
		"CVE-2026-95011": {{"0", "19.1R3-S9", ""}},
		"CVE-2026-95012": {{"0", "21.2R3-S9", ""}},
		"CVE-2026-95013": {{"0", "21.2R3-S9", ""}, {"23.2", "", "99.1R1"}}, // 23.2R2-S7.7 is inside its rows
		"CVE-2026-95014": {{"0", "23.2R2-S7.7", ""}},
	})
	if got, want := stepAndRest(t, e), "21.2R3-S9 4 [23.2R2-S7.7×1]"; got != want {
		t.Errorf("step, findings and rest %q, want %q", got, want)
	}
	stepAgrees(t, e)
}

// A line whose fixes are all in its own train keeps its step: nothing the cross-train rule reads applies.
func TestOneStep_ALineFixedInOneTrainKeepsItsStep(t *testing.T) {
	t.Parallel()
	e := crossTrainWorld(t, map[string][][3]string{
		"CVE-2026-95101": {{"0", "15.1R7-S2", ""}},
		"CVE-2026-95102": {{"0", "15.1R7-S6", ""}},
	})
	if got, want := stepAndRest(t, e), "15.1R7-S6 2 []"; got != want {
		t.Errorf("step, findings and rest %q, want %q", got, want)
	}
}

// A CVE whose record has a row the reader could not keep is not proved cleared by a release past the rows it did keep: the matcher
// still holds such a release, so the step never claims to clear it.
func TestOneStep_ARowTheRecordReaderLostKeepsTheCVEInTheRest(t *testing.T) {
	t.Parallel()
	e := crossTrainWorld(t, map[string][][3]string{
		"CVE-2026-95021": {{"0", "19.1R3-S9", ""}},
		"CVE-2026-95022": {{"0", "23.2R2-S7.7", ""}},
	}, "CVE-2026-95021")
	if got := stepAndRest(t, e); strings.HasPrefix(got, "23.2R2-S7.7") && strings.HasSuffix(got, " []") {
		t.Errorf("step, findings and rest %q: the step clears a CVE the matcher still holds on it", got)
	}
	stepAgrees(t, e)
}
