package findings

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A list row says when its CVE is an older CVE with no evidence of exploitation (CveRow.older: published more than a year ago, and
// rated at a layer that needs no evidence, 4 or 5): the row's tag and the count of the fix block and the fix card, on the device's list
// and By fix alike. A CVE published inside the year, or an old one with evidence (an exploited list, a public exploit), is no older CVE.
// Without the urgency inputs nothing is marked.
func TestLists_OlderCVEsAreMarked(t *testing.T) {
	t.Parallel()
	const recent, older, evidenced = "CVE-2026-71101", "CVE-2023-71102", "CVE-2023-71103"
	e, match := oldQuillWorld(t, true)
	vulns := []Vuln{}
	for _, c := range []string{recent, older, evidenced} {
		v := quillOld(false)
		v.CVE = c
		vulns = append(vulns, v)
	}
	e.feeds.vulns = vulns
	match()
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE state = 'open'`); n != 3 {
		t.Fatalf("%d open findings, want 3", n)
	}
	published := map[string]time.Time{recent: t0.AddDate(0, -2, 0), older: t0.AddDate(-3, 0, 0), evidenced: t0.AddDate(-3, 0, 0)}
	rows := func() (map[string]bool, int, int) {
		t.Helper()
		cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		marks, block := map[string]bool{}, 0
		for _, c := range cards.Items {
			for _, b := range c.Blocks {
				block += b.Older
				for _, r := range b.Findings {
					marks[r.CVE] = r.Older
				}
			}
		}
		fixes, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		card := 0
		for _, c := range fixes.Items {
			card += c.Older
		}
		return marks, block, card
	}
	if marks, block, card := rows(); marks[older] || block != 0 || card != 0 {
		t.Fatalf("without the urgency inputs: marks %v, block %d, card %d", marks, block, card)
	}
	e.svc.cfg.Urgency = UrgencySources{Facts: func(_ context.Context, cves []string) (map[string]CVEFacts, error) {
		out := map[string]CVEFacts{}
		for _, c := range cves {
			f := CVEFacts{Published: published[c]}
			if c == evidenced {
				f.Signals = []Signal{{Kind: SignalPublicExploit, Source: "metasploit", FirstSeen: t0.AddDate(-2, 0, 0), Qualifies: true}}
			}
			out[c] = f
		}
		return out, nil
	}}
	if _, err := e.svc.RateUrgency(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	marks, block, card := rows()
	if !marks[older] || marks[recent] || marks[evidenced] {
		t.Errorf("row marks %v: want only %s", marks, older)
	}
	if block != 1 || card != 1 {
		t.Errorf("block count %d, card count %d: want 1 each", block, card)
	}
}

// epssOf is a pointer to an EPSS score, for the urgency inputs of the tests.
func epssOf(f float64) *float64 { return &f }

// Inside a fix block (By device, the device page), rows are ordered by urgency, then EPSS (the highest first, none last), then the newer
// CVE first; severity only breaks a tie. So a tier-5 older CVE with EPSS 0.4 comes below a tier-3 one and above a tier-5 one with EPSS
// 0.01, and the block's cause is its first row.
func TestLists_RowsOrderByUrgencyThenEPSSThenAge(t *testing.T) {
	t.Parallel()
	const exploit, oldHot, newCold, oldCold, none = "CVE-2025-71201", "CVE-2023-71202", "CVE-2026-71203", "CVE-2023-71204", "CVE-2026-71205"
	e, match := oldQuillWorld(t, true)
	facts := map[string]CVEFacts{
		exploit: {Published: t0.AddDate(0, -3, 0), Signals: []Signal{{Kind: SignalPublicExploit, Source: "metasploit", FirstSeen: t0.AddDate(0, -1, 0), Qualifies: true}}},
		oldHot:  {Published: t0.AddDate(-3, 0, 0), EPSS: epssOf(0.4)},
		newCold: {Published: t0.AddDate(0, -2, 0), EPSS: epssOf(0.01)},
		oldCold: {Published: t0.AddDate(-3, 0, 0), EPSS: epssOf(0.01)},
		none:    {Published: t0.AddDate(0, -1, 0)},
	}
	var vulns []Vuln
	for _, c := range []string{none, oldCold, newCold, oldHot, exploit} {
		v := quillOld(false)
		v.CVE = c
		vulns = append(vulns, v)
	}
	e.feeds.vulns = vulns
	e.feeds.cvss = map[string]CVSS{none: {Score: 9.8, Version: "3.1", Source: "nvd", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}} // severity never comes first
	e.svc.cfg.Urgency = UrgencySources{Facts: func(_ context.Context, cves []string) (map[string]CVEFacts, error) {
		out := map[string]CVEFacts{}
		for _, c := range cves {
			out[c] = facts[c]
		}
		return out, nil
	}}
	match()
	if _, err := e.svc.RateUrgency(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
	if err != nil || len(cards.Items) != 1 || len(cards.Items[0].Blocks) != 1 {
		t.Fatalf("cards %+v %v", cards.Items, err)
	}
	b := cards.Items[0].Blocks[0]
	var got []string
	for _, r := range b.Findings {
		got = append(got, r.CVE)
	}
	if want := []string{exploit, oldHot, newCold, oldCold, none}; !slices.Equal(got, want) || b.Cause != exploit {
		t.Fatalf("rows %v cause %s, want %v", got, b.Cause, want)
	}
	if r := b.Findings[1]; r.EPSS == nil || *r.EPSS != 0.4 || r.Published == nil || *r.Published != t0.AddDate(-3, 0, 0).Format(time.DateOnly) {
		t.Errorf("row %s: epss %v published %v", r.CVE, r.EPSS, r.Published)
	}
}

// The cards keep sorting by their top row under the same key: inside one urgency layer, the device (and the fix) whose top row has the
// higher EPSS comes first, before one with more findings.
func TestLists_CardsOrderByTheirTopRow(t *testing.T) {
	t.Parallel()
	const hot, cold1, cold2 = "CVE-2024-71301", "CVE-2024-71302", "CVE-2024-71303"
	e := newEnv(t)
	quill := func(cve, from, to string) Vuln {
		v := quillOld(false)
		v.CVE = cve
		v.Affected = []Affected{{CPE: "cpe:2.3:a:acme:quillpad:*:*:*:*:*:*:*:*", Range: VersionRange{StartIncl: from, EndExcl: to}}}
		return v
	}
	e.feeds.vulns = []Vuln{quill(hot, "2.0.0", "2.5.0"), quill(cold1, "2.6.0", "3.0.0"), quill(cold2, "2.6.0", "3.0.0")}
	e.inv.match = map[string]Asset{"a-2": quillDevice("a-2", "2.7.0"), "a-3": quillDevice("a-3", "2.4.0")}
	e.inv.assets = map[string]AssetView{"a-2": {ID: "a-2", Hostname: ptr("app02"), IP: "192.0.2.12", Kind: "server"},
		"a-3": {ID: "a-3", Hostname: ptr("app03"), IP: "192.0.2.13", Kind: "server"}}
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	order := func() (devices, fixes []string) {
		t.Helper()
		cards, err := e.svc.ByDevice(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cards.Items {
			devices = append(devices, c.Device.ID)
		}
		fc, err := e.svc.ByFix(t.Context(), ListFilter{}, Page{Limit: PageMax})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range fc.Items {
			fixes = append(fixes, *c.Fix.Version)
		}
		return devices, fixes
	}
	if d, f := order(); !slices.Equal(d, []string{"a-2", "a-3"}) || !slices.Equal(f, []string{"3.0.0", "2.5.0"}) {
		t.Fatalf("without EPSS (the most findings first): devices %v fixes %v", d, f)
	}
	e.svc.cfg.Urgency = UrgencySources{Facts: func(_ context.Context, cves []string) (map[string]CVEFacts, error) {
		out := map[string]CVEFacts{}
		for _, c := range cves {
			out[c] = CVEFacts{Published: t0.AddDate(-2, 0, 0), EPSS: epssOf(map[string]float64{hot: 0.4, cold1: 0.01, cold2: 0.01}[c])}
		}
		return out, nil
	}}
	if d, f := order(); !slices.Equal(d, []string{"a-3", "a-2"}) || !slices.Equal(f, []string{"2.5.0", "3.0.0"}) {
		t.Fatalf("with EPSS: devices %v fixes %v, want the top row's EPSS first", d, f)
	}
}
