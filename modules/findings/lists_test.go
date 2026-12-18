package findings

import (
	"context"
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
