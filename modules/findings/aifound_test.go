package findings

import "testing"

// A list marks the findings the AI found (its reading of the vendor's statement; not an AI proposal a person confirmed), and the fix block
// counts them, so the block says "Found by your AI" before it is opened and only those rows read their view for the AI's check.
func TestFixBlockCountsTheFindingsTheAIFound(t *testing.T) {
	t.Parallel()
	v := func(id, cve, origin string) View {
		return View{Finding: Finding{ID: id, CVE: cve, AssetID: "a-1", SoftwareID: "s-1", FixKey: "acme|router_os|update|5.4.0", Urgency: 5, RangeOrigin: origin}}
	}
	b := block("acme|router_os|update|5.4.0", Fix{Kind: FixUpdate, Version: "5.4.0"},
		[]View{v("f1", "CVE-2026-1", ""), v("f2", "CVE-2026-2", RangeAIRead), v("f3", "CVE-2026-3", RangeAIConfirmed)}, blockOf{})
	if b.AIFound != 1 {
		t.Errorf("ai_found %d, want 1", b.AIFound)
	}
	ai := map[string]bool{}
	for _, r := range b.Findings {
		ai[r.ID] = r.AI
	}
	if ai["f1"] || !ai["f2"] || ai["f3"] {
		t.Errorf("rows marked by the AI: %v, want f2 only (f3 a person confirmed)", ai)
	}
}
