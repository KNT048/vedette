package ai_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/ai"
)

func firstMatchItems() []ai.FirstMatchItem {
	return []ai.FirstMatchItem{{Index: 1, Maker: "HPE", Product: "iLO 4 firmware", Version: "2.77", Kind: "firmware",
		Compared: []string{"hp:integrated_lights-out_4_firmware"}, Ask: freshAsk(ai.AskFirstMatch)}}
}

// One first-match call runs as the explain-finding job with the first_match schema: the line's maker, product, version and kind are
// sent as fenced device data, never the box's memory; the answer's name is lower-cased with spaces as underscores and its CVE IDs
// upper-cased once each; it counts in the identification's share of the automatic reads, and the ledger refuses the same question twice.
func TestCheckFirstMatch_OneCallInTheIdentificationShare(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.addMemory("Our core router CORE-RTR-01 runs Junos OS 21.4R3-S6 at 10.20.0.1")
	a.fake.setAnswer(`{"items":[{"index":1,"cpe_vendor":"HP","cpe_product":"Integrated Lights-Out 4","cves":["cve-2023-28083","CVE-2023-28083","CVE-2022-0778"],"reason":"NVD names iLO 4 so."}]}`)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":4}`, 200, "")
	items := firstMatchItems()
	ans, err := a.svc.CheckFirstMatch(a.ctx(), "system", items)
	if err != nil {
		t.Fatal(err)
	}
	r := ans.Readings[0]
	if r.Vendor != "hp" || r.Name != "integrated_lights-out_4" || !slices.Equal(r.CVEs, []string{"CVE-2023-28083", "CVE-2022-0778"}) || ans.ActivityID == "" {
		t.Fatalf("reading %+v", r)
	}
	req := a.fake.reqs[len(a.fake.reqs)-1]
	all := req.System + req.Messages[0].Text
	if req.Schema == nil || req.Schema.Name != "first_match" || !strings.Contains(all, "iLO 4 firmware") || !strings.Contains(all, "2.77") ||
		!strings.Contains(all, "hp:integrated_lights-out_4_firmware") {
		t.Errorf("request: schema %+v, want first_match with the product, version and compared names", req.Schema)
	}
	if strings.Contains(all, "CORE-RTR-01") {
		t.Error("an administrator's memory reached the provider of a first-match check")
	}
	if st := a.svc.AutoReadState(a.ctx()); st.IdentifyUsed != 1 {
		t.Errorf("daily reads %+v: the check counts in the identification's share", st)
	}
	if rows := a.activity(); !strings.HasPrefix(rows[0].Summary, "Identify software: linked 1 product") {
		t.Errorf("activity %+v", rows[0])
	}
	sent := len(a.fake.reqs)
	if _, err := a.svc.CheckFirstMatch(a.ctx(), "system", items); err == nil {
		t.Error("the same question was asked twice by the box itself")
	}
	if len(a.fake.reqs) != sent {
		t.Error("a second call of the same question reached the provider")
	}
}

// An answer that names half a product, a name with characters no CPE has, or an ID that is no CVE is refused before findings reads it.
func TestCheckFirstMatch_RefusesAnAnswerOutsideTheRules(t *testing.T) {
	for _, answer := range []string{
		`{"items":[{"index":1,"cpe_vendor":"hp","cpe_product":"","cves":[],"reason":"x"}]}`,
		`{"items":[{"index":1,"cpe_vendor":"hp","cpe_product":"ilo<script>","cves":[],"reason":"x"}]}`,
		`{"items":[{"index":1,"cpe_vendor":"","cpe_product":"","cves":["GHSA-xxxx-yyyy"],"reason":"x"}]}`,
		`{"items":[{"index":2,"cpe_vendor":"","cpe_product":"","cves":[],"reason":"x"}]}`,
		`{"items":[{"index":1,"cpe_vendor":"` + strings.Repeat("h", 101) + `","cpe_product":"ilo","cves":[],"reason":"x"}]}`,
	} {
		a := newAPI(t)
		a.withProfile()
		a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":10}`, 200, "")
		a.fake.setAnswer(answer)
		if _, err := a.svc.CheckFirstMatch(a.ctx(), "system", firstMatchItems()); err == nil {
			t.Errorf("answer %s was accepted", answer)
		}
	}
}

// The answer schema bounds nothing (no provider's structured output takes the bounds), so the check keeps the first 20 distinct CVE
// IDs of a longer list instead of refusing the answer.
func TestCheckFirstMatch_KeepsTheFirstTwentyCVEs(t *testing.T) {
	a := newAPI(t)
	a.withProfile()
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":6000000,"redact_pii":true,"auto_read":true,"daily_reads":10}`, 200, "")
	var ids []string
	for i := range 25 {
		ids = append(ids, fmt.Sprintf(`"CVE-2024-%04d"`, 1000+i))
	}
	a.fake.setAnswer(`{"items":[{"index":1,"cpe_vendor":"hp","cpe_product":"ilo","cves":["CVE-2024-1000",` + strings.Join(ids, ",") + `],"reason":"x"}]}`)
	ans, err := a.svc.CheckFirstMatch(a.ctx(), "system", firstMatchItems())
	if err != nil {
		t.Fatal(err)
	}
	if got := ans.Readings[0].CVEs; len(got) != 20 || got[0] != "CVE-2024-1000" || got[19] != "CVE-2024-1019" {
		t.Errorf("CVEs %v, want the first 20 distinct", got)
	}
}
