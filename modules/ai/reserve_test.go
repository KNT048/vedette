package ai_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
)

// reserveSetup is a box whose one profile runs both the research and the identifications, with 10 automatic calls a day (5 the
// identifications' share).
func reserveSetup(t *testing.T) *api {
	t.Helper()
	a := newAPI(t)
	quick := a.addProfile(`{"name":"Quick","kind":"anthropic","api_style":"anthropic","base_url":"https://api.anthropic.com","model":"claude-haiku-5-5","api_key":"` + keyA + `","location":"cloud","monthly_budget":6000000}`)["id"].(string)
	slot := `{"primary":"` + quick + `","fallback":null}`
	a.want("PUT", "/ai/assignments", "admin", `{"internal_only":false,"jobs":{"research-cves":`+slot+`,"explain-finding":`+slot+`}}`, 200, "")
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":150000000,"redact_pii":true,"research_mode":"economy","auto_read":true,"daily_reads":10,"repeat_limit":null}`, 200, "")
	la := &layerAnswers{by: map[string]string{"Quick": verdict("unsure", "low", "")}}
	a.fake.research = la.answer
	a.fake.setAnswer(`{"items":[{"index":1,"choice":"c1","match":"exact","reason":"Same publisher and name."}]}`)
	return a
}

// researchUntilHeld runs automatic researches until one is refused for today's reads, and returns how many ran.
func researchUntilHeld(t *testing.T, a *api) int {
	t.Helper()
	for n := 0; n < 1000; n++ {
		if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err != nil {
			if !strings.Contains(err.Error(), "used up") && !strings.Contains(err.Error(), "kept for identifying software and devices") &&
				!strings.Contains(err.Error(), "released so far") {
				t.Fatalf("automatic research %d: %v, want today's reads used up, kept, or not released yet", n+1, err)
			}
			return n
		}
	}
	t.Fatal("the automatic research was never held")
	return 0
}

// The research busy all day leaves the identifications the reads their pending calls need: it stops at the reserve, and the
// identifications still get their share of the day.
func TestAutoRead_ResearchLeavesTheIdentificationsTheirPendingReads(t *testing.T) {
	a := reserveSetup(t)
	a.clock.Add(8 * time.Hour) // 18:00 in the box's zone: every part of the research's reads is released
	a.svc.ReportIdentifyPending(ai.IdentifySoftware, 2)
	a.svc.ReportIdentifyPending(ai.IdentifyDevices, 1)
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 3 || st.OtherLeft != 7 || st.Left != 10 {
		t.Fatalf("state %+v: want 3 reads held for the pending identifications, 7 for the others", st)
	}
	if n := researchUntilHeld(t, a); n != 7 {
		t.Errorf("%d automatic researches ran, want 7: the last 3 reads are held for the identifications", n)
	}
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq)); err == nil || !strings.Contains(err.Error(), "kept for identifying software and devices") {
		t.Errorf("the research held by the reserve: %v, want it to say the reads are kept, not used up", err)
	}
	st := a.svc.AutoReadState(a.ctx())
	if st.OtherLeft != 0 || st.IdentifyLeft != 3 || st.Left != 3 {
		t.Fatalf("state %+v: want nothing left for the research and 3 for the identifications", st)
	}
	for i := range 3 {
		if _, err := a.svc.IdentifyProducts(a.ctx(), "system", askItems(identifyItems())); err != nil {
			t.Fatalf("identification %d after the research stopped: %v", i+1, err)
		}
	}
	st = a.svc.AutoReadState(a.ctx())
	if st.Left != 0 || st.IdentifyUsed != 3 {
		t.Errorf("state %+v: want the day's reads used, 3 by the identifications", st)
	}
	if now := a.clock.Now(); !st.NextDay.After(now) || st.NextDay.Sub(now) > 24*time.Hour { // when the device page says they come back
		t.Errorf("next day %v at %v: want the next box day's start, within a day", st.NextDay, now)
	}
}

// Nothing pending holds only what is left of the identifications' floor (a fifth of the day, released over it in whole reads: 1 of 2
// at 10:00, none at 18:00), and a report of 0 replaces an earlier one.
func TestAutoRead_NothingPendingHoldsOnlyTheFloor(t *testing.T) {
	a := reserveSetup(t)
	a.svc.ReportIdentifyPending(ai.IdentifySoftware, 4)
	a.svc.ReportIdentifyPending(ai.IdentifySoftware, 0)
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 1 || st.OtherLeft != 9 {
		t.Fatalf("state %+v: want the floor's 1 read held at 10:00 once nothing is pending", st)
	}
	a.clock.Add(8 * time.Hour) // 18:00 in the box's zone: every part of the research's reads is released, and the whole floor
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 0 || st.OtherLeft != 10 {
		t.Fatalf("state %+v: want nothing held at 18:00", st)
	}
	if n := researchUntilHeld(t, a); n != 10 {
		t.Errorf("%d automatic researches ran, want 10", n)
	}
}

// With a small daily number the floor never holds the research all day: one read a day goes to the research in the morning, three by
// the evening (the floor is released in whole reads, rounded down).
func TestAutoRead_ASmallDailyNumberIsNotHeldByTheFloor(t *testing.T) {
	for _, c := range []struct {
		daily, want int
		late        bool
	}{{1, 1, false}, {3, 3, true}} {
		a := reserveSetup(t)
		a.want("PUT", "/ai/config", "admin", fmt.Sprintf(`{"tier":"med","monthly_budget":150000000,"redact_pii":true,"research_mode":"economy","auto_read":true,"daily_reads":%d,"repeat_limit":null}`, c.daily), 200, "")
		if c.late {
			a.clock.Add(8 * time.Hour) // 18:00
		}
		if n := researchUntilHeld(t, a); n != c.want {
			t.Errorf("daily %d: %d automatic researches ran, want %d", c.daily, n, c.want)
		}
	}
}

// The reserve is at most what is left of the identifications' share: once they used half of the day, nothing more is held for them.
func TestAutoRead_ReserveIsCappedByTheShareLeft(t *testing.T) {
	a := reserveSetup(t)
	for i := range 5 {
		if _, err := a.svc.IdentifyProducts(a.ctx(), "system", askItems(identifyItems())); err != nil {
			t.Fatalf("identification %d: %v", i+1, err)
		}
	}
	a.svc.ReportIdentifyPending(ai.IdentifySoftware, 4)
	if st := a.svc.AutoReadState(a.ctx()); st.IdentifyLeft != 0 || st.Reserved != 0 || st.OtherLeft != 5 {
		t.Fatalf("state %+v: the identifications used their share, nothing is held for them", st)
	}
	if n := researchUntilHeld(t, a); n != 5 {
		t.Errorf("%d automatic researches ran, want the 5 reads left", n)
	}
}

// A report older than a day counts as none: a job that stopped reporting holds only the floor. An unknown name is ignored.
func TestAutoRead_StaleReportHoldsOnlyTheFloor(t *testing.T) {
	a := reserveSetup(t)
	a.svc.ReportIdentifyPending(ai.IdentifyDevices, 3)
	a.svc.ReportIdentifyPending("research", 5)
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 3 {
		t.Fatalf("state %+v: want the fresh report's 3 calls held", st)
	}
	a.clock.Add(23 * time.Hour)
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 3 {
		t.Fatalf("state %+v: a report of 23 hours ago still holds", st)
	}
	a.clock.Add(time.Hour + time.Minute)
	if st := a.svc.AutoReadState(a.ctx()); st.Reserved != 1 || st.OtherLeft != 9 {
		t.Errorf("state %+v: a report older than a day holds only the floor", st)
	}
}

// The research's reads of a day come in four parts (00:00, 06:00, 12:00, 18:00 in the box's zone; 13, 25, 38 and 50 of 50): at midnight it
// spends only the first part, so a CVE an exploited list adds during the day is researched that day (here at 10:00); in the last part
// it still leaves the identifications what is left of their floor, so a first-match check and an identification run in the evening.
func TestAutoRead_TheResearchComesInPartsAndLeavesTheIdentificationsTheirFloor(t *testing.T) {
	a := reserveSetup(t)
	a.want("PUT", "/ai/config", "admin", `{"tier":"med","monthly_budget":150000000,"redact_pii":true,"research_mode":"economy","auto_read":true,"daily_reads":50,"repeat_limit":null}`, 200, "")
	a.clock.Add(14 * time.Hour) // 17:00 UTC: midnight in the box's zone
	if n := researchUntilHeld(t, a); n != 13 {
		t.Fatalf("%d automatic researches ran at midnight, want the first part's 13", n)
	}
	_, err := a.svc.Research(a.ctx(), "system", withAsk(researchReq))
	if err == nil || !errors.Is(err, ai.ErrResearchSlot) || !strings.Contains(err.Error(), "06:00") {
		t.Fatalf("past the first part: %v, want the wait for the 06:00 part", err)
	}
	a.clock.Add(10 * time.Hour) // 10:00: an exploited list added a CVE this morning
	fresh := researchReq
	fresh.CVE = "CVE-2099-81777"
	if _, err := a.svc.Research(a.ctx(), "system", withAsk(fresh)); err != nil {
		t.Fatalf("the CVE added this morning was not researched the same day: %v", err)
	}
	if n := researchUntilHeld(t, a); n != 11 {
		t.Fatalf("%d more automatic researches ran by 10:00, want 11 (25 released, 14 used)", n)
	}
	a.clock.Add(8 * time.Hour) // 18:00: the last part; the floor still holds floor(10 x 6/24) = 2
	if n := researchUntilHeld(t, a); n != 23 {
		t.Fatalf("%d automatic researches ran in the evening, want 23: the floor's 2 reads stay", n)
	}
	a.fake.setAnswer(`{"items":[{"index":1,"cpe_vendor":"hp","cpe_product":"ilo","cves":[],"reason":"x"}]}`)
	if _, err := a.svc.CheckFirstMatch(a.ctx(), "system", firstMatchItems()); err != nil {
		t.Fatalf("a first-match check after the research's day: %v", err)
	}
	a.fake.setAnswer(`{"items":[{"index":1,"choice":"c1","match":"exact","reason":"Same publisher and name."}]}`)
	if _, err := a.svc.IdentifyProducts(a.ctx(), "system", askItems(identifyItems())); err != nil {
		t.Fatalf("an identification after the research's day: %v", err)
	}
	if st := a.svc.AutoReadState(a.ctx()); st.IdentifyUsed != 2 || st.ResearchUsed != 48 || st.Left != 0 {
		t.Errorf("state %+v: want 48 researches and 2 identifications: the day's reads used", st)
	}
}
