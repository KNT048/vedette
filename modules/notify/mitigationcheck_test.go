package notify_test

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/notify"
)

// mitigatedAt is a finding of the directory handled as mitigated now, at an urgency layer.
func (l *liveFindings) mitigatedAt(id string, layer int, f notify.FindingInfo) {
	l.at(id, layer, f)
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.m[id]
	x.Open, x.Mitigated = false, true
	l.m[id] = x
}

// A check of a person's mitigation is told while the finding is still mitigated: a network reading after the mark that still reached the
// flaw, and the review day. Each notice says what the person wrote and what Vedette saw, keeps the finding mitigated in its words, and
// is told once (the same event handed again is the same notice). A finding reopened since, or one that is not exploited, is not alerted.
func TestAMitigationCheckIsToldWhileTheFindingIsMitigated(t *testing.T) {
	t.Parallel()
	dir := &liveFindings{}
	e, pub := noticeEnv(t, dir)
	dir.mitigatedAt("f-kev", 2, qnap)
	dir.at("f-open", 2, webPoC) // reopened since the event: open, no longer mitigated
	dir.mitigatedAt("f-poc", 3, webPoC)
	seen := findings.MitigationCheckEvent{FindingID: "f-kev", CVE: "CVE-2026-100", Kind: findings.MitigationNotSeen, Measure: "Photo Station turned off",
		By: "it@acme.example", Seen: "a network scan still saw Photo Station 6.1.1 answering", SeenAt: "2026-12-10T09:21:00Z"}
	pub(notify.EventMitigationCheck, seen)
	pub(notify.EventMitigationCheck, seen) // handed again
	later := seen                          // marked again, then seen again the same day: a new sighting, told again
	later.SeenAt = "2026-12-10T15:40:00Z"
	pub(notify.EventMitigationCheck, later)
	review := findings.MitigationCheckEvent{FindingID: "f-kev", CVE: "CVE-2026-100", Kind: findings.MitigationReviewDue, Measure: "Photo Station turned off",
		By: "it@acme.example", Review: "2027-03-10"}
	pub(notify.EventMitigationCheck, review)
	for _, id := range []string{"f-open", "f-poc"} {
		x := seen
		x.FindingID = id
		pub(notify.EventMitigationCheck, x)
	}
	q := queued(e)
	if len(q) != 3 {
		t.Fatalf("queued %d notices, want the two sightings and the review of f-kev: %+v", len(q), q)
	}
	byID := map[string]notify.Notice{}
	for _, n := range q {
		byID[n.ID] = n
	}
	ns, rv := byID["nt-f-kev-mitigation_not_seen-20261210T092100Z"], byID["nt-f-kev-review_due-20270310"]
	if _, ok := byID["nt-f-kev-mitigation_not_seen-20261210T154000Z"]; !ok {
		t.Errorf("the second sighting of the day was not told: %+v", q)
	}
	if ns.Event != notify.NoticeMitigationNotSeen || !strings.HasPrefix(ns.Title, "Mitigation not seen: CVE-2026-100 on NAS-01") ||
		!strings.Contains(ns.What, "You marked this mitigated (Photo Station turned off), but a network scan still saw Photo Station 6.1.1 answering (10 Dec 2026)") ||
		!strings.Contains(ns.What, "keeps it marked mitigated") {
		t.Errorf("not seen: %q %q %q", ns.ID, ns.Title, ns.What)
	}
	if rv.ID != "nt-f-kev-review_due-20270310" || !strings.HasPrefix(rv.Title, "Mitigation due for review: CVE-2026-100 on NAS-01") ||
		!strings.Contains(rv.What, "it@acme.example marked this mitigated (Photo Station turned off) with a review on 10 Mar 2027") {
		t.Errorf("review due: %q %q %q", rv.ID, rv.Title, rv.What)
	}
	if n := e.count(`SELECT count(*) FROM notify_notice WHERE id LIKE 'nt-f-poc-%' AND unsent = 'not_exploited'`); n != 1 {
		t.Errorf("the check of a finding that is not exploited: %d recorded as not exploited, want 1", n)
	}
}
