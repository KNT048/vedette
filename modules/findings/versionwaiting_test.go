package findings

import (
	"strings"
	"testing"
	"time"
)

// A line without a version is one "add its version" item: nothing about it is told as a notice, not even an exploited CVE whose rows
// list every version as affected (INV-4f).

func TestVersionWaiting_AVersionlessLineIsNeverTold(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.inv.match["a-1"] = nas("")
	v := everyQNAP()
	v.DateAdded = t0.Add(-48 * time.Hour) // recent news on an exploited list (Vendor and Product set)
	e.feeds.vulns = []Vuln{v}
	if res, err := e.svc.Reconcile(t.Context()); err != nil || res.Created != 0 {
		t.Fatalf("%+v %v: want no finding", res, err)
	}
	if n := e.count(`SELECT count(*) FROM fnd_question WHERE asset_id = 'a-1'`); n != 1 {
		t.Fatalf("%d questions, want the CVE asked about on the line", n)
	}
	for _, p := range e.pub.take() {
		if strings.HasPrefix(p.Name, "findings.question.") {
			t.Fatalf("published %s %+v: a line without a version is never told", p.Name, p.Payload)
		}
	}
}
