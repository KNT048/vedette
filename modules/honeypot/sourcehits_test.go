package honeypot_test

import (
	"fmt"
	"testing"
	"time"
)

// The hits of one source between two times: the newest ones oldest first, how many there are in all and when the first was, never
// a test hit or another source's.
func TestSourceHitsReadsTheNewestHitsOfOneSource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	hit := func(id, src string, at int, test bool) {
		e.exec(`INSERT INTO hp_hits (id, ts, kind, service, label, src_ip, is_test, excerpt, trap_ip, trap_hostname) VALUES (?, ?, 'service', 'ssh', 'SSH', ?, ?, '', '', '')`,
			id, fmt.Sprintf("2026-11-25T09:%02d:00.000Z", at), src, test)
	}
	for k := range 6 {
		hit(fmt.Sprint("h", k), "192.0.2.7", 10+k, false)
	}
	hit("before", "192.0.2.7", 1, false)
	hit("test", "192.0.2.7", 30, true)
	hit("other", "192.0.2.8", 31, false)
	from := time.Date(2026, 11, 25, 9, 10, 0, 0, time.UTC)
	hits, total, first, err := e.svc.SourceHits(e.ctx(), "192.0.2.7", from, from.Add(time.Hour), 4)
	if err != nil {
		t.Fatal(err)
	}
	if total != 6 || !first.Equal(from) || len(hits) != 4 || hits[0].ID != "h2" || hits[3].ID != "h5" || hits[0].Service != "ssh" || hits[0].Label != "SSH" ||
		hits[0].Kind != "service" || !hits[0].At.Equal(from.Add(2*time.Minute)) {
		t.Fatalf("total %d first %s hits %+v", total, first, hits)
	}
	if hits, total, _, err := e.svc.SourceHits(e.ctx(), "192.0.2.9", from, from.Add(time.Hour), 4); err != nil || total != 0 || len(hits) != 0 {
		t.Fatalf("a source without hits: %d %v %v", total, hits, err)
	}
}
