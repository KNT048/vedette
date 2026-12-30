package notify_test

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/notify"
)

// MarkSeen (INV-37): marked failures leave Failed for Seen; one that fails later counts again; the mark can be taken back; a message that
// arrived, waits or was resent never carries it; one audit row per call that changed something.
func TestMarkSeenTakesAFailureOutOfTheCountUntilANewOne(t *testing.T) {
	e := newEnv(t)
	insert := func(id, kind, ref, at string, ok, delayed int) {
		t.Helper()
		e.write(func(tx *sql.Tx) error {
			_, err := tx.ExecContext(e.ctx(), `INSERT INTO notify_send (id, kind, ref_id, channel, "to", at, ok, delayed, what, link, message) VALUES (?, ?, ?, 'email', 'it@acme.example', ?, ?, ?, 'a title', '/incidents/i1', '{}')`,
				id, kind, ref, at, ok, delayed)
			return err
		})
	}
	insert("s-1", "incident", "i1", "2026-11-09T01:00:00.000Z", 0, 0)
	insert("s-2", "vuln", "v1", "2026-11-09T02:00:00.000Z", 0, 0)
	insert("s-3", "vuln", "v2", "2026-11-09T03:00:00.000Z", 1, 0)
	insert("s-4", "vuln", "v3", "2026-11-09T03:10:00.000Z", 0, 1)
	insert("s-5", "approval", "r1", "2026-11-09T01:30:00.000Z", 0, 0)
	insert("s-6", "vuln", "sum-1", "2026-11-09T01:40:00.000Z", 0, 0)
	since := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	want := func(sent, failed, seen int, last string) {
		t.Helper()
		s, f, k, l, err := e.svc.SentSince(e.ctx(), since)
		if err != nil || s != sent || f != failed || k != seen || l != last {
			t.Fatalf("SentSince = %d sent, %d failed, %d seen, last %q, %v; want %d, %d, %d, %q", s, f, k, l, err, sent, failed, seen, last)
		}
	}
	mark := func(ids []string, until string, seen bool, want ...string) {
		t.Helper()
		var at time.Time
		if until != "" {
			var err error
			if at, err = time.Parse(time.RFC3339Nano, until); err != nil {
				t.Fatal(err)
			}
		}
		got, err := e.svc.MarkSeen(e.ctx(), "an@acme.example", ids, at, seen)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("MarkSeen(%v, %q, %v) = %v, %v; want %v", ids, until, seen, got, err, want)
		}
	}
	want(1, 2, 0, "2026-11-09T02:00:00.000Z")

	insert("s-7", "incident", "i2", "2026-11-09T04:00:00.000Z", 0, 0) // fails after the person looked
	mark(nil, "2026-11-09T02:00:00.000Z", true, "s-1", "s-2")         // the approval request and the summary are not alerts
	want(1, 1, 2, "2026-11-09T04:00:00.000Z")
	mark(nil, "2026-11-09T02:00:00.000Z", true) // again: nothing changes

	mark([]string{"s-3", "s-4", "s-5", "s-7", "nope"}, "", true, "s-5", "s-7") // one that arrived or waits keeps no mark
	want(1, 0, 3, "")
	h, err := e.svc.History(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range h.Items {
		if marked := i.SeenAt != nil && i.SeenBy != nil && *i.SeenBy == "an@acme.example"; marked != slices.Contains([]string{"s-1", "s-2", "s-5", "s-7"}, i.ID) {
			t.Errorf("history %s: seen %v by %v", i.ID, i.SeenAt, i.SeenBy)
		}
	}

	mark([]string{"s-1", "s-2"}, "", false, "s-1", "s-2") // taken back
	want(1, 2, 1, "2026-11-09T02:00:00.000Z")

	var ae *apierr.Error
	for _, bad := range []struct {
		ids   []string
		until time.Time
		seen  bool
	}{{nil, time.Time{}, true}, {[]string{"s-1"}, since, true}, {nil, since, false}, {make([]string, 5001), time.Time{}, true}} {
		if _, err := e.svc.MarkSeen(e.ctx(), "an@acme.example", bad.ids, bad.until, bad.seen); !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
			t.Errorf("MarkSeen(%d ids, %v, %v): %v, want 400", len(bad.ids), bad.until, bad.seen, err)
		}
	}
	if n := e.count(`SELECT COUNT(*) FROM core_audit WHERE action = 'notify.failed_seen' AND target LIKE '%: 2'`); n != 2 {
		t.Errorf("%d audit rows for the marks, want 2 (the call that changed nothing writes none)", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM core_audit WHERE action = 'notify.failed_unseen'`); n != 1 {
		t.Errorf("%d audit rows for taking marks back, want 1", n)
	}
}

// Home and the shell ask for the count at every request: it walks the days it counts, never the year kept, and judges a failure by its
// own item, never by every later message of the channel.
func TestSentSinceReadsItsRangeOnly(t *testing.T) {
	e := newEnv(t)
	rows, err := e.db.Reader().QueryContext(e.ctx(), "EXPLAIN QUERY PLAN "+notify.SentSinceSQLForTest, "2026-11-02T00:00:00.000Z")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(plan, "\n")
	if !strings.Contains(all, "SEARCH s USING INDEX notify_send_at_ix (at>?)") || strings.Count(all, "SEARCH r USING INDEX notify_send_ref_ix (kind=? AND ref_id=?)") != 1 {
		t.Fatalf("the plan reads more than the range, or a failure more than once:\n%s", all)
	}
}

// The time a person marks up to went through the API, which writes no milliseconds: the newest failure is marked with the others, and one
// of the next second still warns.
func TestMarkSeenUntilHoldsTheNewestFailure(t *testing.T) {
	e := newEnv(t)
	for i, at := range []string{"2026-11-09T01:00:00.120Z", "2026-11-09T02:00:00.456Z", "2026-11-09T02:00:01.000Z"} {
		e.write(func(tx *sql.Tx) error {
			_, err := tx.ExecContext(e.ctx(), `INSERT INTO notify_send (id, kind, ref_id, channel, "to", at, ok, delayed, what, link, message) VALUES (?, 'vuln', ?, 'email', 'it@acme.example', ?, 0, 0, 'a title', '/findings', '{}')`,
				fmt.Sprintf("s-%d", i), fmt.Sprintf("v%d", i), at)
			return err
		})
	}
	until, err := time.Parse(time.RFC3339, "2026-11-09T02:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := e.svc.MarkSeen(e.ctx(), "an@acme.example", nil, until, true)
	slices.Sort(ids)
	if err != nil || !slices.Equal(ids, []string{"s-0", "s-1"}) {
		t.Fatalf("MarkSeen = %v, %v; want s-0 and s-1", ids, err)
	}
	if _, failed, seen, _, err := e.svc.SentSince(e.ctx(), until.Add(-24*time.Hour)); err != nil || failed != 1 || seen != 2 {
		t.Fatalf("SentSince: %d failed, %d seen, %v; want 1 and 2", failed, seen, err)
	}
}

// What `until` marks is what the count held: a failure older than its days keeps no mark. A mark as large as one bad week is taken back
// in one call, and the channel and the incident say it too.
func TestMarkSeenUntilTakesTheCountsDaysOnly(t *testing.T) {
	e := newEnv(t)
	const week = 700 // more than the history lists
	e.write(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(e.ctx(), `INSERT INTO notify_incident (id, kind, title, link, severity, what, action, first_seen, last_seen, status, dedupe_key)
			VALUES ('i1', 'trap', 't', '/x', 'high', 'w', 'a', '2026-11-09T01:00:00.000Z', '2026-11-09T01:00:00.000Z', 'new', ?)`, strings.Repeat("0", 64)); err != nil {
			return err
		}
		for i := range week + 1 {
			at, ref := "2026-11-08T01:00:00.000Z", fmt.Sprintf("v%d", i)
			switch i {
			case 0:
				at = "2026-10-01T01:00:00.000Z" // long before the days counted
			case week:
				at = "2026-11-09T02:00:00.000Z"
			}
			kind := "vuln"
			if i == week {
				kind, ref = "incident", "i1"
			}
			if _, err := tx.ExecContext(e.ctx(), `INSERT INTO notify_send (id, kind, ref_id, channel, "to", at, ok, what, link, message) VALUES (?, ?, ?, 'email', 'it@acme.example', ?, 0, 'a title', '/x', '{}')`,
				fmt.Sprintf("s-%d", i), kind, ref, at); err != nil {
				return err
			}
		}
		return nil
	})
	since := e.clock.Now().AddDate(0, 0, -7)
	_, failed, _, last, err := e.svc.SentSince(e.ctx(), since)
	if err != nil || failed != week {
		t.Fatalf("%d failed, %v; want %d", failed, err, week)
	}
	until, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := e.svc.MarkSeen(e.ctx(), "an@acme.example", nil, until, true)
	if err != nil || len(ids) != week || slices.Contains(ids, "s-0") {
		t.Fatalf("marked %d, %v; want the %d the count held", len(ids), err, week)
	}
	inc, err := e.svc.Incidents(e.ctx())
	if err != nil || len(inc) != 1 || len(inc[0].Sends) != 1 || inc[0].Sends[0].SeenAt == nil {
		t.Fatalf("the incident's message carries no mark: %+v, %v", inc, err)
	}
	ch, err := e.svc.Channels(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range ch.Channels {
		if c.Type == "email" && (c.LastDelivery == nil || !c.LastDelivery.Seen) {
			t.Errorf("the channel's last delivery is not marked: %+v", c.LastDelivery)
		}
	}
	if back, err := e.svc.MarkSeen(e.ctx(), "an@acme.example", ids, time.Time{}, false); err != nil || len(back) != week {
		t.Fatalf("taken back %d, %v; want %d", len(back), err, week)
	}
}
