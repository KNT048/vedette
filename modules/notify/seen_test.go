package notify_test

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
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
	}{{nil, time.Time{}, true}, {[]string{"s-1"}, since, true}, {nil, since, false}, {make([]string, 501), time.Time{}, true}} {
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
