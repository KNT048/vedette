package findings

import (
	"database/sql"
	"testing"
	"testing/synctest"
	"time"
)

// openOnHome is Home's open count and whether the answer is a kept one while a newer is computed.
func openOnHome(t *testing.T, fh *FindingHandlers) (int, bool) {
	t.Helper()
	o, err := fh.Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return o.Open.Findings, o.Stale
}

// After a change of the findings Home answers at once with the kept answer, saying a newer one is being computed; the background
// computes it once the writes are quiet, and the next request has it. A person's request never waits for the computation.
func TestOverview_TheKeptAnswerAtOnceANewOneInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		if n, stale := openOnHome(t, e.fh); n != 1 || stale {
			t.Fatalf("first answer: open %d stale %v, want 1 and computed now", n, stale)
		}
		e.inv.mu.Lock()
		e.inv.ignored = map[string]bool{"a-1": true}
		e.inv.mu.Unlock()
		e.svc.changed(t.Context()) // as every committed write of the service does
		if n, stale := openOnHome(t, e.fh); n != 1 || !stale {
			t.Fatalf("right after the change: open %d stale %v, want the kept 1, stale", n, stale)
		}
		<-time.After(overviewQuiet / 2) // writes keep coming: the background waits for them to stop
		e.svc.changed(t.Context())
		<-time.After(overviewQuiet / 2)
		synctest.Wait()
		if n, stale := openOnHome(t, e.fh); n != 1 || !stale {
			t.Fatalf("while writes come: open %d stale %v, want the kept answer", n, stale)
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n, stale := openOnHome(t, e.fh); n != 0 || stale {
			t.Fatalf("once the writes are quiet: open %d stale %v, want the new 0", n, stale)
		}
		e.advance(overviewTTL) // other modules' counts: a minute later the kept answer is renewed the same way
		if _, stale := openOnHome(t, e.fh); !stale {
			t.Fatal("after overviewTTL the answer is not marked stale")
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if _, stale := openOnHome(t, e.fh); stale {
			t.Fatal("the answer was not renewed after overviewTTL")
		}
	})
}

// The last answer survives a restart (fnd_overview_kept): the first request of a new process gets it at once, stale, and the new one
// follows; a body written with another shape of the answer is not read, the first answer is then computed on the request.
func TestOverview_KeptAcrossARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHTTPEnv(t)
		e.seed()
		if n, _ := openOnHome(t, e.fh); n != 1 {
			t.Fatalf("first answer: open %d", n)
		}
		e.inv.mu.Lock()
		e.inv.ignored = map[string]bool{"a-1": true}
		e.inv.mu.Unlock()
		restarted := NewFindingHandlers(e.svc, e.inv, e.feeds, nil) // nothing kept in memory
		if n, stale := openOnHome(t, restarted); n != 1 || !stale {
			t.Fatalf("after a restart: open %d stale %v, want the kept 1, stale", n, stale)
		}
		<-time.After(overviewQuiet)
		synctest.Wait()
		if n, stale := openOnHome(t, restarted); n != 0 || stale {
			t.Fatalf("after the background computation: open %d stale %v, want 0", n, stale)
		}
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_overview_kept SET shape = 'another build', body = json_set(body, '$.open.findings', 7)`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n, stale := openOnHome(t, NewFindingHandlers(e.svc, e.inv, e.feeds, nil)); n != 0 || stale {
			t.Fatalf("a kept body of another shape: open %d stale %v, want 0 computed now", n, stale)
		}
	})
}
