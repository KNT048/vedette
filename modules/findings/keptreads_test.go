package findings

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
)

// byDevice is By device's open findings (the first page, no filter) as a person's request gets them, and whether the answer is a
// kept one while a newer is computed.
func byDevice(t *testing.T, fh *FindingHandlers, q string) (int, bool, error) {
	t.Helper()
	p := oas.FindingsGetFindingsDevicesParams{}
	if q != "" {
		p.Q = oas.NewOptString(q)
	}
	out, err := fh.FindingsGetFindingsDevices(t.Context(), p)
	if err != nil {
		return 0, false, err
	}
	return out.Findings, out.Stale.Or(false), nil
}

func mustByDevice(t *testing.T, fh *FindingHandlers) (int, bool) {
	t.Helper()
	n, stale, err := byDevice(t, fh, "")
	if err != nil {
		t.Fatal(err)
	}
	return n, stale
}

// keptListsEnv is one open finding (on a-1) and handlers that answer the lists from kept answers.
func keptListsEnv(t *testing.T) (*httpEnv, *FindingHandlers) {
	t.Helper()
	e := newHTTPEnv(t)
	e.seed()
	return e, NewFindingHandlers(e.svc, e.inv, e.feeds, nil)
}

// The first start of a box: a list it has not computed yet says the findings are being prepared, with how many lists are ready,
// while the background computes them; then the list answers from its kept answer. Once the first pass ended, a list state nobody
// asked for before is computed on the request.
func TestKeptLists_PreparingThenTheKeptAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, fh := keptListsEnv(t)
		_, _, err := byDevice(t, fh, "")
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Status != 503 || ae.Code != "findings_preparing" || ae.Extra["total"] == nil || ae.Extra["retry_after"] != keptRetry {
			t.Fatalf("the first request of a first start: %v, want 503 findings_preparing with the progress", err)
		}
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("after the first pass: open %d stale %v, want 1 from the kept answer", n, stale)
		}
		if n, stale, err := byDevice(t, fh, "CVE-2022-27593"); err != nil || n != 1 || stale {
			t.Fatalf("a list state never asked for: open %d stale %v %v, want it computed on the request", n, stale, err)
		}
		synctest.Wait()
	})
}

// A change of the findings (a person's action, a match pass) shows at the next request: it waits a little for the new answer the
// background computes at once. When that answer is not ready within keptFreshWait the request gets the kept answer, stale, and the
// next one has the new answer.
func TestKeptLists_AChangeShowsAtTheNextRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("kept answer: open %d stale %v", n, stale)
		}
		ignoreSeeded(e)
		e.svc.changed(t.Context()) // as every committed write of the service does
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("right after the change: open %d stale %v, want the new 0", n, stale)
		}
		synctest.Wait()

		e.inv.mu.Lock()
		e.inv.ignored = nil
		e.inv.mu.Unlock()
		fh.kept.running.Store(true) // a pass that is still busy elsewhere: the new answer is not ready within keptFreshWait
		e.svc.changed(t.Context())
		start := time.Now()
		if n, stale := mustByDevice(t, fh); n != 0 || !stale {
			t.Fatalf("the new answer not ready: open %d stale %v, want the kept 0, stale", n, stale)
		}
		if waited := time.Since(start); waited != keptFreshWait {
			t.Fatalf("the request waited %v, want %v", waited, keptFreshWait)
		}
		fh.kept.running.Store(false)
		fh.kept.wake(t.Context(), true)
		synctest.Wait()
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("after the background pass: open %d stale %v, want 1", n, stale)
		}
		synctest.Wait()
	})
}

// A pull that moved the feeds (FeedsMoved), or a change of a device the lists show (DevicesChanged), has every kept list computed
// again in the background, with no request: the next request finds the new answer current.
func TestKeptLists_APullOrADeviceChangeComputesThemAgainUnasked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		ignoreSeeded(e) // read by the lists, no write of the findings
		fh.FeedsMoved(t.Context())
		synctest.Wait()
		raw, _ := json.Marshal(listArgs{P: Page{Limit: PageDefault}})
		fh.kept.mu.Lock()
		kept := fh.kept.m[keptKey(keptDevices, raw)]
		current := kept != nil && kept.current(e.svc.gen.Load(), fh.kept.outside)
		fh.kept.mu.Unlock()
		if !current {
			t.Fatal("after a pull the kept By device answer was not computed again")
		}
		if n, stale := mustByDevice(t, fh); n != 0 || stale {
			t.Fatalf("after a pull: open %d stale %v, want the new 0", n, stale)
		}

		e.inv.mu.Lock()
		e.inv.ignored = nil // a person stops ignoring the device: inventory's event, no write of the findings
		e.inv.mu.Unlock()
		fh.DevicesChanged(t.Context())
		synctest.Wait()
		fh.kept.mu.Lock()
		current = kept.current(e.svc.gen.Load(), fh.kept.outside)
		fh.kept.mu.Unlock()
		if current {
			t.Fatal("a device's change computed the lists before the changes were quiet")
		}
		<-time.After(overviewQuiet) // no other change came: the pass runs
		synctest.Wait()
		fh.kept.mu.Lock()
		current = kept.current(e.svc.gen.Load(), fh.kept.outside)
		fh.kept.mu.Unlock()
		if !current {
			t.Fatal("after a device's change the kept By device answer was not computed again")
		}
		if n, stale := mustByDevice(t, fh); n != 1 || stale {
			t.Fatalf("after a device's change: open %d stale %v, want the new 1", n, stale)
		}
	})
}

// The kept answers survive a restart (fnd_reads_kept): the first request of a new process gets the kept answer at once, stale, and
// the new one follows. A body written with another shape of the answer is not read; a list state nobody asked for in keptRecent is
// left out of the kept set (a default one stays).
func TestKeptLists_KeptAcrossARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, fh := keptListsEnv(t)
		if _, _, err := byDevice(t, fh, "CVE-2022-27593"); err == nil {
			t.Fatal("a list state of a first start was not prepared")
		}
		synctest.Wait()
		ignoreSeeded(e)
		restarted := NewFindingHandlers(e.svc, e.inv, e.feeds, nil) // nothing kept in memory
		start := time.Now()
		if n, stale := mustByDevice(t, restarted); n != 1 || !stale || time.Since(start) != 0 {
			t.Fatalf("after a restart: open %d stale %v after %v, want the kept 1, stale, at once", n, stale, time.Since(start))
		}
		synctest.Wait()
		if n, stale := mustByDevice(t, restarted); n != 0 || stale {
			t.Fatalf("after the background pass: open %d stale %v, want 0", n, stale)
		}
		e.advance(keptRecent + time.Minute) // nobody asks for the searched list, or for the first page
		restarted.FeedsMoved(t.Context())
		synctest.Wait()
		var keys []string
		rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT key FROM fnd_reads_kept`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		searched, _ := json.Marshal(listArgs{F: ListFilter{Q: "CVE-2022-27593"}, P: Page{Limit: PageDefault}})
		first, _ := json.Marshal(listArgs{P: Page{Limit: PageDefault}})
		has := func(key string) bool {
			for _, k := range keys {
				if k == key {
					return true
				}
			}
			return false
		}
		if has(keptKey(keptDevices, searched)) || !has(keptKey(keptDevices, first)) || len(keys) != len(keptDefaults) {
			t.Fatalf("kept after keptRecent without a request: %v, want the defaults alone", keys)
		}

		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE fnd_reads_kept SET shape = 'another build'`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var ae *apierr.Error
		if _, _, err := byDevice(t, NewFindingHandlers(e.svc, e.inv, e.feeds, nil), ""); !errors.As(err, &ae) || ae.Code != "findings_preparing" {
			t.Fatalf("a kept body of another shape: %v, want the list prepared again", err)
		}
		synctest.Wait()
	})
}

// A finding's view whose finding is gone says so, and leaves the kept set at the next pass.
func TestKeptLists_AViewOfAFindingThatIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, fh := keptListsEnv(t)
		fh.StartKept(t.Context())
		synctest.Wait()
		_, err := fh.FindingsGetFindingsIDView(t.Context(), oas.FindingsGetFindingsIDViewParams{ID: "f-gone"})
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Status != 404 {
			t.Fatalf("the view of no finding: %v, want 404", err)
		}
		raw, _ := json.Marshal("f-gone")
		fh.kept.mu.Lock()
		_, kept := fh.kept.m[keptKey(keptView, raw)]
		fh.kept.mu.Unlock()
		if kept {
			t.Fatal("the view of no finding is kept, to be computed again at every pass")
		}
	})
}
