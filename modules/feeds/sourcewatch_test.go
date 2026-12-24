package feeds

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// Every built-in vulnerability source is watched, or named here with why its silence is not told. A new source must be put in one.
func TestSourceWatch_EveryVulnerabilitySourceIsDecided(t *testing.T) {
	t.Parallel()
	const urgency = "changes urgency or context, never whether a device is affected"
	const claim = "an exploitation claim: it raises urgency; the exploited lists are watched"
	notWatched := map[string]string{
		kevFeedID: "has its own alert (kevwatch.go)", epssAllFeedID: urgency, fixHistoryFeedID: urgency, cnaFeedID: urgency,
		eolFeedID: urgency, "nuclei-templates": urgency, metasploitFeedID: urgency, exploitDBFeedID: urgency, pocGitHubFeedID: urgency,
		msrcFeedID: claim, ciscoFeedID: claim, fortinetFeedID: claim, chromeFeedID: claim, androidFeedID: claim, rapid7FeedID: claim, gtiFeedID: claim,
	}
	for _, b := range BuiltinSources() {
		if b.Kind != KindVulnerabilities {
			continue
		}
		if _, not := notWatched[b.ID]; not == watchedSource(b.ID) {
			t.Errorf("%s: watched %v, named as not watched %v", b.ID, watchedSource(b.ID), not)
		}
	}
}

// watch is the env's watch of the sources at a moment d after the clock.
func (e *env) watch(d time.Duration) {
	e.t.Helper()
	e.setNow(e.clock().Add(d))
	if err := e.svc.watchSources(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

// pulled records feed id's last pull at the clock: good, or failed with the failures in a row.
func (e *env) pulled(id string, failures int) {
	e.t.Helper()
	now := e.clock().Format("2006-01-02T15:04:05.000Z")
	write(e.t, e.db, func(tx *sql.Tx) error {
		q := `UPDATE feeds_source SET status = 'ok', error = NULL, failures = 0, last_fetch = ?1, last_success = ?1 WHERE id = ?2`
		args := []any{now, id}
		if failures > 0 {
			q = `UPDATE feeds_source SET status = 'error', error = 'Could not reach example.invalid.', failures = ?3, last_fetch = ?1 WHERE id = ?2`
			args = append(args, failures)
		}
		_, err := tx.ExecContext(e.t.Context(), q, args...)
		return err
	})
}

// One notice names every source in trouble with its error, once; a source that joins within a day adds none; one "up to date again"
// follows when all have pulled.
func TestSourceWatch_OneNoticeAndOneRecovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(cveOrgFeedID, recentFeedID, winRelFeedID, epssAllFeedID)
	a := &alerts{}
	e.svc.Alert = a.send
	for _, id := range []string{cveOrgFeedID, recentFeedID, winRelFeedID, epssAllFeedID} {
		e.pulled(id, 0)
	}
	e.watch(0)
	e.setNow(e.clock().Add(47 * time.Hour))
	e.pulled(cveOrgFeedID, sourceFailures)
	e.pulled(epssAllFeedID, sourceFailures) // not watched
	e.pulled(recentFeedID, sourceFailures-1)
	e.watch(0)
	if len(a.list()) != 0 {
		t.Fatalf("before 48 h: %v", a.list())
	}
	e.watch(2 * time.Hour)
	if len(a.list()) != 1 || a.crit[0] || !strings.Contains(a.text[0], "CVE records") || !strings.Contains(a.text[0], "Could not reach example.invalid") ||
		strings.Contains(a.text[0], "EPSS") {
		t.Fatalf("notice %v %v", a.list(), a.text)
	}
	e.pulled(recentFeedID, sourceFailures) // joins: no second notice within a day
	e.watch(time.Hour)
	if len(a.list()) != 1 {
		t.Fatalf("a source joining: %v", a.list())
	}
	e.watch(sourceRepeat)
	if len(a.list()) != 2 || !strings.Contains(a.text[1], "NVD, CVEs of the last 12 months") || !strings.Contains(a.text[1], "CVE records") {
		t.Fatalf("after a day: %v %v", a.list(), a.text)
	}
	e.setNow(e.clock().Add(time.Hour))
	e.pulled(cveOrgFeedID, 0)
	e.watch(0)
	if len(a.list()) != 2 {
		t.Fatalf("one of two back: %v", a.list())
	}
	e.pulled(recentFeedID, 0)
	e.pulled(winRelFeedID, 0)
	e.watch(time.Minute)
	e.watch(time.Hour)
	if len(a.list()) != 3 || !strings.HasSuffix(a.list()[2], "The vulnerability data is up to date again") || !strings.Contains(a.text[2], "CVE records") {
		t.Fatalf("recovery: %v %v", a.list(), a.text)
	}
}

// A source that records no failure (a pull killed half-way) is told after five days, once the box has run long enough; a box just
// started is quiet. Nothing is recorded while notify is off, and a source turned off or a clock stepped back raises nothing.
func TestSourceWatch_SilentSourceOffAndClock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(cveOrgFeedID)
	a := &alerts{off: true}
	e.svc.Alert = a.send
	e.watch(0) // never loaded: waited for from here
	e.svc.started = e.clock().Add(DistroFreshAge)
	e.watch(DistroFreshAge + time.Hour)
	a.off = false
	if len(a.list()) != 0 {
		t.Fatalf("the box has just started: %v", a.list())
	}
	a.off = true
	e.watch(sourceSettle) // notify off: nothing is recorded as sent
	a.off = false
	e.watch(time.Minute)
	if len(a.list()) != 1 || !strings.Contains(a.text[0], "never loaded; no error recorded") {
		t.Fatalf("silent source: %v %v", a.list(), a.text)
	}
	e.only() // turned off: the notice closes with nothing to say
	e.watch(time.Minute)
	e.only(cveOrgFeedID) // on again: counted from now
	e.watch(time.Minute)
	e.watch(time.Hour)
	if len(a.list()) != 1 {
		t.Fatalf("turned off and on: %v", a.list())
	}
	e.watch(-30 * 24 * time.Hour) // the clock stepped back
	e.watch(time.Minute)
	if len(a.list()) != 1 {
		t.Fatalf("a clock stepped back: %v", a.list())
	}
}

// A source an admin has pulled once a week is not in trouble before its turn.
func TestSourceWatch_AWeeklySourceBeforeItsTurn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(cveOrgFeedID)
	e.every(cveOrgFeedID, 168)
	a := &alerts{}
	e.svc.Alert = a.send
	e.svc.started = e.clock().Add(-24 * time.Hour)
	e.pulled(cveOrgFeedID, 0)
	e.watch(0)
	e.watch(7*24*time.Hour + time.Hour)
	if len(a.list()) != 0 {
		t.Fatalf("its turn has just come: %v %v", a.list(), a.text)
	}
	e.watch(24 * time.Hour)
	if len(a.list()) != 1 {
		t.Fatalf("a day past its turn: %v", a.list())
	}
}

// A distribution no device runs is not needed, and its silence is not told.
func TestSourceWatch_ADistributionNoDeviceRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.only(alpineOSVFeedID, redhatOSVFeedID)
	a := &alerts{}
	e.svc.Alert = a.send
	e.svc.started = e.clock().Add(-24 * time.Hour)
	e.watch(0)
	e.watch(DistroFreshAge + time.Hour)
	if len(a.list()) != 0 {
		t.Fatalf("%v %v", a.list(), a.text)
	}
}
