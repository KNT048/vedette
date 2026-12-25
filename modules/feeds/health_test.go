package feeds

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
)

// healthSQL writes a row a health check reads.
func healthSQL(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	if err := db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// healthFound runs the named check and returns "code object" of each problem that is known.
func healthFound(t *testing.T, checks []health.Check, name string) []string {
	t.Helper()
	for _, c := range checks {
		if c.Name != name {
			continue
		}
		got, known, err := c.Run(t.Context())
		if err != nil || !known {
			t.Fatalf("%s: known %v, %v", name, known, err)
		}
		out := []string{}
		for _, p := range got {
			if !p.Unknown {
				out = append(out, strings.TrimSpace(string(p.Code)+" "+p.ObjectID))
			}
		}
		return out
	}
	t.Fatalf("no check %s", name)
	return nil
}

// healthIs fails unless the named check finds exactly want.
func healthIs(t *testing.T, checks []health.Check, name string, want ...string) {
	t.Helper()
	got := healthFound(t, checks, name)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: %q, want %q", name, got, want)
	}
}

func TestHealthSources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	db, checks := e.db, e.svc.HealthChecks()
	healthSQL(t, db, `UPDATE feeds_source SET created_at = ?`, store.FormatTS(envStart.Add(-72*time.Hour)))
	healthIs(t, checks, "feeds/sources") // nothing pulled yet
	fail := func(id string, failures int, lastSuccess time.Time, msg string) {
		healthSQL(t, db, `UPDATE feeds_source SET enabled = 1, status = 'error', failures = ?, last_success = ?, last_fetch = ?, error = ? WHERE id = ?`,
			failures, store.FormatTS(lastSuccess), store.FormatTS(envStart), msg, id)
	}
	old := envStart.Add(-30 * time.Hour)
	fail("nvd-kev", 2, old, "The source answered HTTP 500.")                    // two failures
	fail("ipsum", 9, envStart.Add(-time.Hour), "The source answered HTTP 500.") // pulled an hour ago
	fail(kevFeedID, 9, old, "The source answered HTTP 500.")                    // the CISA list has its own rule
	healthIs(t, checks, "feeds/sources")
	fail("nvd-kev", 3, old, "The source answered HTTP 500.")
	healthIs(t, checks, "feeds/sources", "feed.failing nvd-kev")

	// a refused key counts at the second refusal; without a key it is only a failing source
	fail("ipsum", 2, old, "The source answered HTTP 403.")
	healthIs(t, checks, "feeds/sources", "feed.failing nvd-kev")
	healthSQL(t, db, `INSERT INTO core_secret (id, purpose, nonce, ciphertext, key_version, created_at) VALUES ('sec-1', 'feed', zeroblob(12), zeroblob(16), 1, ?)`, store.FormatTS(envStart))
	healthSQL(t, db, `UPDATE feeds_source SET auth_type = 'bearer', secret_id = 'sec-1' WHERE id = 'ipsum'`)
	healthIs(t, checks, "feeds/sources", "feed.failing nvd-kev", "feed.key_refused ipsum")

	// the stale CISA list is the watch's judgement, kept without a sender
	row, err := e.svc.st.source(t.Context(), kevFeedID)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{0, 12 * time.Hour} {
		e.svc.Clock = func() time.Time { return envStart.Add(at) }
		if err := e.svc.watchKEV(t.Context(), &row); err != nil {
			t.Fatal(err)
		}
	}
	e.svc.Clock = e.clock
	healthIs(t, checks, "feeds/sources", "feed.failing nvd-kev", "feed.key_refused ipsum", "threatdata.stale "+kevFeedID)
}

func TestHealthInternet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	db, checks := e.db, e.svc.HealthChecks()
	fail := func(id string, failures int, msg string) {
		healthSQL(t, db, `UPDATE feeds_source SET enabled = 1, status = 'error', failures = ?, last_success = NULL, last_fetch = ?, error = ? WHERE id = ?`,
			failures, store.FormatTS(envStart), msg, id)
	}
	healthIs(t, checks, "feeds/internet")
	fail(kevFeedID, 2, "Could not reach www.cisa.gov.")
	healthIs(t, checks, "feeds/internet") // one site
	fail("nvd-kev", 1, "The source answered HTTP 500.")
	healthIs(t, checks, "feeds/internet") // it answered
	fail("nvd-kev", 1, "Could not resolve nvd.example. Check the address.")
	healthIs(t, checks, "feeds/internet", "internet.down")
	healthSQL(t, db, `UPDATE feeds_source SET enabled = 1, status = 'ok', last_success = ? WHERE id = 'ipsum'`, store.FormatTS(envStart.Add(time.Minute)))
	healthIs(t, checks, "feeds/internet") // something came through since
	// No pull for a while, as after the box was off: the connection is not known to be back.
	healthSQL(t, db, `UPDATE feeds_source SET status = 'error', last_success = NULL WHERE id = 'ipsum'`)
	healthSQL(t, db, `UPDATE feeds_source SET last_fetch = ? WHERE status = 'error' AND last_fetch IS NOT NULL`, store.FormatTS(envStart.Add(-48*time.Hour)))
	got, _, err := func() ([]health.Problem, bool, error) {
		for _, c := range checks {
			if c.Name == "feeds/internet" {
				return c.Run(t.Context())
			}
		}
		return nil, false, errors.New("no check")
	}()
	if err != nil || len(got) != 1 || !got[0].Unknown {
		t.Fatalf("old failures: %+v, %v", got, err)
	}
}

// A source its watch found silent is failing even when its pulls record no failure (killed or paused half way), until it has
// pulled again.
func TestHealthSourceTheWatchFoundSilent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	checks := e.svc.HealthChecks()
	healthSQL(t, e.db, `UPDATE feeds_source SET enabled = 1, status = 'ok', failures = 0, last_success = ? WHERE id = 'nvd-kev'`, store.FormatTS(envStart.Add(-200*time.Hour)))
	healthSQL(t, e.db, `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system')`, sourceWatchKey,
		`{"named":{"nvd-kev":"`+envStart.Add(-time.Hour).Format(time.RFC3339)+`"},"alerted":"`+envStart.Add(-time.Hour).Format(time.RFC3339)+`"}`, store.FormatTS(envStart))
	healthIs(t, checks, "feeds/sources", "feed.failing nvd-kev")
	healthSQL(t, e.db, `UPDATE feeds_source SET last_success = ? WHERE id = 'nvd-kev'`, store.FormatTS(envStart))
	healthIs(t, checks, "feeds/sources")
}
