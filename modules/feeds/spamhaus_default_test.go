package feeds

import (
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// The credit the DROP terms ask for reads "Spamhaus DROP, (c) The Spamhaus Project" with the time of the fetch.
func TestSpamhausDROPCreditNamesTheProjectAndTheFetchTime(t *testing.T) {
	t.Parallel()
	g := IOCSighting{SourceID: dropFeedID, SourceName: "Spamhaus DROP", Builtin: true, FetchedAt: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)}
	if got, want := creditName(g, time.UTC), "Spamhaus DROP, (c) The Spamhaus Project (list fetched 5 Nov 2026, 12:00 UTC)"; got != want {
		t.Errorf("credit = %q, want %q", got, want)
	}
}

// Feed pulls carry the project's address so a source can contact it, and nothing of the box.
func TestUserAgentCarriesTheProjectAddress(t *testing.T) {
	t.Parallel()
	if got, want := (Fetcher{Version: "1.2.3"}).UserAgent(), "Vedette/1.2.3 (+https://github.com/KNT048/vedette)"; got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
}

// Migration 0014 turns Spamhaus DROP on for a box that held it off and never pulled it, and leaves a row that was pulled before.
func TestMigrationTurnsOnASpamhausDROPRowNeverFetched(t *testing.T) {
	t.Parallel()
	body, err := fs.ReadFile(Migrations, "0014_feeds_spamhaus_drop_on.sql")
	if err != nil {
		t.Fatal(err)
	}
	up := strings.TrimPrefix(string(body), "-- +goose Up\n")
	enabled := func(db *store.DB) int {
		return count(t, db, `SELECT enabled FROM feeds_source WHERE id = ?`, dropFeedID)
	}
	run := func(lastFetch any) int {
		_, db := newStore(t)
		write(t, db, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET enabled = 0, last_fetch = ? WHERE id = ?`, lastFetch, dropFeedID)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(t.Context(), up)
			return err
		})
		return enabled(db)
	}
	if got := run(nil); got != 1 {
		t.Errorf("never fetched, off: enabled = %d, want 1", got)
	}
	if got := run(store.FormatTS(epoch0)); got != 0 {
		t.Errorf("fetched before, off: enabled = %d, want 0", got)
	}
}
