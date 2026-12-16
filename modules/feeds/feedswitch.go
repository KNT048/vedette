package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

// switchAfter is what must happen once the transaction that switched a feed has committed.
type switchAfter struct {
	id      string
	enabled bool
	// distro is set when a distribution feed was turned on or off; rematch holds the CVEs it decides.
	distro  bool
	rematch []string
	// pull is set when the feed is on and has something new to fetch (turned on, or a new key): it is pulled at its lane's next turn,
	// not at its schedule or the lane's next 5-minute check. A new address waits for the feed's schedule as before.
	pull bool
}

// applySwitch writes a built-in or custom feed's enabled flag and address inside tx (the settings row, the first-pull baseline of
// the EPSS list, the licence rule that wipes a key-based feed that is off) and returns what is left to do after the commit. The
// handler and the tests that set up many feeds at once both use it, so they leave the same state.
func (s *Service) applySwitch(ctx context.Context, tx *sql.Tx, cur sourceRow, enabled bool, url string) (switchAfter, error) {
	after := switchAfter{id: cur.ID, enabled: enabled, pull: enabled && !cur.Enabled}
	if err := updateSettings(ctx, tx, cur.ID, enabled, url, url != cur.URL); err != nil {
		return after, err
	}
	if cur.ID == epssAllFeedID && (url != cur.URL || enabled && !cur.Enabled) { // review r2 #4: a new start takes the next file as it is
		if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_epss_baseline`); err != nil {
			return after, fmt.Errorf("feeds: reset epss baseline: %w", err)
		}
	}
	if !enabled && isBYOK(cur.ID) {
		if err := purgeLoaded(ctx, tx, cur.ID); err != nil { // the data of a BYOK feed is the customer's licence: off means gone
			return after, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_fetch = NULL, last_success = NULL, records = NULL, status = 'never', error = NULL, etag = NULL, last_modified = NULL WHERE id = ?`, cur.ID); err != nil {
			return after, fmt.Errorf("feeds: reset BYOK feed: %w", err)
		}
	}
	if enabled != cur.Enabled && distroFeeds[cur.ID] {
		after.distro = true
		var err error
		if after.rematch, err = distroCVEs(ctx, tx, cur.ID); err != nil {
			return after, err
		}
	}
	return after, nil
}

// afterSwitch does what a committed switch leaves: an NVD run that will not go on is dropped, a download of the whole CVE list that
// will not go on leaves no file behind, findings follow a distribution feed's switch (off goes back to NVD's ranges, on uses the
// rows again; the rows of the other CVEs, the catalogue's last 12 months, decide in findings' match pass), and a feed with something
// new to fetch is asked for and its lane woken (a VulnCheck key saved during setup is pulled in seconds, not minutes later).
func (s *Service) afterSwitch(ctx context.Context, a switchAfter) {
	if a.pull {
		s.request(a.id, false)
		if s.Wake != nil {
			job := JobPull
			if isHeavy(a.id) {
				job = JobPullHeavy
			}
			s.Wake(job)
		}
	}
	if a.id == nvdFeedID && !a.enabled {
		s.dropNVDRun()
	}
	if a.id == cveOrgFeedID && !a.enabled {
		if err := os.RemoveAll(s.recordWorkDir()); err != nil {
			s.Log.WarnContext(ctx, "removing the CVE records work folder failed", "error", err)
		}
	}
	if a.distro {
		s.publish(ctx, EventRangesUpdated, RangesUpdatedEvent{CVEs: a.rematch, Catalogue: true})
	}
}
