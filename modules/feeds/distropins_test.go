package feeds

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// A distribution pull keeps the rows of a CVE a finding pins (Deps.Pins) for the devices' packages, whatever the CVE's age: findings
// judges a package finding by the distribution's word after its CVE grew older than the reporting window, so the pull must not drop
// that word. So does it for an older CVE the old tier keeps for the devices' software: every CVE of the catalogue has its rows (INV-22a).
func TestDistroPullKeepsTheRowsOfAPinnedOldCVE(t *testing.T) {
	t.Parallel()
	const old = "CVE-2020-0003" // debianTierJSON's curl row; published 2020, on no exploited list
	for _, c := range []struct {
		name string
		pins []string
		want int
	}{
		{"the catalogue holds it and no finding pins it", nil, 1},
		{"a finding pins it", []string{old}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e, o := pullEnv(t)
			e.only(debianTrackerFeedID, recentFeedID, epssAllFeedID)
			e.mirror(debianTrackerFeedID, o.url("/tracker.json"))
			o.body("/tracker.json", `"v1"`, debianTierJSON)
			e.loadKEV()
			now := e.clock()
			seedTierData(t, e, now)
			write(t, e.db, func(tx *sql.Tx) error { // the catalogue holds the old CVE (a pin keeps its data)
				_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, modified, nvd_status, nvd_at, updated_at) VALUES (?, ?, ?, 'Analyzed', ?, ?)`,
					old, "2020-03-01T00:00:00.000Z", "2020-03-01T00:00:00.000Z", store.FormatTS(now), store.FormatTS(now))
				return err
			})
			e.svc.Pins = func(context.Context) ([]string, error) { return c.pins, nil }
			e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroDebian: {"sudo": true, "curl": true}}}
			if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
				t.Fatal(err)
			}
			if n := count(t, e.db, `SELECT count(*) FROM feeds_distro_fix WHERE cve = '`+old+`'`); n != c.want {
				t.Fatalf("%d rows of %s, want %d", n, old, c.want)
			}
			if n := count(t, e.db, `SELECT count(*) FROM feeds_distro_fix WHERE cve = 'CVE-2026-0001'`); n != 2 {
				t.Fatalf("%d rows of the tier CVE", n)
			}
			if c.pins == nil {
				return
			}
			// the pins cannot be read: the pull fails and keeps the rows it has, never drops them from under a finding
			e.svc.Pins = func(context.Context) ([]string, error) { return nil, errors.New("the findings cannot be read") }
			o.body("/tracker.json", `"v2"`, debianTierJSON)
			if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err == nil {
				t.Fatal("a pull that could not read the pins succeeded")
			}
			if n := count(t, e.db, `SELECT count(*) FROM feeds_distro_fix WHERE cve = '`+old+`'`); n != 1 {
				t.Fatalf("after a failed read of the pins: %d rows of %s", n, old)
			}
		})
	}
}
