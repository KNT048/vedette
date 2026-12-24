package feeds

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// A distribution pull keeps the rows of every CVE for the devices' packages, whether the catalogue holds the CVE or not, so one that
// enters the catalogue later already has the distribution's word. Until then no reader of the reach returns it, and the Feeds page
// does not count it.
func TestDistroPullKeepsTheRowsOfEveryCVE(t *testing.T) {
	t.Parallel()
	const old = "CVE-2020-0003" // debianTierJSON's curl row; published 2020, on no exploited list
	e, o := pullEnv(t)
	e.only(debianTrackerFeedID)
	e.mirror(debianTrackerFeedID, o.url("/tracker.json"))
	o.body("/tracker.json", `"v1"`, debianTierJSON)
	e.loadKEV()
	e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroDebian: {"curl": true}}}
	if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.db, `SELECT count(*) FROM feeds_distro_fix WHERE cve = '`+old+`'`); n != 1 {
		t.Fatalf("%d rows of a CVE the catalogue lacks", n)
	}
	reach := func() []string {
		t.Helper()
		got, err := e.svc.st.DistroCVEs(t.Context(), []DistroPackage{{Distro: DistroDebian, Package: "curl"}})
		if err != nil {
			t.Fatal(err)
		}
		of, err := e.svc.st.DistroCVEsOf(t.Context(), []DistroPackage{{Distro: DistroDebian, Package: "curl"}}, []string{old})
		if err != nil || len(of) != 0 && !slices.Contains(got, old) {
			t.Fatal(of, err)
		}
		return got
	}
	if got := reach(); slices.Contains(got, old) {
		t.Fatalf("reaches a CVE the catalogue lacks: %v", got)
	}
	before := e.svc.heldNow(t.Context(), debianTrackerFeedID)
	now := e.clock()
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET rev = rev + 1 WHERE id = ?`, recentFeedID); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, modified, nvd_status, nvd_at, updated_at) VALUES (?, ?, ?, 'Analyzed', ?, ?)`,
			old, "2020-03-01T00:00:00.000Z", "2020-03-01T00:00:00.000Z", store.FormatTS(now), store.FormatTS(now))
		return err
	})
	if got := reach(); !slices.Contains(got, old) {
		t.Fatalf("the catalogue holds it now: %v", got)
	}
	if after := e.svc.heldNow(t.Context(), debianTrackerFeedID); after == before {
		t.Fatalf("the page counted a CVE the catalogue lacked: %q then %q", before, after)
	}
}

// A list stored by a release that kept the catalogue's CVEs alone (with no opening mark, or no list at all) is not a complete one: the
// next check reads the whole file once, with no validators and without the 6-hour floor, and never again for it. A file that did not
// change (304) keeps the rows and the list.
func TestDistroPullReadsAnOlderReleasesRowsAgainOnce(t *testing.T) {
	t.Parallel()
	for name, stored := range map[string]any{"a list with no mark": `["curl"]`, "no list": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, o := pullEnv(t)
			e.only(debianTrackerFeedID)
			e.mirror(debianTrackerFeedID, o.url("/tracker.json"))
			o.body("/tracker.json", `"v1"`, debianTierJSON)
			e.loadKEV()
			e.svc.Inventory = &distroInv{got: map[string]map[string]bool{DistroDebian: {"curl": true}}}
			if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil {
				t.Fatal(err)
			}
			write(t, e.db, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET distro_packages = ? WHERE id = ?`, stored, debianTrackerFeedID)
				return err
			})
			if !e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
				t.Fatal("an older release's rows are not read again")
			}
			if err := e.runPull(t.Context()); err != nil || o.count("/tracker.json") != 2 {
				t.Fatalf("the next check: %v, %d requests", err, o.count("/tracker.json"))
			}
			if hits := o.all(); hits[len(hits)-1].header.Get("If-None-Match") != "" {
				t.Fatal("a conditional pull would keep the older rows")
			}
			rows := rowsOf(t, e.db, "feeds_distro_fix")
			if e.svc.distroBehind(t.Context(), e.feed(debianTrackerFeedID)) {
				t.Fatal("read again twice")
			}
			if err := e.svc.Fetch(t.Context(), debianTrackerFeedID); err != nil || rowsOf(t, e.db, "feeds_distro_fix") != rows {
				t.Fatalf("after a 304: %v", err)
			}
			if hits := o.all(); hits[len(hits)-1].header.Get("If-None-Match") != `"v1"` {
				t.Fatal("the pull after the re-read is not conditional")
			}
			if kept, _ := e.svc.st.distroKept(t.Context(), debianTrackerFeedID); !slices.Equal(kept, []string{"*", "curl"}) {
				t.Fatalf("kept %v", kept)
			}
		})
	}
}
