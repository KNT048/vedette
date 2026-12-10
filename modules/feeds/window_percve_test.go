package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
)

// outsideByKeptSet is OutsideWindow as it read before it read each CVE on its own: the asked catalogue CVEs published before the
// window that the whole kept set (keptSQL) does not hold. The reference the per-CVE reading must answer alike.
func outsideByKeptSet(ctx context.Context, s *Store, cves []string, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	w, err := s.Window(ctx, now)
	if err != nil || w.EveryAge {
		return out, err
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, err
	}
	return stringSet(ctx, s.db.Reader(), `SELECT c.cve FROM feeds_cve c WHERE c.cve IN (SELECT value FROM json_each(?))
AND c.published IS NOT NULL AND c.published < ? AND c.cve NOT IN (`+w.keptSQL()+`)`, string(ids), store.FormatTS(w.Cutoff))
}

// keptByKeptSet is Kept as it read before it read each CVE on its own: the asked CVEs the whole kept set (keptSQL) holds.
func keptByKeptSet(ctx context.Context, s *Store, cves []string, now time.Time) (map[string]bool, error) {
	if len(cves) == 0 {
		return map[string]bool{}, nil
	}
	w, err := s.Window(ctx, now)
	if err != nil {
		return nil, err
	}
	ids, err := json.Marshal(cves)
	if err != nil {
		return nil, err
	}
	return stringSet(ctx, s.db.Reader(), `SELECT value FROM json_each(?) WHERE value IN (`+w.keptSQL()+`)`, string(ids))
}

// sameWindowReading fails unless OutsideWindow and Kept answer for cves at now as the whole kept set does, and returns the outside set.
func sameWindowReading(t *testing.T, s *Store, cves []string, now time.Time, label string) map[string]bool {
	t.Helper()
	got, err := s.OutsideWindow(t.Context(), cves, now)
	if err != nil {
		t.Fatal(err)
	}
	want, err := outsideByKeptSet(t.Context(), s, cves, now)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s: outside %d CVEs, the whole kept set says %d; only per CVE %v, only by the kept set %v", label, len(got), len(want),
			setMinus(got, want), setMinus(want, got))
	}
	kept, err := s.Kept(t.Context(), cves, now)
	if err != nil {
		t.Fatal(err)
	}
	keptWant, err := keptByKeptSet(t.Context(), s, cves, now)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(kept, keptWant) {
		t.Errorf("%s: kept %d CVEs, the whole kept set says %d; only per CVE %v, only by the kept set %v", label, len(kept), len(keptWant),
			setMinus(kept, keptWant), setMinus(keptWant, kept))
	}
	return got
}

func setMinus(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	if len(out) > 10 {
		out = append(out[:10], fmt.Sprintf("and %d more", len(out)-10))
	}
	return out
}

// The window read per CVE (OutsideWindow, Kept) answers exactly as the whole kept set does, for every way a CVE is kept or not: each
// signal kind of each class of source (dated, undated held since before the window or not, held since before only through a row that
// does not qualify, a source first stored exactly at the window's start), every date of a row around the window's start, qualifying
// or not, an alert here inside the window or not, an exploited-list entry, a CVE with several rows, a CVE published at, before or after
// the window's start or without a date, a CVE the catalogue does not hold, a name that is no CVE; at several times and with every age
// reported or not.
func TestWindow_PerCVEReadingAnswersAsTheWholeKeptSet(t *testing.T) {
	t.Parallel()
	s, db := newStore(t)
	now := epoch0
	cut := now.AddDate(0, 0, -windowDays)
	before, at, after := cut.Add(-time.Millisecond), cut, cut.Add(time.Millisecond)
	old, recent := now.AddDate(-5, 0, 0), now.AddDate(0, -2, 0)
	type sig struct {
		kind, source        string
		first, stored, last time.Time
		qualifies           bool
	}
	type entry struct {
		published   *time.Time // nil: no date
		inCatalogue bool
		listed      bool // an exploited-list entry
		sigs        []sig
	}
	fixtures := map[string]entry{}
	pub := func(d time.Time) *time.Time { return &d }

	// One CVE per row shape, published long before the window, so the rows alone decide. The stored days a source has set whether the
	// box has held it since before the window: Metasploit yes, the templates first stored exactly at the window's start (not before
	// it), scan-index first stored inside it, edge-index held since before only through a row that does not qualify (added below).
	stored := map[string][]time.Time{
		exploitDBFeedID:    {old, before, at, after},
		pocGitHubFeedID:    {old, before, at, after},
		metasploitFeedID:   {before, at, after, recent},
		nucleiFeedID:       {at, after, recent},
		"scan-index":       {after, recent},
		"edge-index":       {at, after},
		msrcFeedID:         {old, at, after},
		attackedHereSource: {at, after},
	}
	dates := []time.Time{old, before, at, after, recent}
	n := 0
	for _, kind := range []string{SignalExploited, SignalAttackedHere, SignalPublicExploit, "ids_rule"} {
		for _, source := range slices.Sorted(maps.Keys(stored)) {
			for _, q := range []bool{true, false} {
				for _, first := range dates {
					for _, st := range stored[source] {
						for _, last := range dates {
							n++
							fixtures[fmt.Sprintf("CVE-2019-%05d", n)] = entry{published: pub(old), inCatalogue: true,
								sigs: []sig{{kind, source, first, st, last, q}}}
						}
					}
				}
			}
		}
	}
	fixtures["CVE-2018-10001"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{{"ids_rule", "edge-index", old, old, old, false}}}
	// several rows of one CVE
	fixtures["CVE-2018-10002"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{ // an unwatched source beside a watched one
		{SignalPublicExploit, nucleiFeedID, after, after, after, true}, {SignalPublicExploit, metasploitFeedID, after, after, after, true}}}
	fixtures["CVE-2018-10003"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{ // two unwatched sources
		{SignalPublicExploit, nucleiFeedID, after, after, after, true}, {SignalPublicExploit, "scan-index", after, after, after, true}}}
	fixtures["CVE-2018-10004"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{ // an old exploit beside a new one
		{SignalPublicExploit, exploitDBFeedID, old, old, old, true}, {SignalPublicExploit, pocGitHubFeedID, after, after, after, true}}}
	fixtures["CVE-2018-10005"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{ // stored before the window, beside an unwatched one
		{SignalPublicExploit, metasploitFeedID, before, before, before, true}, {SignalPublicExploit, nucleiFeedID, after, after, after, true}}}
	fixtures["CVE-2018-10006"] = entry{published: pub(old), inCatalogue: true, sigs: []sig{ // a watched one that does not qualify
		{SignalPublicExploit, metasploitFeedID, after, after, after, false}, {SignalPublicExploit, nucleiFeedID, after, after, after, true}}}
	// the publication day, with nothing that keeps the CVE
	for i, p := range []*time.Time{pub(old), pub(before), pub(at), pub(after), pub(recent), nil} {
		fixtures[fmt.Sprintf("CVE-2018-2000%d", i)] = entry{published: p, inCatalogue: true}
	}
	// exploited-list entries: alone, without a date, beside a row that does not keep
	fixtures["CVE-2018-30001"] = entry{published: pub(old), inCatalogue: true, listed: true}
	fixtures["CVE-2018-30002"] = entry{inCatalogue: true, listed: true}
	fixtures["CVE-2018-30003"] = entry{published: pub(old), inCatalogue: true, listed: true,
		sigs: []sig{{SignalPublicExploit, nucleiFeedID, after, after, after, true}}}
	// CVEs the catalogue does not hold: kept by a signal or not
	fixtures["CVE-2018-40001"] = entry{sigs: []sig{{SignalExploited, msrcFeedID, old, old, old, true}}}
	fixtures["CVE-2018-40002"] = entry{sigs: []sig{{SignalPublicExploit, exploitDBFeedID, old, old, old, true}}}
	fixtures["CVE-2018-40003"] = entry{sigs: []sig{{SignalPublicExploit, metasploitFeedID, after, after, after, true}}}

	ts := store.FormatTS
	write(t, db, func(tx *sql.Tx) error {
		for _, cve := range slices.Sorted(maps.Keys(fixtures)) {
			e := fixtures[cve]
			if e.inCatalogue {
				var p any
				if e.published != nil {
					p = ts(*e.published)
				}
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, updated_at) VALUES (?, ?, ?)`, cve, p, ts(now)); err != nil {
					return err
				}
			}
			if e.listed {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_kev (cve, list, source_id, vendor, product, name, date_added, updated_at)
VALUES (?, 'cisa', 'cisa-kev', 'Acme', 'Box', 'x', '2020-01-01', ?)`, cve, ts(now)); err != nil {
					return err
				}
			}
			for _, g := range e.sigs {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies, url)
VALUES (?, ?, ?, ?, ?, ?, ?, '')`, cve, g.kind, g.source, ts(g.first), ts(g.stored), ts(g.last), boolInt(g.qualifies)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	ids := slices.Sorted(maps.Keys(fixtures))
	ids = append(ids, "CVE-2018-99999", "CVE-2018-20000", "CVE-2018-30001", "not-a-cve") // named nowhere, asked twice (outside, kept), no CVE at all

	got := sameWindowReading(t, s, ids, now, "now")
	if len(got) == 0 || len(got) == len(fixtures) {
		t.Fatalf("outside %d of %d: the fixtures read nothing apart", len(got), len(fixtures))
	}
	for cve, want := range map[string]bool{
		"CVE-2018-10002": false, "CVE-2018-10003": true, "CVE-2018-10004": false, "CVE-2018-10005": true, "CVE-2018-10006": true,
		"CVE-2018-20000": true, "CVE-2018-20001": true, "CVE-2018-20002": false, "CVE-2018-20003": false, "CVE-2018-20005": false,
		"CVE-2018-30001": false, "CVE-2018-30003": false, "CVE-2018-40003": false,
	} {
		if got[cve] != want {
			t.Errorf("%s outside: %v, want %v", cve, got[cve], want)
		}
	}
	// other times move the window's start across every date above
	times := []time.Time{now.Add(-time.Millisecond), now.Add(time.Millisecond), now.AddDate(0, -2, 0), now.AddDate(1, 0, 1), now.AddDate(6, 0, 0), now.AddDate(-1, 0, 0)}
	for _, when := range times {
		sameWindowReading(t, s, ids, when, ts(when))
	}
	sameWindowReading(t, s, ids[:1], now, "one CVE")
	sameWindowReading(t, s, nil, now, "none")

	write(t, db, func(tx *sql.Tx) error { return saveWindow(t.Context(), tx, true, "admin@example.test", now) })
	for _, when := range append(times, now) {
		if got := sameWindowReading(t, s, ids, when, "every age "+ts(when)); len(got) != 0 {
			t.Fatalf("every age: outside %v", got)
		}
	}
	write(t, db, func(tx *sql.Tx) error { return saveWindow(t.Context(), tx, false, "admin@example.test", now) })
	if got := sameWindowReading(t, s, ids, now, "every age off again"); len(got) == 0 {
		t.Fatal("every age off again: nothing outside")
	}
}
