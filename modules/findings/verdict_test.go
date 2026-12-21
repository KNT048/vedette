package findings

import (
	"context"
	"database/sql"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/lifecycle"
)

// checkVerdicts compares the stored pair states with the counts of the last pass: for every device the pass counted, every pair the
// data relates has a state (unansweredPairs, counted apart from the way the pass builds the states), every undecided one with a cause
// of a closed list (storedCauseKnown), and the sums over its stored rows are its decided, possible, no-fix, closing-gate and
// outside-the-window counts; and once the service ran a pass, no device it does not count has rows. So the table and the coverage
// cannot drift apart. A device a merge or a delete removed since (lifecycle.go: its rows and its check row go at once, its counts at
// the next pass) is left out: a counted device with neither rows nor a check row.
func checkVerdicts(t testing.TB, svc *Service) {
	t.Helper()
	ctx := context.Background() // also run when the test ends, after its context is cancelled
	svc.covers.mu.Lock()
	counts, ran := maps.Clone(svc.covers.m), svc.covers.last != nil
	svc.covers.mu.Unlock()
	rows, err := svc.cfg.DB.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id FROM fnd_verdict ORDER BY asset_id`)
	if err != nil {
		t.Fatal(err)
	}
	var stored []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, id)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	for _, id := range stored {
		if _, ok := counts[id]; !ok && ran {
			t.Errorf("device %s has stored pair states but no counts of the pass", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(counts)) {
		want := counts[id]
		if len(want.unanswered) > 0 {
			t.Errorf("device %s: %d related pairs have no state after the pass: %v", id, len(want.unanswered), want.unanswered)
		}
		have, err := storedVerdicts(ctx, svc.cfg.DB.Reader(), id)
		if err != nil {
			t.Fatal(err)
		}
		if len(have) == 0 {
			var checked int
			if err := svc.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_device_check WHERE device_id = ?`, id).Scan(&checked); err != nil {
				t.Fatal(err)
			}
			if checked == 0 {
				continue // merged away or deleted after the pass
			}
		}
		got := deviceCover{decided: map[string][2]int{}, possible: map[causeDetail]int{}}
		state := make(map[string]pairState, len(have))
		for k, st := range have {
			got.countPair(st)
			state[lineKey(k.cve, k.line)] = st
			if st.by == "" && !storedCauseKnown(st.cause) {
				t.Errorf("device %s: %s on %q is stored undecided with the cause %q, which no closed list names", id, k.cve, k.line, st.cause)
			}
		}
		got.gate = gateCounts(state)
		if !reflect.DeepEqual(got.decided, want.decided) || !reflect.DeepEqual(got.possible, want.possible) ||
			!reflect.DeepEqual(got.noFix, want.noFix) || !reflect.DeepEqual(got.gate, want.gate) || got.outside != want.outside {
			t.Errorf("device %s: the stored pair states sum to\n decided %v possible %v no fix %v gate %v outside %d\nthe pass counted\n decided %v possible %v no fix %v gate %v outside %d",
				id, got.decided, got.possible, got.noFix, got.gate, got.outside, want.decided, want.possible, want.noFix, want.gate, want.outside)
		}
	}
}

// verdictRow is one stored pair state as the tests read it.
type verdictRow struct {
	by       string
	affected bool
	cause    string
	at       string
}

func verdictRows(t *testing.T, e *env, assetID string) map[verdictKey]verdictRow {
	t.Helper()
	rows, err := e.db.Reader().QueryContext(t.Context(), `SELECT software_id, cve, decided_by, affected, cause, updated_at FROM fnd_verdict WHERE asset_id = ?`, assetID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[verdictKey]verdictRow{}
	for rows.Next() {
		var k verdictKey
		var r verdictRow
		if err := rows.Scan(&k.line, &k.cve, &r.by, &r.affected, &r.cause, &r.at); err != nil {
			t.Fatal(err)
		}
		out[k] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The pass stores one row per pair it counts, as it decided it: what decided it, or why it is undecided. A device found unchanged,
// or matched again to the same states, keeps its rows as they are (nothing is written); a pair that changes is rewritten, a line the
// device no longer has loses its rows, and a device ignored, merged away or deleted loses all of them.
func TestVerdict_TheRowsAreThePairStatesOfThePass(t *testing.T) {
	t.Parallel()
	cases := syntheticProducts()
	var vulns []Vuln
	devices := map[string]Asset{}
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{}
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		a := Asset{ID: id, Name: "pc-" + id, OS: "Microsoft Windows 11 Pro"}
		for _, c := range cases {
			sw := c.sw
			sw.ID = id + "-" + c.sw.ID
			a.Software = append(a.Software, sw)
		}
		devices[id] = a
		e.inv.assets[id] = AssetView{ID: id, Hostname: ptr("pc-" + id), IP: "192.0.2.10", Kind: "workstation", Approved: true}
	}
	for _, c := range cases {
		vulns = append(vulns, c.vuln)
	}
	e.inv.match = maps.Clone(devices)
	e.feeds.vulns = vulns
	pass := func() {
		t.Helper()
		if _, err := e.svc.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkVerdicts(t, e.svc)
	}
	pass()
	first := verdictRows(t, e, "a-1")
	if len(first) != len(cases) {
		t.Fatalf("%d stored pair states of a-1, want one per related pair (%d): %v", len(first), len(cases), first)
	}
	for _, c := range cases {
		if c.pending != "" {
			continue
		}
		r, ok := first[verdictKey{line: "a-1-" + c.sw.ID, cve: c.vuln.CVE}]
		if !ok || r.by != c.by || r.affected != c.affect || r.by == "" && r.cause != c.cause {
			t.Errorf("%s: stored %+v (%v), want by %q affected %v cause %q", c.name, r, ok, c.by, c.affect, c.cause)
		}
	}
	// unchanged, then matched again in full to the same states: nothing is written
	for _, again := range []func(){func() {}, e.svc.stamps.clear} {
		e.advance(ReconcileEvery)
		again()
		pass()
		if got := verdictRows(t, e, "a-1"); !reflect.DeepEqual(got, first) {
			t.Fatalf("the rows of a device matched to the same states changed:\n got %v\nwant %v", got, first)
		}
	}
	// a person's answer decides its pair: that row alone is rewritten
	var qid string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_question WHERE asset_id = 'a-1' AND cve = 'CVE-2026-990008'`).Scan(&qid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AnswerQuestion(t.Context(), qid, AnswerNotAffected, "", "it@acme.example"); err != nil {
		t.Fatal(err)
	}
	e.advance(ReconcileEvery)
	pass()
	answered := verdictKey{line: "a-1-s-glow", cve: "CVE-2026-990008"}
	got := verdictRows(t, e, "a-1")
	for k, r := range got {
		switch {
		case k == answered:
			if r.by != RangePerson || r.affected || r.cause != "" || r.at == first[k].at {
				t.Errorf("the answered pair is stored %+v, want decided by a person as not affected, at the pass's time", r)
			}
		case r != first[k]:
			t.Errorf("pair %v changed with nothing new: %+v, was %+v", k, r, first[k])
		}
	}
	// a line the device no longer has loses its rows
	a := devices["a-1"]
	a.Software = slices.DeleteFunc(slices.Clone(a.Software), func(s Software) bool { return s.ID == "a-1-s-acme" })
	e.inv.mu.Lock()
	e.inv.match["a-1"] = a
	e.inv.mu.Unlock()
	e.advance(ReconcileEvery)
	pass()
	if got := verdictRows(t, e, "a-1"); len(got) != len(cases)-1 {
		t.Errorf("%d rows after a line went, want %d: %v", len(got), len(cases)-1, got)
	}
	// an ignored device leaves the pass and its rows go at its end
	e.inv.mu.Lock()
	e.inv.ignored = map[string]bool{"a-3": true}
	delete(e.inv.match, "a-3")
	e.inv.mu.Unlock()
	e.advance(ReconcileEvery)
	pass()
	if n := len(verdictRows(t, e, "a-3")); n != 0 {
		t.Errorf("an ignored device keeps %d stored pair states", n)
	}
	// a device merged into another, and a deleted one, lose theirs at once
	if n := len(verdictRows(t, e, "a-1")); n != len(cases)-1 {
		t.Fatalf("a-1 has %d rows before the merge, want %d", n, len(cases)-1)
	}
	e.mergeDevices(t, lifecycle.Merge{From: "a-1", Into: "a-2"})
	if n := len(verdictRows(t, e, "a-1")); n != 0 {
		t.Errorf("a device merged away keeps %d stored pair states", n)
	}
	e.deleteDevice(t, "a-2")
	if n := e.count(`SELECT count(*) FROM fnd_verdict`); n != 0 {
		t.Errorf("%d stored pair states after the last device was deleted", n)
	}
	// their counts wait for the next pass: the check leaves the removed devices out until then
	checkVerdicts(t, e.svc)
}

// A device whose pair states could not be written keeps its old rows (none on its first pass) and its counts are newer: it is not
// stamped, so the next pass matches it in full even though nothing it reads moved, writes its rows, and they sum to its counts.
func TestVerdict_AFailedWriteLeavesTheDeviceToTheNextPass(t *testing.T) {
	t.Parallel()
	cases := syntheticProducts()
	e := newEnv(t)
	e.inv.assets = map[string]AssetView{}
	e.inv.match = map[string]Asset{}
	for _, id := range []string{"a-1", "a-2"} {
		a := Asset{ID: id, Name: "pc-" + id, OS: "Microsoft Windows 11 Pro"}
		for _, c := range cases {
			sw := c.sw
			sw.ID = id + "-" + c.sw.ID
			a.Software = append(a.Software, sw)
		}
		e.inv.match[id] = a
		e.inv.assets[id] = AssetView{ID: id, Hostname: ptr("pc-" + id), IP: "192.0.2.10", Kind: "workstation", Approved: true}
	}
	for _, c := range cases {
		e.feeds.vulns = append(e.feeds.vulns, c.vuln)
	}
	exec := func(q string) {
		t.Helper()
		if err := e.db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.ExecContext(t.Context(), q); return err }); err != nil {
			t.Fatal(err)
		}
	}
	// the database refuses a-2's rows for one pass
	exec(`CREATE TRIGGER test_refuse_verdict BEFORE INSERT ON fnd_verdict WHEN NEW.asset_id = 'a-2' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(verdictRows(t, e, "a-2")); n != 0 {
		t.Fatalf("a-2 has %d rows after a refused write", n)
	}
	if _, ok := e.svc.stamps.get("a-2"); ok {
		t.Errorf("a device whose rows were not written is stamped")
	}
	if _, ok := e.svc.stamps.get("a-1"); !ok {
		t.Errorf("a device whose rows were written is not stamped")
	}
	exec(`DROP TRIGGER test_refuse_verdict`)
	e.advance(ReconcileEvery)
	r, err := e.svc.Reconcile(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if r.Devices != 2 || r.Unchanged != 1 {
		t.Errorf("next pass: %d devices, %d unchanged; want a-2 matched in full and a-1 unchanged", r.Devices, r.Unchanged)
	}
	if n := len(verdictRows(t, e, "a-2")); n != len(cases) {
		t.Errorf("a-2 has %d rows after the next pass, want %d", n, len(cases))
	}
	if _, ok := e.svc.stamps.get("a-2"); !ok {
		t.Errorf("a-2 is not stamped once its rows are written")
	}
	checkVerdicts(t, e.svc)
}
