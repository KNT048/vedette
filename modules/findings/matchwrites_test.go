package findings

import (
	"database/sql"
	"testing"
	"time"
)

// A full pass that finds nothing changed on any device writes no question row: a question that still holds as it was keeps its row
// untouched (every pass of every device used to rewrite all its questions, a write each in the database's log). The rows stay those of
// a full pass (TestMatchStamp_*), and a question whose detail, count or check key changes is still written (TestPossibleCheck_KeyFollowsTheEvidence
// and the other tests of a changed question fail when it is not).
func TestReconcile_AnUnchangedPassWritesNoQuestion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	assets := equivAssets(t)
	e.inv = &fakeInv{match: map[string]Asset{}, assets: map[string]AssetView{}}
	for _, a := range assets {
		e.inv.match[a.ID] = a
		e.inv.assets[a.ID] = AssetView{ID: a.ID, IP: "192.0.2.1", Kind: "server", Display: a.Name}
	}
	e.feeds = &fakeFeeds{vulns: equivPassVulns(t, assets)}
	pass := func() {
		t.Helper()
		if _, err := e.reconciler(e.pub, e.inv).Reconcile(t.Context()); err != nil { // a fresh service: every device matched in full
			t.Fatal(err)
		}
	}
	pass()
	if n := len(e.passRows().Questions); n == 0 {
		t.Fatal("the fixture asks no question: the test would prove nothing")
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		for _, q := range []string{
			`CREATE TABLE test_writes (tbl TEXT NOT NULL)`,
			`CREATE TRIGGER test_q_ins AFTER INSERT ON fnd_question BEGIN INSERT INTO test_writes VALUES ('question'); END`,
			`CREATE TRIGGER test_q_upd AFTER UPDATE ON fnd_question BEGIN INSERT INTO test_writes VALUES ('question'); END`,
			`CREATE TRIGGER test_q_del AFTER DELETE ON fnd_question BEGIN INSERT INTO test_writes VALUES ('question'); END`,
			`CREATE TRIGGER test_f_upd AFTER UPDATE ON fnd_finding BEGIN INSERT INTO test_writes VALUES ('finding'); END`,
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	pass()
	var questions, findings int
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT COUNT(*) FILTER (WHERE tbl = 'question'), COUNT(*) FILTER (WHERE tbl = 'finding') FROM test_writes`).
		Scan(&questions, &findings); err != nil {
		t.Fatal(err)
	}
	t.Logf("an unchanged full pass over %d devices: %d question writes, %d finding writes", len(assets), questions, findings)
	if questions != 0 {
		t.Errorf("an unchanged pass wrote %d question rows, want 0", questions)
	}
	// A row an older build wrote in another form (here a key this build no longer knows) is rewritten once, then left alone.
	count := func() int {
		t.Helper()
		var n int
		if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM test_writes WHERE tbl = 'question'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `UPDATE fnd_question SET detail = json_set(detail, '$.dropped_key', 1) WHERE rowid = (SELECT min(rowid) FROM fnd_question)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `DELETE FROM test_writes`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	pass()
	if n := count(); n != 1 {
		t.Errorf("a pass over a row in an older form wrote %d question rows, want 1 (that row, once)", n)
	}
	e.advance(time.Hour)
	pass()
	if n := count(); n != 1 {
		t.Errorf("the pass after it wrote %d more, want none", n-1)
	}
	var left int
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM fnd_question WHERE json_extract(detail, '$.dropped_key') IS NOT NULL`).Scan(&left); err != nil || left != 0 {
		t.Errorf("rows still holding the dropped key: %d (%v)", left, err)
	}
}
