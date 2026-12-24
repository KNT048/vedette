package findings

import (
	"database/sql"
	"testing"
	"time"
)

// A bulk answer that names the questions a person saw answers those alone: the rest of the line stays open, and a question named that
// was answered meanwhile, or belongs to another device, is left as it is.
func TestBulkAnswers_TouchOnlyTheNamedQuestions(t *testing.T) {
	const device, line = "a-fw", "s-j8"
	named := []string{"q-s-j8-0", "q-s-j8-1", "q-other"}
	for name, answer := range map[string]func(e *httpEnv) error{
		"not affected": func(e *httpEnv) error {
			_, err := e.svc.IgnoreQuestions(e.t.Context(), device, line, named, "", "ana@example.com")
			return err
		},
		"accepted risk": func(e *httpEnv) error {
			_, err := e.svc.AcceptRiskQuestions(e.t.Context(), device, line, named, "rarely used", dayOf(t0).AddDate(0, 0, 30), "ana@example.com")
			return err
		},
		"mitigated": func(e *httpEnv) error {
			_, err := e.svc.MitigateQuestions(e.t.Context(), device, line, named, "web start turned off", time.Time{}, "ana@example.com")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := modelEnv(t)
			askTwenty(t, e)
			if err := e.db.Write(t.Context(), func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(t.Context(), `INSERT INTO fnd_question (id, asset_id, software_id, cve, kind, detail, cves, asked_at)
					VALUES ('q-other', 'a-other', 's-other', 'CVE-2026-7999', 'no_range_data', '{}', 1, '2026-01-01T00:00:00.000Z')`); err != nil {
					return err
				}
				_, err := tx.ExecContext(t.Context(), `UPDATE fnd_question SET answer = 'affected', answered_by = 'bo@example.com',
					answered_at = '2026-01-02T00:00:00.000Z' WHERE id = 'q-s-j8-1'`)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := answer(e); err != nil {
				t.Fatal(err)
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE id = 'q-s-j8-0' AND answered_by = 'ana@example.com'`); n != 1 {
				t.Errorf("the named question was not answered")
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE answered_by = 'ana@example.com'`); n != 1 {
				t.Errorf("%d questions answered, want the one named and open on the line", n)
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE id = 'q-other' AND answer IS NULL`); n != 1 {
				t.Errorf("another device's question was answered")
			}
			if n := e.count(`SELECT count(*) FROM fnd_question WHERE id = 'q-s-j8-1' AND answered_by = 'bo@example.com'`); n != 1 {
				t.Errorf("the question answered meanwhile changed")
			}
		})
	}
}
