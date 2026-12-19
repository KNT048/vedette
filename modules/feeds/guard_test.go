package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

// guardStatements are n CVEs' affected rows of RouterOS, one each.
func guardStatements(n int) []lineStatement {
	var out []lineStatement
	for i := range n {
		out = append(out, lineStatement{CVE: fmt.Sprintf("CVE-2026-%05d", 70000+i), Product: routerOSKey, Ref: "https://example.com/a",
			Rows: []lineRow{{Line: "7.25", Status: "affected", Fixed: "7.25.1", Explicit: true}}})
	}
	return out
}

// A scheduled pull of a project feed holds a release that would take away what an abnormal share of the open findings stand on; a
// normal change applies, and so does an administrator's Fetch now, or a feed that is not the project's.
func TestHeldRelease(t *testing.T) {
	e, _ := pullEnv(t)
	stored := guardStatements(10)
	write(t, e.db, func(tx *sql.Tx) error {
		for _, st := range stored {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z', 'Analyzed', '2026-11-20T00:00:00.000Z')`, st.CVE); err != nil {
				return err
			}
		}
		_, err := applyLines(t.Context(), tx, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), bulletinsFeedID, stored)
		return err
	})
	open := map[string]bool{}
	for _, st := range stored {
		open[st.CVE] = true
	}
	var told []string
	e.svc.OpenCVEs = func(context.Context) (map[string]bool, error) { return open, nil }
	e.svc.Alert = func(_ context.Context, id, _, text string, _ bool) error { told = append(told, id); return nil }
	applied := "2026.12.18.1"
	src := sourceRow{ID: bulletinsFeedID, Name: "Device makers' bulletins", CatalogVersion: &applied}

	// the new release keeps 2 of the 10: 8 CVEs' findings would lose their rows
	err := e.svc.heldRelease(t.Context(), src, "", "2026.12.19.1", stored[:2])
	if err == nil || !strings.Contains(userError(err, ""), "would close open findings of 8 CVEs") {
		t.Fatalf("an abnormal release was not held: %v", err)
	}
	_ = e.svc.heldRelease(t.Context(), src, "", "2026.12.19.1", stored[:2])
	if len(told) != 1 {
		t.Errorf("notices: %q (one per release)", told)
	}
	for name, c := range map[string]struct {
		src            sourceRow
		actor, version string
		stmts          []lineStatement
	}{
		"a normal change (2 of 10)":    {src, "", "2026.12.19.1", stored[2:]},
		"an administrator's Fetch now": {src, "admin@example.com", "2026.12.19.1", nil},
		"the version applied":          {src, "", applied, nil},
		"not a project feed":           {sourceRow{ID: "nodejs-security-wg", CatalogVersion: &applied}, "", "2026.12.19.1", nil},
		"a new CVE only":               {src, "", "2026.12.19.1", append(guardStatements(10), guardStatements(1)...)},
	} {
		if err := e.svc.heldRelease(t.Context(), c.src, c.actor, c.version, c.stmts); err != nil {
			t.Errorf("%s: held: %v", name, err)
		}
	}
	// no open finding stands on the rows: nothing to hold
	open = map[string]bool{}
	if err := e.svc.heldRelease(t.Context(), src, "", "2026.12.19.2", nil); err != nil {
		t.Errorf("no open findings: held: %v", err)
	}
}
