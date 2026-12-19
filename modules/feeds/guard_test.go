package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/feedguard"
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

// guardEnv is a pull env with 10 CVEs' bulletin rows stored, each CVE with an open finding, and the notices recorded.
func guardEnv(t *testing.T) (e *env, stored []lineStatement, open map[string]bool, told *[]string) {
	t.Helper()
	e, _ = pullEnv(t)
	stored = guardStatements(10)
	write(t, e.db, func(tx *sql.Tx) error {
		for _, st := range stored {
			if _, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_cve (cve, published, nvd_status, updated_at) VALUES (?, '2026-10-01T00:00:00.000Z', 'Analyzed', '2026-11-20T00:00:00.000Z')`, st.CVE); err != nil {
				return err
			}
		}
		_, err := applyLines(t.Context(), tx, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), bulletinsFeedID, stored)
		return err
	})
	open = map[string]bool{}
	for _, st := range stored {
		open[st.CVE] = true
	}
	told = &[]string{}
	e.svc.OpenCVEs = func(context.Context) (map[string]bool, error) { return open, nil }
	e.svc.Alert = func(_ context.Context, id, _, _ string, _ bool) error { *told = append(*told, id); return nil }
	return e, stored, open, told
}

// applyGuarded applies a release as a pull does when it is not held: its rows and the ledger in one transaction.
func applyGuarded(t *testing.T, e *env, stmts []lineStatement, l *feedguard.Ledger) {
	t.Helper()
	write(t, e.db, func(tx *sql.Tx) error {
		if _, err := applyLines(t.Context(), tx, e.clock(), bulletinsFeedID, stmts); err != nil {
			return err
		}
		if l == nil {
			return nil
		}
		return e.svc.saveGuardLedger(t.Context(), tx, bulletinsFeedID, *l, e.clock())
	})
}

// A scheduled pull of a project feed holds a release that would take away what an abnormal share of the open findings stand on; a
// normal change applies, and so does an administrator's Fetch now, or a feed that is not the project's.
func TestHeldRelease(t *testing.T) {
	e, stored, open, told := guardEnv(t)
	applied := "2026.12.18.1"
	src := sourceRow{ID: bulletinsFeedID, Name: "Device makers' bulletins", CatalogVersion: &applied}
	held := func(src sourceRow, actor, version string, stmts []lineStatement) error {
		_, err := e.svc.heldRelease(t.Context(), src, actor, version, "file of "+version+fmt.Sprint(len(stmts)), stmts)
		return err
	}
	// the new release keeps 2 of the 10: 8 CVEs' findings would lose their rows
	err := held(src, "", "2026.12.19.1", stored[:2])
	if err == nil || !strings.Contains(userError(err, ""), "would close open findings of 8 CVEs") {
		t.Fatalf("an abnormal release was not held: %v", err)
	}
	_ = held(src, "", "2026.12.19.1", stored[:2])
	if len(*told) != 1 {
		t.Errorf("notices: %q (one per release)", *told)
	}
	for name, c := range map[string]struct {
		src            sourceRow
		actor, version string
		stmts          []lineStatement
	}{
		"a normal change (2 of 10)":    {src, "", "2026.12.19.1", stored[2:]},
		"an administrator's Fetch now": {src, "admin@example.com", "2026.12.19.1", nil},
		"not a project feed":           {sourceRow{ID: "nodejs-security-wg", CatalogVersion: &applied}, "", "2026.12.19.1", nil},
		"a new CVE only":               {src, "", "2026.12.19.1", append(guardStatements(10), guardStatements(1)...)},
	} {
		if err := held(c.src, c.actor, c.version, c.stmts); err != nil {
			t.Errorf("%s: held: %v", name, err)
		}
	}
	// no open finding stands on the rows: nothing to hold
	clear(open)
	if err := held(src, "", "2026.12.19.2", nil); err != nil {
		t.Errorf("no open findings: held: %v", err)
	}
}

// The version is no shortcut: a release with the version applied but other statements is held whatever it closes; the statements
// applied already are not judged again.
func TestHeldRelease_TheSameVersionWithOtherContent(t *testing.T) {
	e, stored, _, told := guardEnv(t)
	applied := "2026.12.18.1"
	src := sourceRow{ID: bulletinsFeedID, Name: "Device makers' bulletins", CatalogVersion: &applied}
	l, err := e.svc.heldRelease(t.Context(), src, "", applied, "file-1", stored)
	if err != nil || l == nil {
		t.Fatalf("the first look at the applied release: %v %v", l, err)
	}
	applyGuarded(t, e, stored, l)
	if l, err := e.svc.heldRelease(t.Context(), src, "", applied, "file-1", stored); err != nil || l != nil {
		t.Fatalf("the statements applied: %v %v", l, err)
	}
	_, err = e.svc.heldRelease(t.Context(), src, "", applied, "file-2", stored) // other bytes, same version, nothing closing
	if err == nil || !strings.Contains(userError(err, ""), "the version already applied but other content") || len(*told) != 1 {
		t.Fatalf("a same-version release with other statements was not held: %v %q", err, *told)
	}
}

// Closes cut into daily releases add up over a week: day 1 takes 2 of 10 and applies, day 2 takes 2 more and is held.
func TestHeldRelease_ClosesSplitAcrossDays(t *testing.T) {
	e, stored, open, _ := guardEnv(t)
	v1, v2 := "2026.12.18.1", "2026.12.19.1"
	src := sourceRow{ID: bulletinsFeedID, Name: "Device makers' bulletins", CatalogVersion: &v1}
	l, err := e.svc.heldRelease(t.Context(), src, "", v1, "file-1", stored)
	if err != nil {
		t.Fatal(err)
	}
	applyGuarded(t, e, stored, l)
	e.setNow(e.clock().Add(24 * time.Hour))
	if l, err = e.svc.heldRelease(t.Context(), src, "", v2, "file-2", stored[2:]); err != nil {
		t.Fatalf("day 1 (2 of 10): %v", err)
	}
	applyGuarded(t, e, stored[2:], l)
	delete(open, stored[0].CVE) // their findings closed
	delete(open, stored[1].CVE)
	src.CatalogVersion = &v2
	e.setNow(e.clock().Add(24 * time.Hour))
	_, err = e.svc.heldRelease(t.Context(), src, "", "2026.12.20.1", "file-3", stored[4:])
	if err == nil || !strings.Contains(userError(err, ""), "would close open findings of 4 CVEs") {
		t.Fatalf("the split change was not held: %v", err)
	}
}

// The release is the file as published: the same file read by a new Vedette build into other statements (its catalogue changed) is
// the release applied, not judged and not held, with no notice; the same version as other bytes is held.
func TestHeldRelease_TheSameFileReadByANewBuildIsNotHeld(t *testing.T) {
	e, stored, _, told := guardEnv(t)
	applied := "2026.12.18.1"
	src := sourceRow{ID: bulletinsFeedID, Name: "Device makers' bulletins", CatalogVersion: &applied}
	file := factsHash([]byte(`{"version":"2026.12.18.1"}`), []byte("sig"))
	l, err := e.svc.heldRelease(t.Context(), src, "", applied, file, stored)
	if err != nil {
		t.Fatal(err)
	}
	applyGuarded(t, e, stored, l)
	// the upgraded build reads the same file into far fewer statements
	if l, err := e.svc.heldRelease(t.Context(), src, "", applied, file, stored[5:]); err != nil || l != nil || len(*told) != 0 {
		t.Fatalf("the same file was judged: %v %v, notices %q", l, err, *told)
	}
	other := factsHash([]byte(`{"version":"2026.12.18.1"}`), []byte("another sig"))
	if _, err := e.svc.heldRelease(t.Context(), src, "", applied, other, stored); err == nil || len(*told) != 1 {
		t.Fatalf("the same version as other bytes was not held: %v %q", err, *told)
	}
}
