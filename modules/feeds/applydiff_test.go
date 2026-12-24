package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/knt048/vedette/core/store"
)

// The appliers of whole-file feeds write only the rows that differ. Each is held here to the result of the earlier way, which
// deleted every row of the source and wrote the file again (the reference copies below): the same tables and the same answers
// (changed, first) from the same starting tables and pulls, while a row stored as the pull states it is never written.

// applyDistroReplacing is the earlier applyDistro: every row of the source deleted, then the pull's rows inserted.
func applyDistroReplacing(ctx context.Context, tx *sql.Tx, sourceID string, rows []DistroFix) (changed []string, first bool, err error) {
	old := map[distroKey]distroVal{}
	q, err := tx.QueryContext(ctx, `SELECT distro, release, package, cve, status, COALESCE(fixed_version, ''), pro, reason, alma_own FROM feeds_distro_fix WHERE source_id = ?1
UNION ALL SELECT distro, release, package, cve, '`+DistroTriage+`', '', 0, '', 0 FROM feeds_distro_triage WHERE source_id = ?1`, sourceID)
	if err != nil {
		return nil, false, fmt.Errorf("feeds: distro: %w", err)
	}
	for q.Next() {
		var k distroKey
		var v distroVal
		if err := q.Scan(&k.distro, &k.release, &k.pkg, &k.cve, &v.status, &v.fixed, &v.pro, &v.reason, &v.almaOwn); err != nil {
			_ = q.Close()
			return nil, false, fmt.Errorf("feeds: distro: %w", err)
		}
		old[distroKeyOf(k.distro, k.release, k.pkg, k.cve, v.fixed)] = v
	}
	if err := errors.Join(q.Err(), q.Close()); err != nil {
		return nil, false, fmt.Errorf("feeds: distro: %w", err)
	}
	cves := map[string]bool{}
	seen := map[distroKey]bool{}
	for _, del := range []string{`DELETE FROM feeds_distro_fix WHERE source_id = ?`, `DELETE FROM feeds_distro_triage WHERE source_id = ?`} {
		if _, err := tx.ExecContext(ctx, del, sourceID); err != nil {
			return nil, false, fmt.Errorf("feeds: distro: %w", err)
		}
	}
	for _, r := range rows {
		k := distroKeyOf(r.Distro, r.Release, r.Package, r.CVE, r.Fixed)
		if seen[k] {
			continue
		}
		seen[k] = true
		v := distroVal{r.Status, r.Fixed, r.Reason, r.Pro, r.AlmaOwn}
		if r.Status == DistroTriage {
			v = distroVal{status: DistroTriage}
		}
		if was, ok := old[k]; !ok || was != v {
			cves[r.CVE] = true
		}
		if r.Status == DistroTriage {
			if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES (?, ?, ?, ?, ?)`,
				sourceID, r.Distro, r.Release, r.Package, r.CVE); err != nil {
				return nil, false, fmt.Errorf("feeds: distro: %w", err)
			}
			continue
		}
		var fixed any
		if r.Status == DistroFixed {
			fixed = r.Fixed
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version, pro, reason, alma_own) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sourceID, r.Distro, r.Release, r.Package, r.CVE, r.Status, fixed, r.Pro, r.Reason, r.AlmaOwn); err != nil {
			return nil, false, fmt.Errorf("feeds: distro: %w", err)
		}
	}
	for k := range old {
		if !seen[k] {
			cves[k.cve] = true
		}
	}
	for c := range cves {
		changed = append(changed, c)
	}
	slices.Sort(changed)
	return changed, len(old) == 0 && len(rows) > 0, nil
}

// applyReleaseLinesReplacing is the earlier applyReleaseLines.
func applyReleaseLinesReplacing(ctx context.Context, tx *sql.Tx, sourceID string, rows []releaseLine) (changed bool, err error) {
	sig := func() (string, error) {
		var s sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT group_concat(vendor || '|' || product || '|' || line || '|' || released || '|' || ifnull(eol, ''), ';') FROM (SELECT * FROM feeds_release_line
WHERE source_id = ? ORDER BY vendor, product, line)`, sourceID).Scan(&s)
		return s.String, err
	}
	before, err := sig()
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_release_line WHERE source_id = ?`, sourceID); err != nil {
		return false, err
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO feeds_release_line (vendor, product, line, source_id, released, eol) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (vendor, product, line, source_id) DO UPDATE SET released = min(released, excluded.released),
eol = CASE WHEN eol IS NULL OR excluded.eol IS NULL THEN NULL ELSE max(eol, excluded.eol) END`)
	if err != nil {
		return false, err
	}
	defer func() { _ = st.Close() }()
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, r.Vendor, r.Product, r.Line, sourceID, r.Released, nullStr(r.EOL)); err != nil {
			return false, err
		}
	}
	after, err := sig()
	if err != nil {
		return false, err
	}
	return before != after, nil
}

// applySupportReplacing is the earlier applySupport.
func applySupportReplacing(ctx context.Context, tx *sql.Tx, sourceID string, rows []lineSupport) (changed bool, err error) {
	sig := func() (string, error) {
		var s sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT group_concat(product || '|' || line || '|' || released || '|' || ifnull(assessed_until, '') || '|' ||
ifnull(eol, '') || '|' || ifnull(last_release, ''), ';') FROM (SELECT * FROM feeds_line_support WHERE source_id = ? ORDER BY product, line)`, sourceID).Scan(&s)
		return s.String, err
	}
	before, err := sig()
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_line_support WHERE source_id = ?`, sourceID); err != nil {
		return false, err
	}
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO feeds_line_support (product, line, source_id, released, assessed_until, eol, last_release)
VALUES (?, ?, ?, ?, ?, ?, ?)`, r.Product, r.Line, sourceID, r.Released, nullStr(r.AssessedUntil), nullStr(r.EOL), nullStr(r.Last)); err != nil {
			return false, err
		}
	}
	after, err := sig()
	if err != nil {
		return false, err
	}
	return before != after, nil
}

// distroRowsByCVE is every row of both distribution tables, every source, with every column quoted (a NULL differs from an empty text), by CVE.
func distroRowsByCVE(t testing.TB, tx *sql.Tx) map[string][]string {
	t.Helper()
	q, err := tx.QueryContext(t.Context(), `SELECT cve, 'fix|' || quote(source_id) || '|' || quote(distro) || '|' || quote(release) || '|' || quote(package) || '|' ||
quote(status) || '|' || quote(fixed_version) || '|' || quote(pro) || '|' || quote(reason) || '|' || quote(alma_own) FROM feeds_distro_fix
UNION ALL SELECT cve, 'triage|' || quote(source_id) || '|' || quote(distro) || '|' || quote(release) || '|' || quote(package) FROM feeds_distro_triage
ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	out := map[string][]string{}
	for q.Next() {
		var cve, row string
		if err := q.Scan(&cve, &row); err != nil {
			t.Fatal(err)
		}
		out[cve] = append(out[cve], row)
	}
	if err := q.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// watchDistroWrites logs every row written to the distribution tables on the transaction's connection (temporary triggers, which
// fire on every insert, update and delete, an update to the same values included) and clears the log.
func watchDistroWrites(t testing.TB, tx *sql.Tx) {
	t.Helper()
	stmts := []string{`CREATE TEMP TABLE IF NOT EXISTS distro_written (source_id TEXT, cve TEXT)`, `DELETE FROM distro_written`}
	for _, table := range []string{"feeds_distro_fix", "feeds_distro_triage"} {
		for _, ev := range []struct{ op, row string }{{"INSERT", "new"}, {"UPDATE", "new"}, {"DELETE", "old"}} {
			stmts = append(stmts, fmt.Sprintf(`CREATE TEMP TRIGGER IF NOT EXISTS %s_%s AFTER %s ON %s BEGIN INSERT INTO distro_written VALUES (%s.source_id, %s.cve); END`,
				table, ev.op, ev.op, table, ev.row, ev.row))
		}
	}
	for _, s := range stmts {
		if _, err := tx.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
}

// distroWritten is the rows written since watchDistroWrites, by source and CVE.
func distroWritten(t testing.TB, tx *sql.Tx) (n int, sources, cves map[string]bool) {
	t.Helper()
	q, err := tx.QueryContext(t.Context(), `SELECT source_id, cve FROM distro_written`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	sources, cves = map[string]bool{}, map[string]bool{}
	for q.Next() {
		var s, c string
		if err := q.Scan(&s, &c); err != nil {
			t.Fatal(err)
		}
		n++
		sources[s], cves[c] = true, true
	}
	if err := q.Err(); err != nil {
		t.Fatal(err)
	}
	return n, sources, cves
}

// symmetricDiff is the number of rows in one of a and b and not the other (as multisets), and the CVEs whose rows differ.
func symmetricDiff(a, b map[string][]string) (n int, cves map[string]bool) {
	cves = map[string]bool{}
	for _, c := range slices.Concat(slices.Collect(maps.Keys(a)), slices.Collect(maps.Keys(b))) {
		before, after := a[c], b[c]
		if cves[c] || slices.Equal(before, after) {
			continue
		}
		cves[c] = true
		left := map[string]int{}
		for _, r := range before {
			left[r]++
		}
		for _, r := range after {
			if left[r] > 0 {
				left[r]--
			} else {
				n++
			}
		}
		for _, k := range left {
			n += k
		}
	}
	return n, cves
}

// distroCase is one pull of a source, applied by both appliers to two databases that hold the same rows.
type distroCase struct {
	name   string
	source string
	rows   []DistroFix
}

// distroPair holds a database the reference applies to and one applyDistro applies to, with the same rows.
type distroPair struct{ ref, cur *store.DB }

func newDistroPair(t testing.TB) distroPair {
	t.Helper()
	_, ref := newStore(t)
	_, cur := newStore(t)
	return distroPair{ref, cur}
}

// seed writes the same statements to both databases (a starting state the appliers never write themselves).
func (p distroPair) seed(t testing.TB, stmts ...string) {
	t.Helper()
	for _, db := range []*store.DB{p.ref, p.cur} {
		write(t, db, func(tx *sql.Tx) error {
			for _, s := range stmts {
				if _, err := tx.ExecContext(t.Context(), s); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

// apply runs c on both databases and fails the test when the tables, the answers or the success differ, when a row of another
// source or of a CVE whose rows did not change was written, or when more rows were written than differ. It returns the rows written.
func (p distroPair) apply(t testing.TB, c distroCase) (written int) {
	t.Helper()
	var refChanged, curChanged []string
	var refFirst, curFirst bool
	var refRows, before, after map[string][]string
	var writtenSources, writtenCVEs map[string]bool
	refErr := p.ref.Write(t.Context(), func(tx *sql.Tx) error {
		var err error
		if refChanged, refFirst, err = applyDistroReplacing(t.Context(), tx, c.source, c.rows); err != nil {
			return err
		}
		refRows = distroRowsByCVE(t, tx)
		return nil
	})
	curErr := p.cur.Write(t.Context(), func(tx *sql.Tx) error {
		watchDistroWrites(t, tx)
		before = distroRowsByCVE(t, tx)
		var err error
		if curChanged, curFirst, err = applyDistro(t.Context(), tx, c.source, c.rows); err != nil {
			return err
		}
		after = distroRowsByCVE(t, tx)
		written, writtenSources, writtenCVEs = distroWritten(t, tx)
		return nil
	})
	if (refErr == nil) != (curErr == nil) {
		t.Fatalf("%s: the earlier way's error %v, now %v", c.name, refErr, curErr)
	}
	if refErr != nil {
		return 0
	}
	if !slices.Equal(refChanged, curChanged) || refFirst != curFirst {
		t.Fatalf("%s: changed %v first %v, the earlier way %v %v", c.name, curChanged, curFirst, refChanged, refFirst)
	}
	if !maps.EqualFunc(refRows, after, slices.Equal) {
		t.Fatalf("%s: tables differ\n now:     %v\n earlier: %v", c.name, after, refRows)
	}
	differ, differCVEs := symmetricDiff(before, after)
	if !maps.Equal(writtenCVEs, differCVEs) {
		t.Fatalf("%s: rows of CVEs %v written, the rows of %v differ", c.name, slices.Sorted(maps.Keys(writtenCVEs)), slices.Sorted(maps.Keys(differCVEs)))
	}
	if written > differ || len(writtenSources) > 1 || len(writtenSources) == 1 && !writtenSources[c.source] {
		t.Fatalf("%s: %d rows of sources %v written for %d rows that differ", c.name, written, writtenSources, differ)
	}
	return written
}

func dfix(distro, release, pkg, cve, status, fixed string) DistroFix {
	return DistroFix{Distro: distro, Release: release, Package: pkg, CVE: cve, Status: status, Fixed: fixed}
}

// The named cases: every kind of difference a pull can bring, one at a time, and the starting states the earlier way also cleaned up.
func TestApplyDistro_SameResultAsReplacingEveryRow(t *testing.T) {
	t.Parallel()
	p := newDistroPair(t)
	const c1, c2, c3 = "CVE-2026-70001", "CVE-2026-70002", "CVE-2026-70003"
	base := []DistroFix{
		dfix(DistroDebian, "13", "openssl", c1, DistroFixed, "3.5.1-1"),
		dfix(DistroDebian, "12", "openssl", c1, DistroOpen, ""),
		{Distro: DistroDebian, Release: "12", Package: "curl", CVE: c2, Status: DistroOpen, Reason: DistroReasonPostponed},
		dfix(DistroDebian, "13", "curl", c2, DistroNotAffected, ""),
		dfix(DistroDebian, "13", "zlib", c3, DistroTriage, ""),
	}
	with := func(f func(rows []DistroFix) []DistroFix) []DistroFix { return f(slices.Clone(base)) }
	rhel := []DistroFix{
		dfix(DistroRHEL, "9", "openssl", c1, DistroFixed, "1:3.0.7-24.el9"),
		dfix(DistroRHEL, "9", "openssl", c1, DistroFixed, "1:3.0.7-25.el9_3"),
		{Distro: DistroRHEL, Release: "9", Package: "curl", CVE: c2, Status: DistroFixed, Fixed: "7.76.1-26.el9", AlmaOwn: true},
	}
	for _, c := range []distroCase{
		{"empty pull of an empty table", debianTrackerFeedID, nil},
		{"first fill", debianTrackerFeedID, base},
		{"identical pull", debianTrackerFeedID, base},
		{"the same rows in another order", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { slices.Reverse(r); return r })},
		{"a fixed version changes", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[0].Fixed = "3.5.1-2"; return r })},
		{"open becomes fixed", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[1].Status, r[1].Fixed = DistroFixed, "3.0.16-1"; return r })},
		{"a reason changes", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[2].Reason = DistroReasonIgnored; return r })},
		{"pro is set", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[3].Pro = true; return r })},
		{"triage becomes a fix", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[4].Status, r[4].Fixed = DistroFixed, "1.3.1-1"; return r })},
		{"the fix becomes triage again", debianTrackerFeedID, base},
		{"a fix becomes triage", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[0].Status, r[0].Fixed = DistroTriage, ""; return r })},
		{"a row goes away", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { return r[1:] })},
		{"a row comes", debianTrackerFeedID, append(slices.Clone(base), dfix(DistroDebian, "13", "zlib", c1, DistroOpen, ""))},
		{"a key twice: the first wins", debianTrackerFeedID, append([]DistroFix{dfix(DistroDebian, "13", "openssl", c1, DistroOpen, "")}, base...)},
		{"a triage row twice", debianTrackerFeedID, append(slices.Clone(base), dfix(DistroDebian, "13", "zlib", c3, DistroTriage, ""))},
		{"another source's first fill", ubuntuOSVFeedID, []DistroFix{dfix(DistroUbuntu, "24.04", "openssl", c1, DistroFixed, "3.0.13-0ubuntu3.5")}},
		{"the first source again, the other untouched", debianTrackerFeedID, base},
		{"rhel fixes on two build lines", redhatOSVFeedID, rhel},
		{"rhel identical", redhatOSVFeedID, rhel},
		{"rhel line replaced", redhatOSVFeedID, []DistroFix{rhel[0], dfix(DistroRHEL, "9", "openssl", c1, DistroFixed, "1:3.0.7-27.el9_4"), rhel[2]}},
		{"the same rows under another source", almaOSVFeedID, rhel},
		{"alma_own cleared", almaOSVFeedID, func() []DistroFix { r := slices.Clone(rhel); r[2].AlmaOwn = false; return r }()},
		{"a non-fixed rhel row naming a version", redhatOSVFeedID, []DistroFix{dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "1:3.0.7-24.el9")}},
		{"the same again: the earlier way calls it changed", redhatOSVFeedID, []DistroFix{dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "1:3.0.7-24.el9")}},
		{"two non-fixed rhel rows that store as one fail", redhatOSVFeedID, []DistroFix{dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "a"), dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "b")}},
		{"the same on a source with no row fails too", ubuntuVEXFeedID, []DistroFix{dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "a"), dfix(DistroRHEL, "9", "openssl", c1, DistroOpen, "b")}},
		{"a rhel triage fails", redhatOSVFeedID, []DistroFix{dfix(DistroRHEL, "9", "openssl", c1, DistroTriage, "")}},
		{"a fix with no version fails", debianTrackerFeedID, with(func(r []DistroFix) []DistroFix { r[0].Fixed = ""; return r })},
		{"every row goes", debianTrackerFeedID, nil},
	} {
		p.apply(t, c)
	}
	// starting states only another writer leaves: a key in both tables, and two rows of one key that differ in the fixed version
	p.seed(t, `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES
('debian-tracker', 'debian', '13', 'zlib', 'CVE-2026-70003', 'open', NULL),
('debian-tracker', 'debian', '13', 'openssl', 'CVE-2026-70001', 'fixed', '3.5.1-1'),
('debian-tracker', 'debian', '13', 'openssl', 'CVE-2026-70001', 'fixed', '3.5.0-1')`,
		`INSERT INTO feeds_distro_triage (source_id, distro, release, package, cve) VALUES ('debian-tracker', 'debian', '13', 'zlib', 'CVE-2026-70003')`)
	p.apply(t, distroCase{"duplicate stored keys are cleaned up", debianTrackerFeedID, base})
	p.apply(t, distroCase{"and then stay", debianTrackerFeedID, base})
}

// A seeded random sequence of pulls over a few sources sharing the tables: each pull repeats, changes, drops, adds or duplicates rows of
// the source's last pull, or brings a new set; now and then a row no parser writes (a fixed version on a non-fixed row, a triage of
// rhel, a fix with no version).
func TestApplyDistro_SameResultAsReplacingEveryRow_Random(t *testing.T) {
	t.Parallel()
	sources := []string{debianTrackerFeedID, ubuntuOSVFeedID, ubuntuVEXFeedID, redhatOSVFeedID, almaOSVFeedID}
	for seed := range uint64(4) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 2026)) //nolint:gosec // seeded test data, the same every run
			pick := func(s ...string) string { return s[r.IntN(len(s))] }
			row := func(odd bool) DistroFix {
				f := DistroFix{Distro: pick(DistroDebian, DistroUbuntu, DistroAlpine, DistroRHEL, DistroRHEL), Release: pick("9", "12", "24.04"),
					Package: pick("openssl", "curl", "zlib", "NetworkManager"), CVE: fmt.Sprintf("CVE-2026-7%04d", r.IntN(6)), Pro: r.IntN(5) == 0, AlmaOwn: r.IntN(8) == 0}
				switch n := r.IntN(10); {
				case n < 4:
					f.Status, f.Fixed = DistroFixed, pick("1.0-1", "1.1-1", "2.0-1")
				case n < 6:
					f.Status, f.Reason = DistroOpen, pick("", "", DistroReasonPostponed, DistroReasonNegligible)
				case n < 8:
					f.Status = DistroNotAffected
				default:
					f.Status = DistroTriage
					if f.Distro == DistroRHEL && !odd {
						f.Status = DistroOpen
					}
				}
				if odd {
					switch r.IntN(3) {
					case 0:
						if f.Status != DistroFixed {
							f.Fixed = pick("1.0-1", "2.0-1")
						}
					case 1:
						f.Fixed = ""
					}
				}
				return f
			}
			p := newDistroPair(t)
			last := map[string][]DistroFix{}
			for step := range 120 {
				src := sources[r.IntN(len(sources))]
				odd := r.IntN(12) == 0
				rows := slices.Clone(last[src])
				switch n := r.IntN(20); {
				case n < 5: // the same pull again
				case n < 7: // a new set
					rows = nil
					for range r.IntN(30) {
						rows = append(rows, row(odd))
					}
				case n == 7:
					rows = nil
				default:
					for range 1 + r.IntN(4) {
						i := -1
						if len(rows) > 0 {
							i = r.IntN(len(rows))
						}
						switch op := r.IntN(8); {
						case op == 0 || i < 0:
							rows = slices.Insert(rows, r.IntN(len(rows)+1), row(odd))
						case op == 1:
							rows = slices.Delete(rows, i, i+1)
						case op == 2: // another status, the key kept
							f := row(false)
							rows[i].Status, rows[i].Fixed, rows[i].Reason = f.Status, f.Fixed, f.Reason
							if rows[i].Distro == DistroRHEL && rows[i].Status == DistroTriage {
								rows[i].Status = DistroOpen
							}
						case op == 3 && rows[i].Status == DistroFixed:
							rows[i].Fixed = pick("1.0-1", "1.1-1", "2.0-1", "3.0-1")
						case op == 4:
							rows[i].Pro = !rows[i].Pro
						case op == 5:
							rows[i].AlmaOwn = !rows[i].AlmaOwn
						case op == 6:
							rows[i].Reason = pick("", DistroReasonIgnored, DistroReasonEndOfLife)
						default: // the same key again with other values, before or after the first
							d := rows[i]
							d.Pro, d.Reason = !d.Pro, pick("", DistroReasonMinor)
							rows = slices.Insert(rows, r.IntN(len(rows)+1), d)
						}
					}
					if r.IntN(4) == 0 {
						r.Shuffle(len(rows), func(a, b int) { rows[a], rows[b] = rows[b], rows[a] })
					}
				}
				p.apply(t, distroCase{fmt.Sprintf("step %d (%s)", step, src), src, rows})
				if !odd {
					last[src] = rows
				}
			}
		})
	}
}

// An unchanged pull writes nothing, and a change writes only its own rows: one changed row is one write, a key moving between the
// fix and the triage table is two, and no other CVE's row is written.
func TestApplyDistro_WritesOnlyTheRowsThatChanged(t *testing.T) {
	t.Parallel()
	p := newDistroPair(t)
	var rows []DistroFix
	for i := range 60 {
		rows = append(rows, dfix(DistroDebian, "13", fmt.Sprintf("pkg%02d", i%12), fmt.Sprintf("CVE-2026-7%04d", i), DistroFixed, "1.0-1"))
	}
	other := []DistroFix{dfix(DistroUbuntu, "24.04", "pkg00", "CVE-2026-70000", DistroOpen, "")}
	p.apply(t, distroCase{"first fill", debianTrackerFeedID, rows})
	p.apply(t, distroCase{"another source", ubuntuOSVFeedID, other})
	mod := func(f func(r []DistroFix) []DistroFix) []DistroFix { return f(slices.Clone(rows)) }
	for _, c := range []struct {
		distroCase
		want int
	}{
		{distroCase{"identical", debianTrackerFeedID, rows}, 0},
		{distroCase{"reordered", debianTrackerFeedID, mod(func(r []DistroFix) []DistroFix { slices.Reverse(r); return r })}, 0},
		{distroCase{"one fixed version", debianTrackerFeedID, mod(func(r []DistroFix) []DistroFix { r[7].Fixed = "1.0-2"; return r })}, 1},
		{distroCase{"back", debianTrackerFeedID, rows}, 1},
		{distroCase{"one status", debianTrackerFeedID, mod(func(r []DistroFix) []DistroFix { r[8].Status, r[8].Fixed = DistroOpen, ""; return r })}, 1},
		{distroCase{"to triage", debianTrackerFeedID, mod(func(r []DistroFix) []DistroFix { r[8].Status, r[8].Fixed = DistroTriage, ""; return r })}, 2},
		{distroCase{"back from triage", debianTrackerFeedID, rows}, 2},
		{distroCase{"one gone", debianTrackerFeedID, rows[1:]}, 1},
		{distroCase{"one new", debianTrackerFeedID, rows}, 1},
		{distroCase{"the other source again", ubuntuOSVFeedID, other}, 0},
	} {
		if got := p.apply(t, c.distroCase); got != c.want {
			t.Errorf("%s: %d rows written, want %d", c.name, got, c.want)
		}
	}
}

// totalChanges is the rows the transaction's connection has written so far.
func totalChanges(t testing.TB, tx *sql.Tx) int {
	t.Helper()
	var n int
	if err := tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func dumpTx(t testing.TB, tx *sql.Tx, query string) []string {
	t.Helper()
	q, err := tx.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	var out []string
	for q.Next() {
		var s string
		if err := q.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := q.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// applyBoth runs the reference on ref and the new applier on cur in a transaction each and compares the answers, the success and the
// dumps; on cur it also checks that a pull that leaves the table as it was writes nothing and a change writes no more rows than differ.
func applyBoth(t *testing.T, name string, ref, cur *store.DB, dump string, refApply, curApply func(tx *sql.Tx) (bool, error)) (written int) {
	t.Helper()
	var refChanged, curChanged bool
	var refRows, before, after []string
	refErr := ref.Write(t.Context(), func(tx *sql.Tx) error {
		var err error
		if refChanged, err = refApply(tx); err != nil {
			return err
		}
		refRows = dumpTx(t, tx, dump)
		return nil
	})
	curErr := cur.Write(t.Context(), func(tx *sql.Tx) error {
		before = dumpTx(t, tx, dump)
		n := totalChanges(t, tx)
		var err error
		if curChanged, err = curApply(tx); err != nil {
			return err
		}
		written = totalChanges(t, tx) - n
		after = dumpTx(t, tx, dump)
		return nil
	})
	if (refErr == nil) != (curErr == nil) {
		t.Fatalf("%s: the earlier way's error %v, now %v", name, refErr, curErr)
	}
	if refErr != nil {
		return 0
	}
	if refChanged != curChanged || !slices.Equal(refRows, after) {
		t.Fatalf("%s: changed %v rows %v, the earlier way %v %v", name, curChanged, after, refChanged, refRows)
	}
	differ, _ := symmetricDiff(map[string][]string{"": before}, map[string][]string{"": after})
	if written > differ || (differ == 0) != (written == 0) {
		t.Fatalf("%s: %d rows written for %d that differ", name, written, differ)
	}
	return written
}

// Release lines: a line given twice keeps its earliest day, other sources' rows stay, and a pull that changes nothing writes nothing.
// The fields hold no '|' or ';': the earlier way's text of the table read two such tables as one.
func TestApplyReleaseLines_SameResultAsReplacingEveryRow(t *testing.T) {
	t.Parallel()
	_, ref := newStore(t)
	_, cur := newStore(t)
	const dump = `SELECT quote(vendor) || '|' || quote(product) || '|' || quote(line) || '|' || quote(source_id) || '|' || quote(released) || '|' || quote(eol) FROM feeds_release_line
ORDER BY vendor, product, line, source_id, released, eol`
	r := rand.New(rand.NewPCG(7, 2026)) //nolint:gosec // seeded test data, the same every run
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	gen := func() releaseLine {
		return releaseLine{Vendor: pick("acme", "globex"), Product: pick("widget", "gadget"), Line: pick("1", "1.5", "2", "10"),
			Released: pick("2023-12-31", "2024-01-01", "2024-06-30", "2025-02-11"), EOL: pick("", "2025-12-31", "2026-06-30")}
	}
	last := map[string][]releaseLine{}
	apply := func(name, src string, rows []releaseLine) int {
		last[src] = rows
		return applyBoth(t, name, ref, cur, dump,
			func(tx *sql.Tx) (bool, error) { return applyReleaseLinesReplacing(t.Context(), tx, src, rows) },
			func(tx *sql.Tx) (bool, error) { return applyReleaseLines(t.Context(), tx, src, rows) })
	}
	first := []releaseLine{{"acme", "widget", "1", "2024-01-01", ""}, {"acme", "widget", "2", "2024-06-30", ""}, {"acme", "widget", "1", "2023-12-31", ""}}
	if n := apply("first fill", eolFeedID, first); n != 2 {
		t.Fatalf("first fill: %d rows written", n)
	}
	if n := apply("identical, the duplicate in the other order", eolFeedID, []releaseLine{first[2], first[1], first[0]}); n != 0 {
		t.Fatalf("identical pull: %d rows written", n)
	}
	if n := apply("one day changes", eolFeedID, []releaseLine{first[2], {"acme", "widget", "2", "2024-07-01", ""}}); n != 1 {
		t.Fatalf("one change: %d rows written", n)
	}
	if n := apply("only the end changes", eolFeedID, []releaseLine{first[2], {"acme", "widget", "2", "2024-07-01", "2026-06-30"}}); n != 1 {
		t.Fatalf("an end day: %d rows written", n)
	}
	if n := apply("maintained again", eolFeedID, []releaseLine{first[2], {"acme", "widget", "2", "2024-07-01", ""}}); n != 1 {
		t.Fatalf("an end day withdrawn: %d rows written", n)
	}
	for step := range 150 {
		src := pick(eolFeedID, eolFeedID, ubuntuOSVFeedID)
		rows := slices.Clone(last[src])
		switch n := r.IntN(6); {
		case n == 0: // the same again
		case n == 1:
			rows = nil
			for range r.IntN(12) {
				rows = append(rows, gen())
			}
		case len(rows) > 0 && n == 2:
			i := r.IntN(len(rows))
			rows = slices.Delete(rows, i, i+1)
		case len(rows) > 0 && n == 3:
			i := r.IntN(len(rows))
			rows[i].Released, rows[i].EOL = gen().Released, gen().EOL
		default:
			rows = slices.Insert(rows, r.IntN(len(rows)+1), gen())
		}
		apply(fmt.Sprintf("step %d (%s)", step, src), src, rows)
	}
}

// Line support: the last row of a line wins, an absent date is NULL, and a pull that changes nothing writes nothing.
func TestApplySupport_SameResultAsReplacingEveryRow(t *testing.T) {
	t.Parallel()
	_, ref := newStore(t)
	_, cur := newStore(t)
	const dump = `SELECT quote(product) || '|' || quote(line) || '|' || quote(source_id) || '|' || quote(released) || '|' || quote(assessed_until) || '|' ||
quote(eol) || '|' || quote(last_release) FROM feeds_line_support ORDER BY product, line, source_id, released, assessed_until, eol, last_release`
	r := rand.New(rand.NewPCG(11, 2026)) //nolint:gosec // seeded test data, the same every run
	pick := func(s ...string) string { return s[r.IntN(len(s))] }
	gen := func() lineSupport {
		end := pick("", "", "2026-04-30", "2027-04-30")
		return lineSupport{Product: pick("nodejs", "postgresql"), Line: pick("18", "20", "22", "16.4"), Released: pick("2022-04-19", "2023-04-18"),
			AssessedUntil: end, EOL: end, Last: pick("", "2025-12-01", "2026-01-13")}
	}
	last := map[string][]lineSupport{}
	apply := func(name, src string, rows []lineSupport) int {
		last[src] = rows
		return applyBoth(t, name, ref, cur, dump,
			func(tx *sql.Tx) (bool, error) { return applySupportReplacing(t.Context(), tx, src, rows) },
			func(tx *sql.Tx) (bool, error) { return applySupport(t.Context(), tx, src, rows) })
	}
	first := []lineSupport{{"nodejs", "20", "2023-04-18", "2026-04-30", "2026-04-30", "2025-12-01"}, {"nodejs", "22", "2024-04-24", "", "", ""},
		{"nodejs", "20", "2023-04-18", "", "", "2026-01-13"}}
	if n := apply("first fill", eolFeedID, first); n != 2 {
		t.Fatalf("first fill: %d rows written", n)
	}
	if n := apply("identical", eolFeedID, first); n != 0 {
		t.Fatalf("identical pull: %d rows written", n)
	}
	if n := apply("one line's last release", eolFeedID, []lineSupport{first[1], {"nodejs", "20", "2023-04-18", "", "", "2026-02-10"}}); n != 1 {
		t.Fatalf("one change: %d rows written", n)
	}
	for step := range 150 {
		src := pick(eolFeedID, eolFeedID, ubuntuOSVFeedID)
		rows := slices.Clone(last[src])
		switch n := r.IntN(6); {
		case n == 0:
		case n == 1:
			rows = nil
			for range r.IntN(10) {
				rows = append(rows, gen())
			}
		case len(rows) > 0 && n == 2:
			i := r.IntN(len(rows))
			rows = slices.Delete(rows, i, i+1)
		case len(rows) > 0 && n == 3:
			i := r.IntN(len(rows))
			g := gen()
			rows[i].AssessedUntil, rows[i].EOL, rows[i].Last = g.AssessedUntil, g.EOL, g.Last
		default:
			rows = slices.Insert(rows, r.IntN(len(rows)+1), gen())
		}
		apply(fmt.Sprintf("step %d (%s)", step, src), src, rows)
	}
}

// The writer time of a pull of a large distribution file that changed nothing (the common case, several times a day), the earlier
// way against now. Run: go test ./modules/feeds -run '^$' -bench ApplyDistroRepull -benchtime 3x.
func BenchmarkApplyDistroRepull(b *testing.B) {
	const pkgs, releases, perPkg = 1000, 4, 50 // 200,000 rows
	var rows []DistroFix
	for p := range pkgs {
		for rel := range releases {
			for c := range perPkg {
				f := DistroFix{Distro: DistroUbuntu, Release: []string{"20.04", "22.04", "24.04", "26.04"}[rel], Package: fmt.Sprintf("pkg%04d", p),
					CVE: fmt.Sprintf("CVE-2026-%05d", p*perPkg+c), Status: DistroFixed, Fixed: fmt.Sprintf("1.%d-0ubuntu%d", c, rel)}
				if c%5 == 0 {
					f.Status, f.Fixed = DistroOpen, ""
				}
				rows = append(rows, f)
			}
		}
	}
	for _, way := range []struct {
		name  string
		apply func(context.Context, *sql.Tx, string, []DistroFix) ([]string, bool, error)
	}{{"replacing", applyDistroReplacing}, {"difference", applyDistro}} {
		b.Run(way.name, func(b *testing.B) {
			_, db := newStore(b)
			write(b, db, func(tx *sql.Tx) error {
				_, _, err := applyDistro(b.Context(), tx, ubuntuOSVFeedID, rows)
				return err
			})
			b.ReportAllocs()
			for b.Loop() {
				write(b, db, func(tx *sql.Tx) error {
					_, _, err := way.apply(b.Context(), tx, ubuntuOSVFeedID, rows)
					return err
				})
			}
		})
	}
}
