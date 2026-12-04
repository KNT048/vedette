package findings

import (
	"context"
	"database/sql"
	"fmt"
	"runtime"
	"testing"
	"time"
)

// seedHistory writes n findings spread over n/25 devices, each with eventsEach history rows, straight into the tables.
func seedHistory(t testing.TB, e *env, n, eventsEach int) {
	t.Helper()
	ctx := t.Context()
	err := e.db.Write(ctx, func(tx *sql.Tx) error {
		for i := range n {
			f := Finding{
				ID: fmt.Sprintf("f-%06d", i), AssetID: fmt.Sprintf("a-%05d", i/25), CVE: fmt.Sprintf("CVE-2024-%05d", i%25+1000),
				State: StateHandled, Resolution: ResolutionPatched, FirstSeen: t0, LastSeen: t0,
			}
			if err := writeTestFinding(ctx, tx, f); err != nil {
				return err
			}
			for j := range eventsEach {
				if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_finding_event (finding_id, ts, actor, kind, detail) VALUES (?, ?, 'system', 'redetected', '{"why":"seen again"}')`,
					f.ID, t0.Add(time.Duration(j)*time.Minute).UTC().Format("2006-01-02T15:04:05.000Z")); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// measure runs fn once and returns its wall time, bytes allocated and allocation count.
func measure(fn func()) (time.Duration, uint64, uint64) {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	start := time.Now()
	fn()
	d := time.Since(start)
	runtime.ReadMemStats(&b)
	return d, b.TotalAlloc - a.TotalAlloc, b.Mallocs - a.Mallocs
}

// A read of every finding with its history grows with all history ever written, not with what a caller needs. The service has no
// such read: List and Findings need a device, and scan's questions (one CVE, a count) have narrow reads whose cost follows the
// answer. The test seeds a box with a small and a five times larger history of closed findings and checks that what the narrow
// reads allocate does not grow with the history: OpenFindingsOfCVE and CheckCounts answer "none open" in the same number of
// allocations, and FindingIDsOfCVE allocates in proportion to the ids it returns, never to the events.
func TestNarrowReadsDoNotGrowWithHistory(t *testing.T) {
	const small, large, events = 100, 500, 2
	allocs := map[string][2]uint64{}
	for i, n := range []int{small, large} {
		e := newEnv(t)
		seedHistory(t, e, n, events)
		ctx := context.Background()
		if _, err := e.svc.List(ctx, ""); err == nil {
			t.Error("List with no device read the whole history")
		}
		if _, err := e.svc.Findings(ctx, ""); err == nil {
			t.Error("Findings with no device read the whole history")
		}
		// the seeded findings are all handled: nothing is open, and one CVE has n/25 of them
		reads := map[string]func() error{
			"OpenFindingsOfCVE": func() error {
				fs, err := e.svc.OpenFindingsOfCVE(ctx, "CVE-2024-01000")
				if err == nil && len(fs) != 0 {
					err = fmt.Errorf("%d open findings, want 0", len(fs))
				}
				return err
			},
			"FindingIDsOfCVE": func() error {
				ids, err := e.svc.FindingIDsOfCVE(ctx, "CVE-2024-01000")
				if err == nil && len(ids) != n/25 {
					err = fmt.Errorf("%d ids, want %d", len(ids), n/25)
				}
				return err
			},
			"CheckCounts": func() error {
				rows, open, err := e.svc.CheckCounts(ctx)
				if err == nil && (len(rows) != 0 || len(open) != 0) {
					err = fmt.Errorf("%d rows, %d devices with open findings, want none", len(rows), len(open))
				}
				return err
			},
		}
		for name, read := range reads {
			var rerr error
			_, _, mallocs := measure(func() { rerr = read() })
			if rerr != nil {
				t.Fatalf("%s: %v", name, rerr)
			}
			a := allocs[name]
			a[i] = mallocs
			allocs[name] = a
		}
	}
	for _, name := range []string{"OpenFindingsOfCVE", "CheckCounts"} {
		a := allocs[name]
		t.Logf("%s: %d allocations at %d findings, %d at %d", name, a[0], small, a[1], large)
		if a[1] > a[0]+20 {
			t.Errorf("%s allocates %d at %d findings and %d at %d: it grows with the history", name, a[0], small, a[1], large)
		}
	}
	// a few allocations per id at most, plus a fixed part: the events (3 per finding) are not read
	a := allocs["FindingIDsOfCVE"]
	t.Logf("FindingIDsOfCVE: %d allocations at %d findings, %d at %d", a[0], small, a[1], large)
	if limit := uint64(4*(large/25) + 100); a[1] > limit {
		t.Errorf("FindingIDsOfCVE allocates %d for %d ids (limit %d)", a[1], large/25, limit)
	}
}
