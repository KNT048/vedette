package findings

import (
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store/storetest"
	core "github.com/knt048/vedette/modules/core"
)

func TestHealthMatchingStopped(t *testing.T) {
	t.Parallel()
	db := storetest.Migrated(t, storetest.Migration{Module: "core", FS: core.Migrations})
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	svc := &Service{cfg: ServiceConfig{DB: db}, now: func() time.Time { return now }}
	check := svc.HealthChecks()[0]
	stopped := func() bool {
		t.Helper()
		got, known, err := check.Run(t.Context())
		if err != nil || !known {
			t.Fatal(known, err)
		}
		return slices.ContainsFunc(got, func(p health.Problem) bool { return !p.Unknown })
	}
	pass := func(job string, status jobs.Status) {
		t.Helper()
		if err := jobs.NewHistory(db).Record(t.Context(), jobs.Run{Module: "findings", Job: job, StartedAt: now, FinishedAt: now, Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	tick := func(d time.Duration) { // a check every five minutes, both passes every hour
		t.Helper()
		for range int(d / (5 * time.Minute)) {
			now = now.Add(5 * time.Minute)
			if stopped() {
				t.Fatalf("stopped at %s", now)
			}
		}
	}
	if stopped() {
		t.Fatal("at start")
	}
	tick(2 * time.Hour)
	pass("reconcile", jobs.StatusOK)
	pass(UrgencyJob, jobs.StatusOK)
	tick(2 * time.Hour)
	pass("reconcile", jobs.StatusError)
	pass(UrgencyJob, jobs.StatusOK)
	for range 11 { // 55 minutes: the last good pass is under three hours old
		now = now.Add(5 * time.Minute)
		if stopped() {
			t.Fatal("too soon")
		}
	}
	now = now.Add(5 * time.Minute)
	if !stopped() {
		t.Fatal("no finished pass for three hours")
	}
	now = now.Add(48 * time.Hour) // the box slept
	if stopped() {
		t.Fatal("right after a sleep")
	}
}
