package main

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/sensorlink"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// Every check the box wires registers (each code is in the catalogue, no name twice) and reads a new box without failing and
// without finding a problem.
func TestWiringTheSystemLogChecksRegisterAndAQuietBoxHasNoProblem(t *testing.T) {
	s := newStackWith(t, func(d *deps) { d.DataDir = t.TempDir() })
	reg, err := healthChecks(t.Context(), *s.d, healthParts{})
	if err != nil {
		t.Fatal(err)
	}
	s.idle()
	checks := reg.Checks()
	if len(checks) < 40 {
		t.Fatalf("%d checks registered", len(checks))
	}
	box := healthBox{d: s.d} // a container-only install with no sensor: the parts that are not there are not read
	var covered []health.Code
	for _, c := range checks {
		covered = append(covered, c.Codes...)
		if c.Module != "core" && !box.Enabled(c.Module) || slices.ContainsFunc(c.Needs, func(n health.Need) bool { return !box.Installed(n) }) {
			continue
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30e9)
		problems, _, err := c.Run(ctx)
		cancel()
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
		}
		for _, p := range problems {
			if !p.Unknown {
				t.Errorf("%s reports %s on a new box: %s %s", c.Name, p.Code, p.Object, p.Detail)
			}
		}
	}
	t.Logf("%d checks, %d codes", len(checks), len(covered))
}

// That a scan worker reported once is known after a restart: a worker that then stays away is a problem, not a part the
// box does not have.
func TestAScanWorkerThatReportedOnceIsStillExpectedAfterARestart(t *testing.T) {
	s := newStackWith(t, func(d *deps) {
		d.DataDir = t.TempDir()
		d.SensorDispatcher = sensoractive.NewDispatcher(sensoractive.DispatcherOptions{})
	})
	box := healthBox{d: s.d, scannerSeen: &atomic.Bool{}}
	if box.Installed(health.NeedScanner) {
		t.Fatal("nothing has reported")
	}
	if _, err := s.d.SensorDispatcher.ActiveHeartbeat(t.Context(), &sensorlink.ActiveHeartbeat{Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if !box.Installed(health.NeedScanner) {
		t.Fatal("it reported")
	}
	if seen, err := health.Marked(t.Context(), s.d.DB, scannerMark); err != nil || seen == "" {
		t.Fatal(seen, err)
	}
	restarted := healthBox{d: s.d, scannerSeen: &atomic.Bool{}}
	restarted.d.SensorDispatcher = sensoractive.NewDispatcher(sensoractive.DispatcherOptions{})
	seen, err := health.Marked(t.Context(), s.d.DB, scannerMark)
	if err != nil {
		t.Fatal(err)
	}
	restarted.scannerSeen.Store(seen != "")
	if !restarted.Installed(health.NeedScanner) {
		t.Fatal("forgotten")
	}
}
