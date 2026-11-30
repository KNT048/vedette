package core_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules"
	"github.com/knt048/vedette/modules/core"
)

// An engine switched on but Idle (OpenVAS on by default before any target may use it) shows its switch on and holds no memory:
// reserved_mb counts core and the engines that hold memory now, not the idle one.
func TestScanning_AnIdleEngineHoldsNoMemory(t *testing.T) {
	t.Parallel()
	db := migrated(t)
	log := slog.New(slog.DiscardHandler)
	reg, err := modreg.New(t.Context(), modreg.Config{DB: db, Audit: audit.New(nil), Manifests: modules.Manifests, Version: "test", Log: log})
	if err != nil {
		t.Fatal(err)
	}
	status := func(st core.EngineStatus) func(context.Context) (core.EngineStatus, error) {
		return func(context.Context) (core.EngineStatus, error) { return st, nil }
	}
	engines := []core.ScanEngine{
		{ID: "honeypot", Group: "traps", Module: "honeypot", Switch: core.SwitchModule, Cost: core.EngineCost{RAMMB: ptr(256), While: core.CostWhileOn},
			Status: status(core.EngineStatus{Enabled: true, State: core.EngineReady})},
		{ID: "openvas", Group: "vuln", Module: "exposure", Switch: core.SwitchOwn, Cost: core.EngineCost{RAMMB: ptr(4000), While: core.CostWhileOn},
			Status: status(core.EngineStatus{Enabled: true, Idle: true, State: core.EngineOff, Reason: "waiting"})},
	}
	h, err := core.NewScanningHandlers(core.ScanningConfig{DB: db, Reg: reg, Audit: audit.New(nil), Log: log, Safety: &fakeSafety{}, Engines: engines,
		Discovery: &fakeRunner{db: db}, TimeZone: func(context.Context) string { return "UTC" }, MemoryMB: func() (int, bool) { return 7680, true }})
	if err != nil {
		t.Fatal(err)
	}
	s := &stack{t: t, db: db, reg: reg}
	if s.h, err = server.New(server.Config{API: scanningComposite{Fallback: server.Fallback{Log: log}, ScanningHandlers: h}, Auth: &servertest.Auth{Users: servertest.StandardUsers()}, Modules: reg, Log: log}); err != nil {
		t.Fatal(err)
	}
	_, page := s.call("GET", "/scanning", "viewer", "")
	if got, want := page["box"].(map[string]any)["reserved_mb"], float64(core.CoreMemoryMB+256); got != want {
		t.Fatalf("reserved_mb = %v, want %v (core and the honeypot; the idle OpenVAS holds nothing)", got, want)
	}
	if o := engineOf(t, page, "openvas"); o["enabled"] != true || o["state"] != "off" {
		t.Fatalf("openvas = %v", o)
	}
}
