package sensorpassive_test

import (
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/sensorlink"
	sp "github.com/knt048/vedette/modules/sensor-passive"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

func TestSensorAndMirrorChecks(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	ctx := t.Context()
	var mu sync.Mutex
	now := pktgen.T0.Add(time.Minute)
	e.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	reg := health.NewRegistry()
	for _, c := range e.svc.HealthChecks() {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	run := func(name string) []health.Problem {
		t.Helper()
		for _, c := range reg.Checks() {
			if c.Name == name {
				p, known, err := c.Run(ctx)
				if err != nil || !known {
					t.Fatal(known, err)
				}
				return p
			}
		}
		t.Fatal("no check " + name)
		return nil
	}
	if p := run("sensor-passive/sensor"); len(p) != 0 {
		t.Fatalf("a box that was never set up: %+v", p)
	}
	beat := func(captureErr string) {
		t.Helper()
		if _, err := e.svc.PassiveHeartbeat(ctx, &sensorlink.PassiveHeartbeat{Version: "1.2.3", CaptureError: captureErr, Drops: map[string]int64{},
			Interfaces: []sensorlink.HeartbeatIface{{Name: "eth1", MAC: "02:00:00:00:00:02", Link: true, IPv4: []string{}}}}); err != nil {
			t.Fatal(err)
		}
	}
	beat("")
	if p := run("sensor-passive/sensor"); len(p) != 0 {
		t.Fatalf("online: %+v", p)
	}
	if p := run("sensor-passive/mirror"); len(p) != 0 {
		t.Fatalf("no mirror port set: %+v", p)
	}
	if err := e.svc.SetInterface(ctx, "admin@acme.example", "sn-local", "eth1", true); err != nil {
		t.Skip("this fake host has no eth1:", err)
	}
	beat("")
	if p := run("sensor-passive/mirror"); len(p) != 1 || p[0].Unknown {
		t.Fatalf("a mirror port with no packet: %+v", p)
	}
	advance(2 * time.Minute)
	if p := run("sensor-passive/sensor"); len(p) != 1 || p[0].Code != "sensor.offline" {
		t.Fatalf("silent sensor: %+v", p)
	}
	if p := run("sensor-passive/mirror"); len(p) != 1 || !p[0].Unknown {
		t.Fatalf("the sensor is the problem: %+v", p)
	}
}

// A process that has just started knows a sensor is online from the stored time only: not yet that it captures.
func TestASensorIsNotJudgedBeforeItsFirstReportToThisProcess(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	ctx := t.Context()
	if _, err := e.svc.PassiveHeartbeat(ctx, &sensorlink.PassiveHeartbeat{Version: "1.2.3", Drops: map[string]int64{},
		Interfaces: []sensorlink.HeartbeatIface{{Name: "eth1", MAC: "02:00:00:00:00:02", Link: true, IPv4: []string{}}}}); err != nil {
		t.Fatal(err)
	}
	restarted, err := sp.New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, known, err := restarted.HealthChecks()[0].Run(ctx)
	if err != nil || !known || len(p) != 1 || p[0].Code != "sensor.offline" || !p[0].Unknown {
		t.Fatalf("%+v, %v, %v", p, known, err)
	}
}
