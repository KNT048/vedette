package sensoractive_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

func upnpTestJob() sensorlink.UPnPJob {
	return sensorlink.UPnPJob{Targets: []sensorlink.UPnPTarget{{IP: "192.168.10.50", MAC: nasMAC, Scheme: "http", Port: 49153, Path: "/upnpdevicedesc.xml"}}}
}

// A upnp job goes only to a worker whose heartbeat said upnp; an answer for a target the job did not name is refused.
func TestUPnPOnlyToAWorkerThatSaysIt(t *testing.T) {
	t.Parallel()
	d := sa.NewDispatcher(sa.DispatcherOptions{Tick: 10 * time.Millisecond})
	ctx := t.Context()
	if _, err := d.ActiveHeartbeat(ctx, &sensorlink.ActiveHeartbeat{Version: "1", SNMP: true}); err != nil {
		t.Fatal(err)
	}
	if d.UPnPReady() {
		t.Fatal("ready for a worker that did not say upnp")
	}
	if _, err := d.RunUPnP(ctx, upnpTestJob()); !errors.Is(err, sa.ErrUPnPUnavailable) {
		t.Fatalf("%v", err)
	}
	bad := upnpTestJob()
	bad.Targets[0].Port = 9100
	if _, err := d.ActiveHeartbeat(ctx, &sensorlink.ActiveHeartbeat{Version: "1", SNMP: true, UPnP: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RunUPnP(ctx, bad); err == nil {
		t.Fatal("a print port was dispatched")
	}
	for _, answer := range []string{"192.168.10.50", "192.168.10.51"} {
		type out struct {
			a   []sensorlink.UPnPAnswer
			err error
		}
		done := make(chan out, 1)
		go func() {
			a, err := d.RunUPnP(ctx, upnpTestJob())
			done <- out{a, err}
		}()
		var job sensorlink.Job
		for job.ID == "" {
			rep, err := d.Jobs(ctx, time.Second, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, j := range rep.Jobs {
				if j.Kind == sensorlink.KindUPnP {
					job = j
				}
			}
		}
		if job.UPnP == nil || job.TimeoutS < 1 || job.TimeoutS > sensorlink.MaxUPnPSeconds {
			t.Fatalf("%+v", job)
		}
		if err := d.JobResult(ctx, job.ID, &sensorlink.JobResult{Status: "done", UPnP: []sensorlink.UPnPAnswer{{Target: answer, Outcome: sensorlink.UPnPTimeout}}}); err != nil {
			t.Fatal(err)
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		select {
		case o := <-done:
			if answer == "192.168.10.50" && (o.err != nil || len(o.a) != 1) {
				t.Errorf("%v %+v", o.err, o.a)
			}
			if answer != "192.168.10.50" && (o.err != nil || len(o.a) != 0) {
				t.Errorf("an answer for another target was kept, or refused the result: %v %+v", o.err, o.a)
			}
		case <-cctx.Done():
			t.Fatal("no end")
		}
		cancel()
	}
}
