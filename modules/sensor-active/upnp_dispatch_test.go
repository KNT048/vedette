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

// Every way a job can end before the worker took it is "not sent" (ErrUPnPUnavailable): a job out of the grammar, a context already
// ended, a context that ends while the job waits for its pickup. Once the worker took it, an end is not.
func TestUPnPNotSentUntilTheWorkerTookIt(t *testing.T) {
	t.Parallel()
	d := sa.NewDispatcher(sa.DispatcherOptions{Tick: 10 * time.Millisecond})
	if _, err := d.ActiveHeartbeat(t.Context(), &sensorlink.ActiveHeartbeat{Version: "1", UPnP: true}); err != nil {
		t.Fatal(err)
	}
	bad := upnpTestJob()
	bad.Targets = append(bad.Targets, bad.Targets[0]) // one address twice
	if _, err := d.RunUPnP(t.Context(), bad); !errors.Is(err, sa.ErrUPnPUnavailable) {
		t.Errorf("out of the grammar: %v", err)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.RunUPnP(gone, upnpTestJob()); !errors.Is(err, sa.ErrUPnPUnavailable) {
		t.Errorf("an ended context: %v", err)
	}
	waiting, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond) // nobody polls: the job waits, then its context ends
	defer cancel2()
	if _, err := d.RunUPnP(waiting, upnpTestJob()); !errors.Is(err, sa.ErrUPnPUnavailable) {
		t.Errorf("ended while waiting for the pickup: %v", err)
	}
	taken, cancel3 := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := d.RunUPnP(taken, upnpTestJob()); done <- err }()
	for got := false; !got; {
		rep, err := d.Jobs(t.Context(), time.Second, nil)
		if err != nil {
			t.Fatal(err)
		}
		got = len(rep.Jobs) == 1
	}
	cancel3() // the worker has it: whatever ends it now, the GETs may have gone out
	go func() { _, _ = d.Jobs(t.Context(), time.Second, nil) }()
	if err := <-done; err == nil || errors.Is(err, sa.ErrUPnPUnavailable) {
		t.Errorf("ended after the pickup: %v", err)
	}
}
