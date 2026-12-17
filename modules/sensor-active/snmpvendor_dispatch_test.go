package sensoractive_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
)

// Core allows the second GET of vendor objects only to a worker whose heartbeat says snmp_vendor: the protocol is strict both ways, so a
// field an older worker does not know would be refused there. An answer with vendor values for a job that did not allow them is
// refused here.
func TestVendorObjectsOnlyToAWorkerThatAnnouncedThem(t *testing.T) {
	t.Parallel()
	job := sensorlink.SNMPJob{Rate: 10, VendorObjects: true,
		Targets: []sensorlink.SNMPTarget{{IP: "192.168.10.20", Credential: sensorlink.SNMPCredential{Version: "v2c", Community: "c"}}}}
	for _, c := range []struct {
		name   string
		beat   sensorlink.ActiveHeartbeat
		allows bool
	}{
		{"an older worker", sensorlink.ActiveHeartbeat{Version: "1.0.0", SNMP: true}, false},
		{"a worker that announced it", sensorlink.ActiveHeartbeat{Version: "1.0.0", SNMP: true, SNMPVendor: true}, true},
		{"the capability without snmp is no capability", sensorlink.ActiveHeartbeat{Version: "1.0.0", SNMPVendor: true}, false},
	} {
		d := sa.NewDispatcher(sa.DispatcherOptions{Tick: 10 * time.Millisecond})
		hb := c.beat
		if _, err := d.ActiveHeartbeat(t.Context(), &hb); err != nil {
			t.Fatal(err)
		}
		if got := d.SNMPVendorObjects(); got != c.allows {
			t.Errorf("%s: SNMPVendorObjects %v", c.name, got)
		}
		if !c.beat.SNMP {
			continue
		}
		type out struct {
			a   []sensorlink.SNMPAnswer
			err error
		}
		ch := make(chan out, 1)
		go func() { a, err := d.RunSNMP(t.Context(), job); ch <- out{a, err} }()
		rep, _ := d.Jobs(t.Context(), 5*time.Second, nil)
		if len(rep.Jobs) != 1 || rep.Jobs[0].SNMP.VendorObjects != c.allows {
			t.Fatalf("%s: jobs %+v", c.name, rep.Jobs)
		}
		raw, err := json.Marshal(rep.Jobs[0])
		if err != nil || strings.Contains(string(raw), "vendor_objects") != c.allows {
			t.Errorf("%s: the job on the wire is %s", c.name, raw)
		}
		answer := sensorlink.SNMPAnswer{Target: "192.168.10.20", Status: "ok", Values: sensorlink.SNMPValues{SysObjectID: ".1.3.6.1.4.1.12356.101.1.1000",
			Vendor: map[string]string{"1.3.6.1.4.1.12356.101.4.1.1.0": "v7.4.13,build2933,260929 (GA.M)"}}}
		_ = d.JobResult(t.Context(), rep.Jobs[0].ID, &sensorlink.JobResult{Status: "done", SNMP: []sensorlink.SNMPAnswer{answer}})
		o := <-ch
		switch {
		case c.allows && (o.err != nil || len(o.a) != 1 || len(o.a[0].Values.Vendor) != 1):
			t.Errorf("%s: %+v", c.name, o)
		case !c.allows && !errors.Is(o.err, sa.ErrResultRejected):
			t.Errorf("%s: vendor values on a job that did not allow them: %+v", c.name, o)
		}
	}
}
