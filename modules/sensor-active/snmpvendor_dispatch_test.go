package sensoractive_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	sa "github.com/knt048/vedette/modules/sensor-active"
	"github.com/knt048/vedette/modules/sensor-active/internal/snmptest"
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

// End to end through the Dispatcher, the mutual-TLS link and the real worker: a FortiGate that states its firmware version only in its
// own object gets a FortiOS statement from the second GET; the probe row names that GET and the stored answer keeps the vendor value.
func TestVendorObjectReachesTheAnswerAndTheStoredCopy(t *testing.T) {
	t.Parallel()
	fg := &snmptest.Agent{Community: "s3cret-community", Values: map[string]any{snmptest.SysDescr: "FortiGate-100F", snmptest.SysObjectID: snmptest.Object(".1.3.6.1.4.1.12356.101.1.10006"),
		snmptest.SysName: "fgt", "." + "1.3.6.1.4.1.12356.101.4.1.1.0": "v7.4.13,build2933,260929 (GA.M)"}}
	port := fg.Start(t)
	d := startWorker(t, func(netip.Addr, uint16) (string, uint16) { return "127.0.0.1", port })
	waitFor(t, "the vendor capability", d.SNMPVendorObjects)
	w := newSNMPWorld(t, d)
	in := v2c("s3cret-community")
	in.ReadFrom = "100.66.253.1"
	w.set("a-sw", in)
	res, err := w.svc.CheckSNMP(t.Context(), "admin@example.com", "a-sw")
	if err != nil || res.Reason != "ok" || res.Answer == nil || res.Answer.OS != "FortiOS 7.4.13" {
		t.Fatalf("%v %+v", err, res)
	}
	if w.count(`SELECT count(*) FROM sa_probe WHERE shape = 'snmp' AND flags LIKE '%one more GET of up to 6 %'`) != 1 {
		t.Error("the probe row does not name the second GET")
	}
	if w.count(`SELECT count(*) FROM sa_snmp_device WHERE asset_id = 'a-sw' AND json_extract(answer, '$.vendor."1.3.6.1.4.1.12356.101.4.1.1.0"') = 'v7.4.13,build2933,260929 (GA.M)'`) != 1 {
		t.Error("the stored answer lost the vendor value")
	}
	if len(fg.Asked()) != 2 {
		t.Errorf("asked %v", fg.Asked())
	}
}
