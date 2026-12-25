package worker_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-active/internal/snmptest"
)

// The second GET of vendor objects: sent only when the job allows it, the first GET was answered and the answer's sysObjectID is in the
// fixed table; one attempt of one second; whatever goes wrong keeps the first answer whole. Every agent here is on loopback.

const (
	fgVersion  = ".1.3.6.1.4.1.12356.101.4.1.1.0"
	dsmVersion = ".1.3.6.1.4.1.6574.1.5.3.0"
	dsmModel   = ".1.3.6.1.4.1.6574.1.5.1.0"
)

func vendorJob(id string, targets ...sensorlink.SNMPTarget) sensorlink.Job {
	j := snmpJob(id, targets...)
	j.SNMP.VendorObjects = true
	return j
}

// a FortiGate's answer to the first GET with its FortiOS version object also served.
func fortigateWithVersion() map[string]any {
	v := fortigate()
	v[fgVersion] = "v7.4.13,build2933,260929 (GA.M)"
	return v
}

func asked(a *snmptest.Agent) [][]string { return a.Asked() }

func TestVendorSecondGetIsSentOnlyWhenTheJobAsksAndTheIdIsInTheTable(t *testing.T) {
	t.Parallel()
	fg := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion()}
	plain := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion()}
	sw := &snmptest.Agent{Community: "c0mmunity", Values: juniper()}
	r := startSNMP(t, map[string]*snmptest.Agent{"192.168.10.20": fg, "192.168.10.21": plain, "192.168.10.22": sw})

	r.core.push(vendorJob(strings.Repeat("a", 32), tgt("192.168.10.20", v2c("c0mmunity")), tgt("192.168.10.22", v2c("c0mmunity"))))
	got := r.core.next(t)
	if len(got.res.SNMP) != 2 {
		t.Fatalf("result %+v", got.res)
	}
	f := got.res.SNMP[0]
	if f.Status != sensorlink.SNMPStatusOK || f.Values.EntModel != "FGT_1500D" || f.Values.Vendor[strings.TrimPrefix(fgVersion, ".")] != "v7.4.13,build2933,260929 (GA.M)" || len(f.Values.Vendor) != 1 {
		t.Errorf("the FortiGate: %+v", f)
	}
	if a := asked(fg); len(a) != 2 || len(a[0]) != 8 || !slices.Equal(a[1], []string{fgVersion}) {
		t.Errorf("the FortiGate was asked %v: the first GET of 8 objects, then the one version object", a)
	}
	if s := got.res.SNMP[1]; s.Values.Vendor != nil || sw.Requests() != 1 {
		t.Errorf("a Juniper is in no row: %+v after %d requests", s, sw.Requests())
	}

	// the same agent, the job does not ask: one GET, no key
	r.core.push(snmpJob(strings.Repeat("b", 32), tgt("192.168.10.21", v2c("c0mmunity"))))
	got = r.core.next(t)
	if p := got.res.SNMP[0]; p.Status != sensorlink.SNMPStatusOK || p.Values.Vendor != nil || plain.Requests() != 1 {
		t.Errorf("without vendor_objects: %+v after %d requests", p, plain.Requests())
	}
}

func TestVendorNoSecondGetAfterARefusedFirstGet(t *testing.T) {
	t.Parallel()
	old := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion(), ErrorStatus: gosnmp.NoSuchName}
	r := startSNMP(t, map[string]*snmptest.Agent{"192.168.1.9": old})
	r.core.push(vendorJob(strings.Repeat("c", 32), tgt("192.168.1.9", v2c("c0mmunity"))))
	got := r.core.next(t)
	if a := got.res.SNMP[0]; a.Status != sensorlink.SNMPStatusOK || a.Values.Vendor != nil || old.Requests() != 2 {
		t.Fatalf("%+v after %d requests: the system-group fallback is the last request", a, old.Requests())
	}
}

// An agent that drops the second PDU, or answers it with tooBig or noSuchName, keeps the first answer whole, and the second GET is
// never repeated.
func TestVendorSecondGetFailureKeepsTheFirstAnswer(t *testing.T) {
	t.Parallel()
	onlyVendor := func(asked []string) bool { return len(asked) == 1 && asked[0] == fgVersion }
	silent := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion(), Drop: onlyVendor}
	tooBig := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion(), Fail: func(a []string) gosnmp.SNMPError {
		if onlyVendor(a) {
			return gosnmp.TooBig
		}
		return gosnmp.NoError
	}}
	noName := &snmptest.Agent{Community: "c0mmunity", Values: fortigateWithVersion(), Fail: func(a []string) gosnmp.SNMPError {
		if onlyVendor(a) {
			return gosnmp.NoSuchName
		}
		return gosnmp.NoError
	}}
	r := startSNMP(t, map[string]*snmptest.Agent{"192.168.1.1": silent, "192.168.1.2": tooBig, "192.168.1.3": noName})
	r.core.push(vendorJob(strings.Repeat("d", 32), tgt("192.168.1.1", v2c("c0mmunity")), tgt("192.168.1.2", v2c("c0mmunity")), tgt("192.168.1.3", v2c("c0mmunity"))))
	got := r.core.next(t)
	if len(got.res.SNMP) != 3 {
		t.Fatalf("result %+v", got.res)
	}
	for i, a := range got.res.SNMP {
		if a.Status != sensorlink.SNMPStatusOK || a.Values.EntModel != "FGT_1500D" || a.Values.SysName != "FGT-HQ" || a.Values.Vendor != nil {
			t.Errorf("target %d: %+v", i, a)
		}
	}
	for i, a := range []*snmptest.Agent{silent, tooBig, noName} {
		if a.Requests() != 2 {
			t.Errorf("agent %d got %d requests: the second GET must be sent once", i, a.Requests())
		}
	}
}

// A Synology DiskStation answers with its Net-SNMP agent's number: both of its objects are asked of any Net-SNMP agent, in one GET
// with the objects of the other systems that run that agent; a v3 read costs the discovery, the GET and the second GET.
func TestVendorNetSNMPAgentIsAskedForSynologysObjects(t *testing.T) {
	t.Parallel()
	values := map[string]any{snmptest.SysDescr: "Linux DiskStation 4.4.302+ #69057 SMP", snmptest.SysObjectID: snmptest.Object(".1.3.6.1.4.1.8072.3.2.10"), snmptest.SysName: "DiskStation",
		dsmVersion: "DSM 7.2.1-69057 Update 5", dsmModel: "DS918+"}
	nas := &snmptest.Agent{Values: values, V3: &gosnmp.UsmSecurityParameters{UserName: "vedette", AuthenticationProtocol: gosnmp.SHA,
		AuthenticationPassphrase: "auth-pass-1", PrivacyProtocol: gosnmp.NoPriv}}
	r := startSNMP(t, map[string]*snmptest.Agent{"10.0.0.9": nas})
	cred := sensorlink.SNMPCredential{Version: sensorlink.SNMPv3, User: "vedette", Auth: sensorlink.SNMPAuthSHA, AuthPass: "auth-pass-1"}
	r.core.push(vendorJob(strings.Repeat("e", 32), tgt("10.0.0.9", cred)))
	got := r.core.next(t)
	a := got.res.SNMP[0]
	if a.Status != sensorlink.SNMPStatusOK || a.Values.Vendor["1.3.6.1.4.1.6574.1.5.3.0"] != "DSM 7.2.1-69057 Update 5" || a.Values.Vendor["1.3.6.1.4.1.6574.1.5.1.0"] != "DS918+" {
		t.Fatalf("%+v", a)
	}
	var vendor [][]string
	for _, q := range nas.Asked() {
		if slices.Contains(q, dsmVersion) {
			vendor = append(vendor, q)
		}
	}
	if len(vendor) != 1 || !slices.Equal(vendor[0], []string{dsmVersion, dsmModel, ".1.3.6.1.4.1.2620.1.6.4.1.0",
		".1.3.6.1.4.1.890.1.15.3.1.6.0", ".1.3.6.1.4.1.48690.1.6.0"}) {
		t.Errorf("asked %v", nas.Asked())
	}
	if nas.Requests() != 3 {
		t.Errorf("a v3 read is the discovery, the GET and the second GET: %d requests", nas.Requests())
	}
}

// The worker answers only the objects it asked: a value the agent adds for another object is not kept.
func TestVendorKeepsOnlyWhatWasAsked(t *testing.T) {
	t.Parallel()
	v := fortigateWithVersion()
	v[".1.3.6.1.4.1.12356.101.4.1.2.0"] = "something else"
	fg := &snmptest.Agent{Community: "c0mmunity", Values: v}
	r := startSNMP(t, map[string]*snmptest.Agent{"192.168.1.1": fg})
	r.core.push(vendorJob(strings.Repeat("f", 32), tgt("192.168.1.1", v2c("c0mmunity"))))
	got := r.core.next(t)
	if a := got.res.SNMP[0]; len(a.Values.Vendor) != 1 {
		t.Errorf("%+v", a.Values.Vendor)
	}
}

func TestHeartbeatSaysSNMPVendor(t *testing.T) {
	t.Parallel()
	r := startSNMP(t, nil)
	select {
	case hb := <-r.core.beats:
		if !hb.SNMPVendor {
			t.Errorf("heartbeat %+v", hb)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no heartbeat")
	}
}
