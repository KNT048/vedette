package agentintake_test

import (
	"testing"
	"time"
)

// A Windows machine gives every answer of the first report, its update revision and the hostname mark included: the node stores them
// all (the stored list fits its column), its device is approved the first time and the node marked done at once, and the config goes
// back to the hourly schedule. Before, the seven answers made a list longer than the column allows, the update failed on every request
// of the first hour and the approval was asked again at each one.
func TestContract_AWindowsFirstReportIsStoredWhole(t *testing.T) {
	w := newWorld(t)
	_, secret := w.token("pc", 7)
	key := w.enroll(secret, "pc-01", peerA)
	osv := snap("os_version", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "major": "10", "minor": "0", "build": "22631", "platform": "windows", "arch": "64-bit"})
	rev := snap("os_revision", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "revision": "4460", "arch": "64-bit"})
	progs := snap("programs", map[string]string{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov"})
	ports := snap("listening_ports_windows", map[string]string{"port": "3389", "protocol": "6", "address": "0.0.0.0", "name": "svchost.exe"})
	// the enrolment's host name goes in with the first request (no system_info yet), then everything else
	if lr := w.post("/intake/osquery/log", peerA, logBody(key, snap("interfaces", ifaceRow(macA, peerA)), osv, rev)); lr.code != 200 {
		t.Fatalf("first log: %d %s", lr.code, lr.raw)
	}
	w.clock.Advance(time.Minute)
	lr := w.post("/intake/osquery/log", peerA, logBody(key, osv, rev, progs, ports,
		snap("system_info", map[string]string{"hostname": "pc-01", "hardware_vendor": "Dell Inc.", "hardware_model": "OptiPlex 7010"})))
	if lr.code != 200 {
		t.Fatalf("second log: %d %s", lr.code, lr.raw)
	}
	if n := w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE approved_at IS NOT NULL`); n != 1 {
		t.Fatalf("the node is not marked approved: %d", n)
	}
	wantIntervals(t, "first report complete", w.intervals(key), map[string]float64{"os_version": 3600, "system_info": 3600, "interfaces": 3600,
		"programs": 3600, "os_revision": 3600, "listening_ports_windows": 3600})
	if n := w.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.approve_enrolled'`); n != 1 {
		t.Fatalf("approval audit rows: %d, want 1", n)
	}
	// the next request asks nothing again
	w.clock.Advance(time.Minute)
	if lr := w.post("/intake/osquery/log", peerA, logBody(key, osv, rev, progs)); lr.code != 200 {
		t.Fatalf("third log: %d %s", lr.code, lr.raw)
	}
	if n := w.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.approve_enrolled'`); n != 1 {
		t.Fatalf("approval audit rows after another report: %d, want 1", n)
	}
}
