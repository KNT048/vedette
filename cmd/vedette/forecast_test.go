package main

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/knt048/vedette/core/exec/exectest"
)

// GET /runs/forecast over the binary's real wiring: the role of each action is its press's, a refusal is the press's own answer (the same
// code and the same words), a press and its forecast agree on the sentence of a queued run, and a forecast writes nothing.
func TestRunsForecast(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	forecast := func(user, query string) (int, map[string]any) {
		s.t.Helper()
		return s.do("GET", "/runs/forecast?"+query, user, "")
	}
	press := func(body string) (int, map[string]any) {
		s.t.Helper()
		return s.do("POST", "/scanning/engines/nmap-discovery/run", "admin", body)
	}
	message := func(out map[string]any) string {
		s.t.Helper()
		e, _ := out["error"].(map[string]any)
		m, _ := e["message"].(string)
		return m
	}
	for _, c := range []struct{ user, query string }{
		{"viewer", "action=lan_sweep"}, {"viewer", "action=external_scan&subject_id=t-1"},
		{"operator", "action=lan_sweep"}, {"operator", "action=device_check&subject_id=a-1"}, {"operator", "action=snmp_read&subject_id=a-1"},
	} {
		if code, _ := forecast(c.user, c.query); code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403 (the role of the press)", c.user, c.query, code)
		}
	}
	if code, out := forecast("admin", "action=device_check"); code != http.StatusBadRequest || errCodeOf(out) != "invalid" {
		t.Errorf("a check with no device: %d %v", code, out)
	}

	// each refusal of the press is the forecast's refusal: discovery off, the module off, then the scanner missing
	refusal := func(what, query, body, code string) {
		t.Helper()
		pressCode, pressed := press(body)
		got, f := forecast("admin", query)
		if got != http.StatusOK || f["starts"] != "refused" || f["reason"] != code || errCodeOf(pressed) != code || pressCode == http.StatusAccepted || f["message"] != message(pressed) || f["message"] == "" {
			t.Errorf("%s: the forecast %d %v, the press %d %v", what, got, f, pressCode, pressed)
		}
	}
	refusal("discovery off", "action=lan_sweep", `{}`, "engine_off")
	refusal("discovery off, a device", "action=device_check&subject_id=192.168.10.20", `{"targets":["192.168.10.20"]}`, "engine_off")
	s.module("sensor-active", false)
	refusal("module off", "action=lan_sweep", `{}`, "module_off")
	s.module("sensor-active", true)
	s.saveScope(t)
	refusal("no scan container", "action=lan_sweep", `{}`, "scanner_unavailable")
	if code, f := forecast("operator", "action=vuln_check&subject_id=a-1"); code != http.StatusOK || f["starts"] != "refused" || f["reason"] != "module_off" {
		t.Errorf("a vulnerability check with the scan module off: %d %v", code, f)
	}
	if code, f := forecast("operator", "action=external_scan&subject_id=t-1"); code != http.StatusOK || f["starts"] != "refused" || f["reason"] != "module_off" {
		t.Errorf("an external scan with the exposure module off: %d %v", code, f)
	}

	// nmap is a script that does not end by itself: the first check holds place 0, a sweep takes the people place, and a third run waits
	slow := filepath.Join(t.TempDir(), "nmap")
	exectest.WriteScript(t, slow, "#!/bin/sh\nsleep 30\n")
	svc, err := newLocalSensorActive(*s.d, slow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	saMu.Lock()
	saServices[s.d.DB] = svc
	saMu.Unlock()
	s.seen(t, "192.168.10.20", "aa:bb:cc:00:00:20", "server")
	s.seen(t, "192.168.10.21", "aa:bb:cc:00:00:21", "server")
	s.seen(t, "192.168.10.22", "aa:bb:cc:00:00:22", "server")
	refusal("a device nobody knows", "action=device_check&subject_id=192.168.10.77", `{"targets":["192.168.10.77"]}`, "unknown_device")
	counts := func() [3]int {
		return [3]int{s.count(`SELECT count(*) FROM core_run`), s.count(`SELECT count(*) FROM core_audit`), s.count(`SELECT count(*) FROM core_run_log`)}
	}
	before := counts()
	if code, f := forecast("admin", "action=device_check&subject_id=192.168.10.20"); code != http.StatusOK || f["starts"] != "now" || f["message"] != "" || f["reason"] != nil {
		t.Fatalf("a free scanner: %d %v", code, f)
	}
	if counts() != before {
		t.Fatalf("runs, audit rows and log lines %v before, %v after a forecast", before, counts())
	}
	code, first := press(`{"targets":["192.168.10.20"]}`)
	if code != http.StatusAccepted {
		t.Fatalf("the first check: %d %v", code, first)
	}
	eventually(t, "the check runs", func() bool {
		return s.count(`SELECT count(*) FROM core_run WHERE id = ? AND status = 'running'`, first["id"]) == 1
	})
	// the same device again: the forecast waits for the check it has, with the words the press answers with
	code, f := forecast("admin", "action=device_check&subject_id=192.168.10.20")
	pressCode, again := press(`{"targets":["192.168.10.20"]}`)
	if code != http.StatusOK || f["starts"] != "after" || f["reason"] != "same_device" || pressCode != http.StatusAccepted || again["id"] != first["id"] {
		t.Fatalf("the same device: forecast %d %v, press %d %v", code, f, pressCode, again)
	}
	if after, _ := f["after_run"].(map[string]any); after["id"] != first["id"] || f["message"] != again["progress"].(map[string]any)["message"] {
		t.Fatalf("the forecast %v, the press answers %v", f, again["progress"])
	}
	// a sweep takes the people place beside the check
	if code, f = forecast("admin", "action=lan_sweep"); code != http.StatusOK || f["starts"] != "now" {
		t.Fatalf("the people place is free: %d %v", code, f)
	}
	code, sweep := press(`{}`)
	if code != http.StatusAccepted {
		t.Fatalf("the sweep: %d %v", code, sweep)
	}
	eventually(t, "the sweep runs beside the check", func() bool {
		return s.count(`SELECT count(DISTINCT slot) FROM core_run WHERE id IN (?, ?) AND status = 'running' AND slot IS NOT NULL`, first["id"], sweep["id"]) == 2
	})
	// both places are held: a check of another device waits, the forecast says behind which and the press then says the same sentence
	code, f = forecast("admin", "action=device_check&subject_id=192.168.10.21")
	if code != http.StatusOK || f["starts"] != "after" || f["reason"] != "engine_full" || f["after_run"] == nil || f["message"] == "" {
		t.Fatalf("both places held: %d %v", code, f)
	}
	before = counts()
	for range 3 {
		forecast("admin", "action=device_check&subject_id=192.168.10.21")
	}
	if counts() != before {
		t.Fatalf("runs, audit rows and log lines %v before, %v after forecasts", before, counts())
	}
	code, third := press(`{"targets":["192.168.10.21"]}`)
	if code != http.StatusAccepted || third["queued"] != true || third["progress"].(map[string]any)["message"] != f["message"] {
		t.Fatalf("the press answers %d %v, the forecast said %q", code, third, f["message"])
	}
	s.module("sensor-active", false) // ends every run the test started
	if err := svc.WaitManual(t.Context()); err != nil {
		t.Fatal(err)
	}
}
