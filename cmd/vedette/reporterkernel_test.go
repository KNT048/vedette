package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/modules/findings"
)

// An Alpine machine that runs the Vedette package reporter (osquery does not run on musl) gets the findings of the exploited kernel
// CVEs its running kernel has, end to end on the binary's wiring: the reporter's report through the osquery endpoints, the inventory,
// one match pass. Alpine names its kernel package by flavour (linux-lts), so the box knows it only from the package the reporter names
// in kernel_info, and judges it by the release that runs (uname -r), never by the package's release, which is newer after an upgrade
// until the machine restarts: the finding stays detected. Before the kernel package was the Kernel row, linux-lts was a package of its
// own name that no CVE names: no kernel finding on Alpine at all.
func TestReporterKernel_AlpineRunningKernelGetsItsKEVFinding(t *testing.T) {
	t.Parallel()
	var skew atomic.Int64
	s := newStackWith(t, func(d *deps) { d.Clock = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) } })
	s.module("agent-intake", true)
	ctx := t.Context()
	const cve = "CVE-2024-1086" // nf_tables use-after-free: fixed in the 6.1 branch at 6.1.76
	recent := time.Now().AddDate(0, -2, 0)
	s.kevAdded(cve, "Linux", "Kernel", recent)
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, cve, recent, 7.8); err != nil {
			return err
		}
		return seedRange(ctx, tx, cve, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "6.1", "", "", "6.1.76")
	})
	if err != nil {
		t.Fatal(err)
	}
	_, secret, err := s.d.AgentIntake.IssueToken(ctx, "admin@acme.example", "routers", 7)
	if err != nil {
		t.Fatal(err)
	}
	const addr, mac = "192.0.2.30", "52:54:00:aa:bb:30"
	post := func(path string, body any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, server.Prefix+path, bytes.NewReader(raw))
		r.RemoteAddr = addr + ":40000"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.idle()
		s.h.ServeHTTP(w, r)
		s.idle()
		var out map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["node_invalid"] == true {
			t.Fatalf("POST %s: %d %s", path, w.Code, w.Body)
		}
		return out
	}
	enrolled := post("/intake/osquery/enroll", map[string]any{"enroll_secret": secret, "host_identifier": "alpine-router",
		"host_details": map[string]any{"os_version": map[string]any{"platform": "alpine"}, "system_info": map[string]any{"hostname": "alpine-router"}}})
	key, _ := enrolled["node_key"].(string)
	snap := func(name string, rows ...map[string]string) map[string]any {
		return map[string]any{"name": name, "action": "snapshot", "snapshot": rows}
	}
	// report is one run of the reporter: its config fetch, then its full report with the running kernel, the package that owns its
	// modules ("" once an upgrade removed them) and the installed linux-lts.
	report := func(uname, owner, installed string) {
		t.Helper()
		post("/intake/osquery/config", map[string]any{"node_key": key, "reporter": "2"})
		post("/intake/osquery/log", map[string]any{"node_key": key, "log_type": "result", "data": []any{
			snap("os_version", map[string]string{"name": "Alpine Linux", "version": "3.23.2", "platform": "alpine", "arch": "x86_64"}),
			snap("interfaces", map[string]string{"mac": mac, "address": addr}),
			snap("kernel_info", map[string]string{"version": uname, "package": owner}),
			snap("apk_packages", map[string]string{"name": "linux-lts", "version": installed, "arch": "x86_64", "origin": "linux-lts"},
				map[string]string{"name": "linux-firmware-none", "version": "20251125-r0", "arch": "x86_64", "origin": "linux-firmware"},
				map[string]string{"name": "openssh-server", "version": "10.2_p1-r1", "arch": "x86_64", "origin": "openssh"}),
		}})
		if err := findingsJobs(*s.d)[0].Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// open is the line of the open findings of the CVE, their number, and whether one of them is only held open (the match no longer
	// detects it: what a Kernel row at the upgraded package's release would give).
	open := func() (on string, n int, held bool) {
		t.Helper()
		id, ok := mustAddressMap(t, s)[addr]
		if !ok {
			t.Fatal("no device for the machine")
		}
		recs, err := s.d.Findings.List(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		names, err := softwareNames(s, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.CVE == cve && r.Row.Open() {
				on, n = names[r.SoftwareID], n+1
				held = held || slices.ContainsFunc(r.History, func(h findings.HistoryEntry) bool { return h.Action == "held" })
			}
		}
		return on, n, held
	}

	report("6.1.50-0-lts", "linux-lts", "6.1.50-r0")
	if on, n, held := open(); n != 1 || on != "Kernel" || held {
		t.Fatalf("running 6.1.50: %d open findings of %s on %q (held %v), want one on the Kernel line", n, cve, on, held)
	}
	// apk upgraded the kernel package (its 6.1.50 modules are gone, so the reporter names no owner); the machine has not restarted:
	// it still runs 6.1.50
	skew.Add(int64(6 * time.Minute))
	report("6.1.50-0-lts", "", "6.1.80-r0")
	if on, n, held := open(); n != 1 || on != "Kernel" || held {
		t.Fatalf("upgraded, not restarted: %d open findings on %q (held %v), want the running kernel's still detected", n, on, held)
	}
}

// mustAddressMap is the inventory's address → device id map.
func mustAddressMap(t *testing.T, s *stack) map[string]string {
	t.Helper()
	m, err := s.d.Inventory.AddressMap(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return m
}
