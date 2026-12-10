package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
)

// The running kernel of a machine that runs the Vedette package reporter (Alpine, Arch: osquery does not run there), end to end on
// the binary's wiring: the reporter's runs through the osquery endpoints, the inventory, one match pass after each run. Alpine and
// Arch name their kernel package by flavour (linux-lts, linux), so the box knows it only from the package the reporter names in
// kernel_info; its Kernel row is the upstream stable release the machine runs (uname -r), which NVD's ranges judge both ways: a
// finding opens while the running kernel is affected, stays after an upgrade the machine has not restarted into, and closes once it
// runs the fixed release. Alpine's secdb (fixed apk releases of the package) never speaks for it.

// reporterBox is a box of the binary's wiring with agent-intake on and a clock the test moves.
type reporterBox struct {
	t      *testing.T
	s      *stack
	skew   *atomic.Int64
	secret string
}

func newReporterBox(t *testing.T) *reporterBox {
	t.Helper()
	skew := &atomic.Int64{}
	s := newStackWith(t, func(d *deps) { d.Clock = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) } })
	s.module("agent-intake", true)
	_, secret, err := s.d.AgentIntake.IssueToken(t.Context(), "admin@acme.example", "routers", 7)
	if err != nil {
		t.Fatal(err)
	}
	return &reporterBox{t: t, s: s, skew: skew, secret: secret}
}

// exploitedKernelCVE stores a CISA entry of the Linux kernel with NVD's range [from, fixed) of linux_kernel.
func (b *reporterBox) exploitedKernelCVE(cve, from, fixed string) {
	b.t.Helper()
	b.s.kevAdded(cve, "Linux", "Kernel", time.Now().AddDate(0, -2, 0))
	kernelRange(b.t, b.s, cve, from, fixed)
}

// kernelRange stores NVD's answer for cve with its range [from, fixed) of linux_kernel.
func kernelRange(t *testing.T, s *stack, cve, from, fixed string) {
	t.Helper()
	ctx := t.Context()
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -2, 0), 7.8); err != nil {
			return err
		}
		return seedRange(ctx, tx, cve, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", from, "", "", fixed)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// exploitedNamedByNVD stores a CVE exploited by a researcher's word only (no CISA entry, so no list names the product): it reaches a
// row only through NVD's range [from, fixed) of linux_kernel, the path that asks whether the row is a distribution's build.
func exploitedNamedByNVD(t *testing.T, s *stack, cve, from, fixed string) {
	t.Helper()
	kernelRange(t, s, cve, from, fixed)
	s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES (?1, 'exploited', 'rapid7-blog', ?2, ?2, ?2, 1)`,
		cve, time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
}

// reporterMachine is one machine running the reporter.
type reporterMachine struct {
	b         *reporterBox
	addr, key string
	os        map[string]string
	list      string // apk_packages or pacman_packages
}

func (b *reporterBox) machine(host, addr string, os map[string]string, list string) *reporterMachine {
	m := &reporterMachine{b: b, addr: addr, os: os, list: list}
	out := m.post("/intake/osquery/enroll", map[string]any{"enroll_secret": b.secret, "host_identifier": host,
		"host_details": map[string]any{"os_version": map[string]any{"platform": os["platform"]}, "system_info": map[string]any{"hostname": host}}})
	m.key, _ = out["node_key"].(string)
	return m
}

func (m *reporterMachine) post(path string, body any) map[string]any {
	t := m.b.t
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, server.Prefix+path, bytes.NewReader(raw))
	r.RemoteAddr = m.addr + ":40000"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.b.s.idle()
	m.b.s.h.ServeHTTP(w, r)
	m.b.s.idle()
	var out map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["node_invalid"] == true {
		t.Fatalf("POST %s: %d %s", path, w.Code, w.Body)
	}
	return out
}

// run is one run of the reporter, six minutes after the last (past the source window): its config fetch, then its full report with
// the running kernel, the package that owns its modules ("" once an upgrade removed them) and the installed packages, as the reporter
// shapes its events; then one match pass.
func (m *reporterMachine) run(uname, owner string, pkgs ...map[string]string) {
	t := m.b.t
	t.Helper()
	m.b.skew.Add(int64(6 * time.Minute))
	snap := func(name string, rows ...map[string]string) map[string]any {
		return map[string]any{"name": name, "action": "snapshot", "snapshot": rows}
	}
	m.post("/intake/osquery/config", map[string]any{"node_key": m.key, "reporter": "2"})
	m.post("/intake/osquery/log", map[string]any{"node_key": m.key, "log_type": "result", "data": []any{
		snap("os_version", m.os),
		snap("interfaces", map[string]string{"mac": "52:54:00:aa:bb:" + m.addr[len(m.addr)-2:], "address": m.addr}),
		snap("kernel_info", map[string]string{"version": uname, "package": owner}),
		snap(m.list, pkgs...),
	}})
	if err := findingsJobs(*m.b.s.d)[0].Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// finding is the machine's finding of cve on its Kernel line; ok is false when it has none.
func (m *reporterMachine) finding(cve string) (r findings.Record, ok bool) {
	t := m.b.t
	t.Helper()
	ctx := t.Context()
	addrs, err := m.b.s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, found := addrs[m.addr]
	if !found {
		t.Fatal("no device for the machine")
	}
	recs, err := m.b.s.d.Findings.List(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	names, err := softwareNames(m.b.s, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.CVE == cve {
			if names[r.SoftwareID] != "Kernel" {
				t.Fatalf("%s is on %q, not the Kernel line", cve, names[r.SoftwareID])
			}
			return r, true
		}
	}
	return findings.Record{}, false
}

// detected says the finding is open and the match still detects it (never only held open by the closing gate).
func detected(r findings.Record) bool {
	return r.Row.Open() && !slices.ContainsFunc(r.History, func(h findings.HistoryEntry) bool { return h.Action == "held" })
}

// closedByNVD says the finding closed as an update the device got, which the closing gate proved from NVD's range (the only data
// of the CVE that speaks for the row: the row is the upstream build at its running release).
func closedByNVD(r findings.Record) bool {
	return !r.Row.Open() && r.Status == findings.StatusPatched && r.Row.Via == findings.ViaVersionMoved
}

func TestReporterKernel_AlpineRunningKernelOpensAndClosesByNVD(t *testing.T) {
	t.Parallel()
	b := newReporterBox(t)
	const cve, named = "CVE-2024-1086", "CVE-2026-99201" // nf_tables use-after-free: fixed in the 6.1 branch at 6.1.76
	b.exploitedKernelCVE(cve, "6.1", "6.1.76")
	exploitedNamedByNVD(t, b.s, named, "6.1", "6.1.76")
	// Alpine's secdb, were it read for the row, would call 6.1.80-r0 affected (a fix of its own at 6.1.90-r0): only NVD may decide.
	err := b.s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO feeds_distro_fix (source_id, distro, release, package, cve, status, fixed_version) VALUES ('alpine-osv', 'alpine', '3.23', 'linux-lts', ?, 'fixed', '6.1.90-r0')`, cve)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	m := b.machine("alpine-router", "192.0.2.30", map[string]string{"name": "Alpine Linux", "version": "3.23.2", "platform": "alpine", "arch": "x86_64"}, "apk_packages")
	apk := func(version string) []map[string]string {
		return []map[string]string{{"name": "linux-lts", "version": version, "arch": "x86_64", "origin": "linux-lts"},
			{"name": "openssh-server", "version": "10.2_p1-r1", "arch": "x86_64", "origin": "openssh"}}
	}
	m.run("6.1.50-0-lts", "linux-lts", apk("6.1.50-r0")...)
	for _, c := range []string{cve, named} {
		if r, ok := m.finding(c); !ok || !detected(r) {
			t.Fatalf("running 6.1.50: %s %+v (found %v), want an open finding the match detects", c, r.Row, ok)
		}
	}
	// apk upgraded the kernel package (its 6.1.50 modules are gone, so the reporter names no owner); the machine still runs 6.1.50
	m.run("6.1.50-0-lts", "", apk("6.1.80-r0")...)
	for _, c := range []string{cve, named} {
		if r, ok := m.finding(c); !ok || !detected(r) {
			t.Fatalf("upgraded, not restarted: %s %+v, want the running kernel's finding still detected", c, r.Row)
		}
	}
	// restarted into 6.1.80
	m.run("6.1.80-0-lts", "linux-lts", apk("6.1.80-r0")...)
	for _, c := range []string{cve, named} {
		if r, _ := m.finding(c); !closedByNVD(r) {
			t.Fatalf("restarted into 6.1.80: %s status %s, row %+v, history %+v; want closed by NVD as an update", c, r.Status, r.Row, r.History)
		}
	}
}

func TestReporterKernel_ArchRunningKernelOpensAndClosesByNVD(t *testing.T) {
	t.Parallel()
	b := newReporterBox(t)
	const cve, named = "CVE-2024-53104", "CVE-2026-99202" // uvcvideo out-of-bounds write: fixed in the 6.6 branch at 6.6.74
	b.exploitedKernelCVE(cve, "6.2", "6.6.74")
	exploitedNamedByNVD(t, b.s, named, "6.2", "6.6.74")
	m := b.machine("arch-ws", "192.0.2.31", map[string]string{"name": "Arch Linux", "version": "rolling", "platform": "arch", "arch": "x86_64"}, "pacman_packages")
	pac := func(version string) []map[string]string {
		return []map[string]string{{"name": "linux-lts", "version": version, "arch": "x86_64"}, {"name": "openssh", "version": "10.2p1-1", "arch": "x86_64"}}
	}
	m.run("6.6.30-1-lts", "linux-lts", pac("6.6.30-1")...)
	for _, c := range []string{cve, named} {
		if r, ok := m.finding(c); !ok || !detected(r) {
			t.Fatalf("running 6.6.30: %s %+v (found %v), want an open finding the match detects", c, r.Row, ok)
		}
	}
	m.run("6.6.30-1-lts", "", pac("6.6.74-1")...)
	for _, c := range []string{cve, named} {
		if r, ok := m.finding(c); !ok || !detected(r) {
			t.Fatalf("upgraded, not restarted: %s %+v, want the running kernel's finding still detected", c, r.Row)
		}
	}
	// the kept package removed, still not restarted (pacman -S linux; pacman -R linux-lts): the machine still runs 6.6.30
	m.run("6.6.30-1-lts", "", map[string]string{"name": "linux", "version": "6.12.9.arch1-1", "arch": "x86_64"}, map[string]string{"name": "openssh", "version": "10.2p1-1", "arch": "x86_64"})
	for _, c := range []string{cve, named} {
		if r, ok := m.finding(c); !ok || !detected(r) {
			t.Fatalf("kept package removed, not restarted: %s %+v (found %v), want the running kernel's finding still detected", c, r.Row, ok)
		}
	}
	// linux-lts installed again, and the machine restarted into it
	m.run("6.6.74-1-lts", "linux-lts", pac("6.6.74-1")...)
	for _, c := range []string{cve, named} {
		if r, _ := m.finding(c); !closedByNVD(r) {
			t.Fatalf("restarted into 6.6.74: %s status %s, row %+v, history %+v; want closed by NVD as an update", c, r.Status, r.Row, r.History)
		}
	}
}

// An Ubuntu Kernel row (the running linux-image package) is still the distribution's build: its data decides, and NVD's range alone
// neither opens a finding the distribution's fixed release rules out, nor one it has no word on yet, nor drops one the distribution
// still calls affected. A person's Kernel entry on an Ubuntu machine is judged as before too: NVD's range alone opens nothing on it.
func TestReporterKernel_UbuntuKernelRowStaysTheDistributions(t *testing.T) {
	t.Parallel()
	shape := ubuntuKernelShape()
	const affected, fixed = "CVE-2026-99101", "CVE-2026-99102"
	// the distribution: affected until 7.0.0-44.44 (not running yet), fixed in 7.0.0-30.30 (below the running 7.0.0-43.43)
	b := newKernelBox(t, shape, map[string]string{affected: "7.0.0-44.44", fixed: "7.0.0-30.30"})
	ctx := t.Context()
	// NVD: the first outside its range, the second inside it
	err := b.s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		for cve, r := range map[string][2]string{affected: {"6.1", "6.1.76"}, fixed: {"6.0", "7.0.5"}} {
			if err := seedNVD(ctx, tx, cve, time.Now().AddDate(0, -2, 0), 7.8); err != nil {
				return err
			}
			if err := seedRange(ctx, tx, cve, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", r[0], "", "", r[1]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const unworded = "CVE-2026-99103" // NVD's range covers 7.0.0, the distribution has no word yet
	exploitedNamedByNVD(t, b.s, unworded, "6.0", "7.0.5")
	// another Ubuntu machine whose kernel a person entered
	ip := netip.MustParseAddr("192.0.2.40")
	if err := b.s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: observe.AssetHint{IP: ip}, Field: observe.Hostname, Value: "ubuntu-ws", Source: observe.Passive, Confidence: 0.6, SeenAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	addrs, err := b.s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	person := addrs[ip.String()]
	ubuntu := shape.os
	if err := b.s.d.Inventory.PatchDevice(ctx, "it@acme.example", person, inventory.Patch{OS: &ubuntu}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.d.Inventory.AddSoftware(ctx, "it@acme.example", person, inventory.AddInput{CatalogID: "linux-kernel", Version: "7.0.0"}); err != nil {
		t.Fatal(err)
	}
	b.install(shape.running)
	recs, err := b.s.d.Findings.List(ctx, b.id)
	if err != nil {
		t.Fatal(err)
	}
	var open []string
	for _, r := range recs {
		if (r.CVE == affected || r.CVE == fixed || r.CVE == unworded) && r.Row.Open() {
			open = append(open, r.CVE)
		}
	}
	if !slices.Equal(open, []string{affected}) {
		t.Fatalf("open %v, want only %s (the distribution's word, whatever NVD's range says)", open, affected)
	}
	recs, err = b.s.d.Findings.List(ctx, person)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.CVE == unworded && r.Row.Open() {
			t.Fatalf("NVD's range alone opened %s on a person's Kernel entry of an Ubuntu machine: %+v", unworded, r.Row)
		}
	}
}
