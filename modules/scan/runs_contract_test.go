package scan

import (
	"database/sql"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
)

func (f *runEngine) blockRuns() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blocked, f.block = true, make(chan struct{})
	return f.block
}

// INV-1: what the list says about each device, from the inventory's VulnScanPolicy with explicit=true plus
// scan's own rules; external targets are listed but not scanned yet.
func TestContract_INV1_TargetsInScope(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.cfgExternal(ExternalTarget{ID: "xt-1", Value: "acme.example", IP: "198.51.100.7", Verified: true},
		ExternalTarget{ID: "xt-2", Value: "203.0.113.10", IP: "203.0.113.10", Verified: true, Expired: true},
		ExternalTarget{ID: "xt-3", Value: "new.example", IP: "—"})
	if _, err := r.svc.SaveConfig(r.ctx(), "admin@acme.example", Patch{Exclusions: []string{"192.168.10.10"}}); err != nil {
		t.Fatal(err)
	}
	ts, err := r.svc.Targets(r.ctx())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a-nas02": "", "a-web01": "", "a-srv": "excluded", "a-unk": "unapproved", "a-box": "", "a-never": "regular_scan_never", "a-far": "out_of_scope",
		"ext:xt-1": "not_supported", "ext:xt-2": "expired", "ext:xt-3": "unverified",
	}
	for _, v := range ts {
		got := ""
		if v.Reason != nil {
			got = *v.Reason
		}
		if w, ok := want[v.ID]; !ok || got != w || v.Selectable != (w == "") {
			t.Errorf("%s: reason %q selectable %v, want %q", v.ID, got, v.Selectable, w)
		}
		delete(want, v.ID)
	}
	if len(want) != 0 {
		t.Errorf("missing: %v", want)
	}
	byID := func(id string) TargetView {
		return ts[slices.IndexFunc(ts, func(v TargetView) bool { return v.ID == id })]
	}
	if !byID("a-nas02").PickOnly || byID("a-web01").PickOnly || byID("a-srv").PickOnly {
		t.Errorf("pick_only: the fragile NAS needs a pick here")
	}
	if b := byID("a-box"); !b.Selectable || !b.PickOnly || !b.Box || byID("a-srv").Box { // A person may scan the box, Select all never ticks it
		t.Errorf("the box: %+v", b)
	}
	if !byID("a-nas02").Fragile || !byID("a-unk").Fragile || byID("a-web01").Fragile || byID("a-web01").Findings != 2 || byID("a-nas02").Findings != 1 {
		t.Errorf("fragile/findings: %+v %+v %+v", byID("a-nas02"), byID("a-unk"), byID("a-web01"))
	}
	for _, d := range sampleDevices() { // whether a device can be picked is asked as for a pick
		if !slices.Contains(r.inv.calls, policyCall{d.ID, true}) {
			t.Fatalf("no explicit policy call for %s", d.ID)
		}
	}
	// a target that cannot be picked is refused by the API with its reason, and nothing starts
	for id, msg := range map[string]string{
		"a-unk":    "has not been approved in the inventory",
		"a-never":  "is set to never be scanned in the inventory; change that setting first",
		"ext:xt-1": "is an external target, and this version does not scan external targets yet",
	} {
		_, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01", id}, nil)
		wantAPI(t, err, 400, "out_of_scope")
		if !strings.Contains(err.Error(), msg+", so it cannot be scanned.") {
			t.Errorf("%s: %v", id, err)
		}
	}
	if len(r.eng.sent()) != 0 || r.count(`SELECT count(*) FROM core_run`) != 0 {
		t.Fatal("a refused start sent or wrote something")
	}
}

// INV-1: a picked fragile device runs at a quarter of the rate, and the pick is passed to the policy as
// explicit; a device that stopped being allowed after the start is skipped before its job leaves core.
func TestContract_INV1_PolicyCheckedRightBeforeTheJob(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-srv")
	if _, err := r.svc.SaveConfig(r.ctx(), "admin@acme.example", Patch{Rate: ptr(8)}); err != nil {
		t.Fatal(err)
	}
	// While the first device is scanned, the second is excluded and the third loses its approval.
	r.eng.onRun = func(j nucleiargv.Job) {
		if j.Targets[0].Host == "192.168.10.21" {
			if _, err := r.svc.SaveConfig(r.ctx(), "admin@acme.example", Patch{Exclusions: []string{"192.168.10.12"}}); err != nil {
				t.Error(err)
			}
			r.inv.edit("a-srv", func(d *Device) { d.Approved = false })
		}
	}
	v := r.start("a-nas02", "a-web01", "a-srv")
	r.wait()
	jobs := r.eng.sent()
	if len(jobs) != 1 || jobs[0].Rate != 2 || jobs[0].MaxHostErrors != 3 {
		t.Fatalf("jobs: %+v", jobs) // 8 / 4 = 2 for the fragile NAS; only it was sent
	}
	got := r.run(v.ID)
	if row := rowOf(got, "a-web01", "skipped"); row == nil || row.Note != "On the exclusion list; not scanned." {
		t.Fatalf("a-web01: %+v", got.Results)
	}
	if row := rowOf(got, "a-srv", "skipped"); row == nil || row.Note != "Not approved in the inventory any more; not scanned." {
		t.Fatalf("a-srv: %+v", got.Results)
	}
	// the policy for an automatic run (explicit=false) refuses the fragile device with its note
	why, _, err := r.svc.consent(r.ctx(), Settings{}, sampleDevices()[0], false, false)
	if err != nil || why != "fragile_passive_only" || skipNote[why] != "Fragile device: scanned only when you pick it in Scan now." {
		t.Fatalf("automatic: %q %v", why, err)
	}
}

// INV-2: nothing without the commitment or without a ready scanner; nothing is written either.
func TestContract_INV2_CommitmentAndScanner(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.inv.set(Scope{Networks: []string{"192.168.10.0/24"}})
	_, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01"}, nil)
	wantAPI(t, err, 400, "commitment_required")
	r.inv.set(confirmedScope())
	r.eng.setDown(errNoHeartbeat)
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01"}, nil)
	wantAPI(t, err, 503, "scanner_unavailable")
	r.eng.setDown(nil)
	r.svc.cfg.Pack = nil // no template pack: the scanner cannot be used either
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01"}, nil)
	wantAPI(t, err, 503, "scanner_unavailable")
	if len(r.eng.sent()) != 0 || r.count(`SELECT count(*) FROM core_run`) != 0 || len(r.audits()) != 0 {
		t.Fatal("a refused start sent or wrote something")
	}
}

// INV-3: one run at a time (a second Scan now is queued behind it: TestASecondScanNowQueues), 1..200 known targets.
func TestContract_INV3_OneRunAndLimits(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	_, err := r.svc.StartRun(r.ctx(), "it@acme.example", nil, nil)
	wantAPI(t, err, 400, "no_targets")
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", slices.Repeat([]string{"a-web01"}, 201), nil)
	wantAPI(t, err, 400, "too_many")
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", []string{"192.168.99.1"}, nil)
	wantAPI(t, err, 400, "unknown_target")
	if !strings.HasSuffix(err.Error(), `There is no target "192.168.99.1" in the scan list.`) {
		t.Fatal(err)
	}
	started := r.eng.blockRuns()
	v := r.start("a-web01", "a-web01") // a repeated id counts once
	// queued until core/run starts it a moment later
	if v.Status != "queued" && v.Status != "running" {
		t.Fatalf("POST-1 answered %+v", v)
	}
	<-started
	if v = r.run(v.ID); v.Total != 1 || v.Status != "running" || v.Done != 0 || v.Current == nil || v.Current.Label != "WEB01" {
		t.Fatalf("POST-1: %+v", v)
	}
	// the database refuses a second live run whatever the code does
	err = r.db.Write(r.ctx(), func(tx *sql.Tx) error {
		return seedRun(r.ctx(), tx, "run-x", "running", "2026-11-10T10:00:00.000Z", "a")
	})
	if err == nil {
		t.Fatal("a second live run was stored")
	}
	if _, err := r.svc.StopRun(r.ctx(), "it@acme.example", v.ID); err != nil {
		t.Fatal(err)
	}
	r.wait()
}

// INV-4: only templates of the pack for the device's own CVEs; the argv the worker will build is valid; a device
// with nothing to check gets no job at all.
func TestContract_INV4_OnlyPackTemplatesForTheDevicesCVEs(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	v := r.start("a-web01", "a-srv")
	r.wait()
	jobs := r.eng.sent()
	if len(jobs) != 1 || !slices.Equal(jobs[0].Templates, []string{"http/cves/2024/CVE-2024-3400.yaml"}) {
		t.Fatalf("jobs: %+v", jobs)
	}
	if !slices.Equal(jobs[0].Targets, []nucleiargv.Target{{Host: "192.168.10.12", Port: 443, Scheme: "https"}}) {
		t.Fatalf("targets: %+v", jobs[0].Targets)
	}
	args, err := nucleiargv.Build(jobs[0])
	if err != nil || nucleiargv.Validate(args) != nil {
		t.Fatalf("argv: %v", err)
	}
	got := r.run(v.ID)
	if row := rowOf(got, "a-web01", "no_template"); row == nil || row.Note != "CVE-2021-44228: no safe check yet, still suspected; see the finding for how it was matched." || *row.FindingID != "f-3" {
		t.Fatalf("no_template: %+v", got.Results)
	}
	// SRV-AD has no finding a template checks: it is left out of the run (nothing to check), not sent a job
	if row := rowOf(got, "a-srv", ""); row != nil || v.Total != 1 {
		t.Fatalf("SRV-AD with nothing to check was in the run (total %d): %+v", v.Total, got.Results)
	}
}

// INV-6, PRE-2, POST-2: Stop now ends the run within 5 seconds; the device being scanned has its requests logged as
// stopped and no result; the devices after it are not touched.
func TestContract_INV6_StopNow(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	started := r.eng.blockRuns()
	v := r.start("a-web01", "a-nas02")
	<-started
	t0 := time.Now()
	s, err := r.svc.StopRun(r.ctx(), "it@acme.example", v.ID)
	if err != nil || (s.Status != "stopping" && s.Status != "stopped") {
		t.Fatalf("%+v %v", s, err)
	}
	r.wait()
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("stopped after %s", d)
	}
	got := r.run(v.ID)
	if got.Status != "stopped" || *got.StopReason != "You pressed Stop now." || got.EndedAt == nil || got.Current != nil || got.Done != 0 {
		t.Fatalf("run: %+v", got)
	}
	if row := rowOf(got, "a-web01", "skipped"); row == nil || !strings.HasPrefix(row.Note, "Stopped while this device was being scanned") {
		t.Fatalf("a-web01: %+v", got.Results)
	}
	if row := rowOf(got, "a-nas02", "skipped"); row == nil || row.Note != "Not scanned because the scan was stopped. This device was not touched." {
		t.Fatalf("a-nas02: %+v", got.Results)
	}
	if len(r.eng.sent()) != 1 || r.count(`SELECT count(*) FROM scan_probe WHERE result = 'stopped'`) != 1 || r.count(`SELECT count(*) FROM scan_probe WHERE result IS NULL`) != 0 {
		t.Fatal("probe log or jobs after Stop now")
	}
	if len(r.findings.confirms) != 0 {
		t.Fatal("a stopped device changed findings")
	}
	_, err = r.svc.StopRun(r.ctx(), "it@acme.example", v.ID)
	wantAPI(t, err, 409, "not_running")
	_, err = r.svc.StopRun(r.ctx(), "it@acme.example", "run-nope")
	wantAPI(t, err, 404, "not_found")
	if !slices.ContainsFunc(r.audits(), func(a auditRow) bool {
		return a.Action == "scanning.run_stop" && a.Target == v.ID && a.User == "it@acme.example"
	}) {
		t.Fatal("Stop now not audited")
	}
}

// INV-6: a device that answers nothing ends the run (auto_stopped) when stop_on_unresponsive is on, and it is not
// pushed further: nuclei got -mhe with unresponsive_after; off, the run goes on.
func TestContract_INV6_AutoStopOnUnresponsive(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.eng.reply = func(j nucleiargv.Job) (Output, error) {
		if j.Targets[0].Host == "192.168.10.12" {
			return dead(j)
		}
		return lines("CVE-2022-27593")(j)
	}
	v := r.start("a-web01", "a-nas02")
	r.wait()
	got := r.run(v.ID)
	if got.Status != "auto_stopped" || *got.StopReason != "WEB01 (192.168.10.12) stopped responding after 3 failed requests. Vedette stopped so the device is not hung." {
		t.Fatalf("run: %+v", got)
	}
	if rowOf(got, "a-web01", "no_response") == nil || rowOf(got, "a-nas02", "skipped") == nil || len(r.eng.sent()) != 1 || r.eng.sent()[0].MaxHostErrors != 3 {
		t.Fatalf("rows: %+v", got.Results)
	}
	if _, err := r.svc.SaveConfig(r.ctx(), "admin@acme.example", Patch{StopOnUnresponsive: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	v = r.start("a-web01", "a-nas02")
	r.wait()
	got = r.run(v.ID)
	if got.Status != "done" || got.Done != 2 || rowOf(got, "a-web01", "no_response").Note != "The device did not respond within the timeout; skipped." || rowOf(got, "a-nas02", "matched") == nil {
		t.Fatalf("go on: %+v", got)
	}
}

// INV-7: the probe rows exist before the job leaves core, and get their results after; the log lists them and the
// CSV keeps a spreadsheet from reading a name as a formula.
func TestContract_INV7_ProbeLogWrittenFirst(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.inv.edit("a-nas02", func(d *Device) { d.Label = "=HYPERLINK(\"http://x\")" })
	var before int
	r.eng.onRun = func(nucleiargv.Job) {
		before = r.count(`SELECT count(*) FROM scan_probe WHERE result IS NULL AND ip = '192.168.10.21' AND template = 'http/cves/2022/CVE-2022-27593.yaml' AND request = 'GET /photo/p/api/video.php HTTP/1.1'`)
	}
	r.start("a-nas02")
	r.wait()
	if before != 1 {
		t.Fatalf("probe rows before the job: %d", before)
	}
	ps, err := r.svc.Probes(r.ctx())
	if err != nil || len(ps) != 1 || ps[0].Result != "matched" || ps[0].RunID == nil {
		t.Fatalf("%+v %v", ps, err)
	}
	rd, err := r.svc.ProbesCSV(r.ctx())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rd)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if lines[0] != "time,target,name,template,request,result" || len(lines) != 2 || !strings.Contains(lines[1], `"'=HYPERLINK(""http://x"")"`) {
		t.Fatalf("csv: %q", b)
	}
}

// INV-8, S-SCAN-3: a match confirms the finding with evidence and a way to check it yourself; no match records a
// clear rescan; the rows carry the finding.
func TestContract_INV8_ResultsBecomeFindings(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	v := r.start("a-nas02", "a-web01")
	r.wait()
	got := r.run(v.ID)
	m := rowOf(got, "a-nas02", "matched")
	if m == nil || *m.FindingID != "f-1" || *m.Template != "http/cves/2022/CVE-2022-27593.yaml" || m.Note != "CVE-2022-27593: the safe check matches, the flaw is still there." || got.Matched != 1 {
		t.Fatalf("matched: %+v", got)
	}
	if n := rowOf(got, "a-web01", "not_matched"); n == nil || n.Note != "CVE-2024-3400: no match reported by the safe check." {
		t.Fatalf("not_matched: %+v", got.Results)
	}
	if !slices.Equal(r.findings.confirms, []string{"a-nas02|CVE-2022-27593"}) { // a no-match never reaches findings
		t.Fatalf("findings: %v", r.findings.confirms)
	}
	ev := r.findings.confirmed[0]
	if ev.Template != "http/cves/2022/CVE-2022-27593.yaml" || ev.Request != "GET /photo/p/api/video.php HTTP/1.1\nHost: x" || ev.Response != "HTTP/1.1 200 OK\n\nphoto station" ||
		!strings.Contains(ev.Summary, "To check it yourself, run: nuclei -t http/cves/2022/CVE-2022-27593.yaml -u http://192.168.10.21:5000") || ev.CheckedAt.IsZero() {
		t.Fatalf("evidence: %+v", ev)
	}
	if got.Status != "done" || got.Done != 2 || got.EndedAt == nil {
		t.Fatalf("POST-1/done: %+v", got)
	}
}

// INV-10: output the parser cannot trust is thrown away whole: nothing is confirmed, the rows say so.
func TestContract_INV10_UntrustedOutputFailsClosed(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.eng.reply = func(nucleiargv.Job) (Output, error) {
		return Output{JSONL: []byte(`{"template-id":"CVE-2021-44228","host":"http://192.168.10.21:5000","matcher-status":true}`)}, nil // a template the job did not name
	}
	v := r.start("a-nas02")
	r.wait()
	got := r.run(v.ID)
	if row := rowOf(got, "a-nas02", "no_response"); row == nil || row.Note != noteEngine || len(r.findings.confirms) != 0 {
		t.Fatalf("%+v %v", got.Results, r.findings.confirms)
	}
	r.eng.reply = func(nucleiargv.Job) (Output, error) { return Output{Truncated: true}, nil }
	v = r.start("a-nas02")
	r.wait()
	if rowOf(r.run(v.ID), "a-nas02", "no_response") == nil || len(r.findings.confirms) != 0 {
		t.Fatal("truncated output was used")
	}
}

// A line about an address the job did not name is skipped, not a reason to throw the run away: the match on the job's own
// target is still confirmed, and the probe row of the skipped line's template says what was skipped.
func TestForeignTargetLineIsSkippedAndTheRunKept(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	own := lines("CVE-2022-27593")
	r.eng.reply = func(j nucleiargv.Job) (Output, error) {
		out, _ := own(j)
		out.JSONL = append(out.JSONL, []byte(`{"template-id":"CVE-2022-27593","host":"192.168.10.99","port":"11443","matcher-status":true}`+"\n")...)
		return out, nil
	}
	v := r.start("a-nas02")
	r.wait()
	got := r.run(v.ID)
	if rowOf(got, "a-nas02", "matched") == nil || !slices.Equal(r.findings.confirms, []string{"a-nas02|CVE-2022-27593"}) {
		t.Fatalf("%+v %v", got.Results, r.findings.confirms)
	}
	ps, err := r.svc.Probes(r.ctx())
	if err != nil || len(ps) != 1 || ps[0].Result != "matched" ||
		!strings.HasPrefix(ps[0].Request, "GET /photo") || !strings.HasSuffix(ps[0].Request, " [not counted: 1 nuclei line(s) that could not be a result of this check (another address, an unreadable target, no match status, or a match with an error), 1 said matched; first: CVE-2022-27593 on 192.168.10.99:11443]") {
		t.Fatalf("%+v %v", ps, err)
	}
}

// Review r2 M3: a line that said matched but cannot be tied to the device (a match with an error on its own target, an unreadable
// target) is skipped, yet the CVE never reads "no match reported": no_response with a note to check by hand, and no finding.
func TestSkippedMatchIsInconclusiveNeverNoMatch(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"a match with an error":     `{"template-id":"CVE-2022-27593","host":"http://192.168.10.21:5000","matcher-status":true,"error":"sibling request failed"}`,
		"an unreadable target":      `{"template-id":"CVE-2022-27593","host":"nas.lan","port":"5000","matcher-status":true}`,
		"the target in a bad shape": `{"template-id":"CVE-2022-27593","host":"http://192.168.10.21:5000","port":"8080","matcher-status":true}`,
	} {
		r := newRunEnv(t)
		r.eng.reply = func(nucleiargv.Job) (Output, error) { return Output{JSONL: []byte(line + "\n")}, nil }
		v := r.start("a-nas02")
		r.wait()
		got := r.run(v.ID)
		row := rowOf(got, "a-nas02", "no_response")
		if row == nil || row.Note != "CVE-2022-27593: nuclei reported a match it could not tie to this address; check by hand." || rowOf(got, "a-nas02", "not_matched") != nil || len(r.findings.confirms) != 0 {
			t.Fatalf("%s: rows %+v, confirms %v", name, got.Results, r.findings.confirms)
		}
		if ps, err := r.svc.Probes(r.ctx()); err != nil || len(ps) != 1 || ps[0].Result != "no_response" {
			t.Fatalf("%s: probes %+v %v", name, ps, err)
		}
	}
}

// PRE-1, POST-1: the person who started is the audit trail's, with the picked ids (the consent).
func TestContract_PRE1_StartAudited(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	v := r.start("a-nas02")
	r.wait()
	a := r.audits()
	if len(a) != 2 || a[0].Action != "scan.start" || a[0].User != "it@acme.example" || a[0].Target != v.ID || !strings.HasPrefix(a[0].Detail, "1 targets, 1 picked by hand, sha256 ") ||
		a[1].Action != "scan.pick" || a[1].Target != "a-nas02" || a[1].Detail != "run "+v.ID {
		t.Fatalf("%+v", a)
	}
	runs, err := r.svc.Runs(r.ctx())
	if err != nil || len(runs) != 1 || runs[0].ID != v.ID || runs[0].StartedBy != "it@acme.example" || runs[0].Trigger != "manual" {
		t.Fatalf("%+v %v", runs, err)
	}
}

// A run that was live when Vedette stopped is closed as stopped, with its open probe rows, before the next start.
func TestRun_OrphanFromARestartIsClosed(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	err := r.db.Write(r.ctx(), func(tx *sql.Tx) error {
		if err := seedRun(r.ctx(), tx, "run-old", "running", "2026-11-10T09:00:00.000Z", "a-web01"); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.ctx(), `INSERT INTO scan_probe (id, ts, run_id, ip, label, template, request) VALUES ('pr-1', '2026-11-10T09:00:00.000Z', 'run-old', '192.168.10.12', 'WEB01', 't.yaml', 'GET / HTTP/1.1')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.runs.Recover(r.ctx()); err != nil { // the start of the box: core/run records the run
		t.Fatal(err)
	}
	r.start("a-web01")
	r.wait()
	if err := r.svc.RunRecover(r.ctx()); err != nil {
		t.Fatal(err)
	}
	old := r.run("run-old")
	if old.Status != "stopped" || *old.StopReason != "Vedette restarted" || r.count(`SELECT count(*) FROM scan_probe WHERE id = 'pr-1' AND result = 'stopped'`) != 1 {
		t.Fatalf("%+v", old)
	}
}

// Roles and shapes of the run endpoints, through the real pipeline (ogen checks every body against the contract).
func TestHandlers_RunEndpoints(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	h := r.http()
	if code, _ := h.call("POST", "/scans/runs", "viewer", `{"targets":["a-nas02"]}`); code != 403 {
		t.Fatalf("viewer POST: %d", code)
	}
	// a consent for a device outside the automatic scope is an administrator's: an operator's is refused before anything is read
	if code, b := h.call("POST", "/scans/runs", "operator", `{"targets":["a-far"],"override":["a-far"]}`); code != 403 {
		t.Fatalf("operator consent: %d %v", code, b)
	} else if c, _ := errOf(b); c != "forbidden" {
		t.Fatalf("operator consent: code %s", c)
	}
	if code, b := h.call("POST", "/scans/runs", "admin", `{"targets":["a-nas02"],"override":["a-far"]}`); code != 400 {
		t.Fatalf("admin consent for a device not picked: %d %v", code, b)
	} else if c, _ := errOf(b); c != "bad_override" {
		t.Fatalf("admin consent for a device not picked: code %s", c)
	}
	if n := r.count(`SELECT count(*) FROM core_run`); n != 0 {
		t.Fatalf("a refused consent started %d runs", n)
	}
	// The fake scanner waits until the POST has answered: without it a one-device run could end before the handler reads
	// the run back, and the answer would say done (a test race, not a product one: a real scan takes minutes).
	release := make(chan struct{})
	r.eng.mu.Lock()
	r.eng.onRun = func(nucleiargv.Job) { <-release }
	r.eng.mu.Unlock()
	code, b := h.call("POST", "/scans/runs", "operator", `{"targets":["a-nas02"]}`)
	close(release)
	if code != 201 || (b["status"] != "queued" && b["status"] != "running") || b["trigger"] != "manual" { // queued until core/run starts it
		t.Fatalf("POST: %d %v", code, b)
	}
	r.wait()
	for _, p := range []string{"/scans/runs", "/scans/targets", "/scans/probes"} {
		if code, b := h.call("GET", p, "viewer", ""); code != 200 || b["items"] == nil {
			t.Fatalf("GET %s: %d %v", p, code, b)
		}
	}
	if _, b := h.call("GET", "/scans/probes", "viewer", ""); b["retention_days"] != 90.0 {
		t.Fatalf("retention: %v", b)
	}
	id := b["id"].(string)
	if code, b := h.call("POST", "/scans/runs/"+id+"/stop", "operator", ""); code != 409 {
		t.Fatalf("stop an ended run: %d %v", code, b)
	}
	if code, b := h.call("POST", "/scans/runs", "operator", `{"targets":["nope"]}`); code != 400 {
		t.Fatalf("unknown: %d %v", code, b)
	}
	r.eng.setDown(errNoHeartbeat)
	if code, b := h.call("POST", "/scans/runs", "operator", `{"targets":["a-nas02"]}`); code != 503 {
		t.Fatalf("scanner down: %d %v", code, b)
	} else if c, _ := errOf(b); c != "scanner_unavailable" {
		t.Fatalf("code %s", c)
	}
}

// L7, S-SCAN-3: the "check it yourself" line names the job's own target that matched, never a field of the output.
func TestContract_INV8_RecheckLineIsTheJobsTarget(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.eng.reply = func(j nucleiargv.Job) (Output, error) { // the NAS answers on its second target, ssh port 22
		return Output{JSONL: []byte(`{"template-id":"CVE-2022-27593","host":"` + j.Targets[1].Input() + `","matcher-status":true,"curl-command":"curl http://attacker.example"}` + "\n")}, nil
	}
	r.start("a-nas02")
	r.wait()
	if len(r.findings.confirmed) != 1 {
		t.Fatalf("confirmed: %v", r.findings.confirms)
	}
	if s := r.findings.confirmed[0].Summary; !strings.HasSuffix(s, "-u 192.168.10.21:22") || strings.Contains(s, "attacker") {
		t.Fatalf("summary: %q", s)
	}
}

func TestSuspectedNoteSaysWhatWasUsed(t *testing.T) {
	t.Parallel()
	for basis, want := range map[string]string{"product": "from the product alone", "version": "version is in the affected range", "": "see the finding"} {
		if got := suspectedNote(basis); !strings.Contains(got, want) || strings.Contains(got, "by version") {
			t.Errorf("suspectedNote(%q) = %q", basis, got)
		}
	}
}

// nmap's tunnel="ssl" reaches the inventory as "ssl/http", so an HTTPS admin page on 4443 is sent to nuclei as
// https://ip:4443 (with -nh nuclei speaks only the scheme it is given); a port another source calls plain "http" is still spoken
// to over TLS only, and plain HTTP stays http.
func TestEndpointsTakeTLSFromTheServiceName(t *testing.T) {
	t.Parallel()
	d := Device{IP: "10.142.0.20", Services: []OpenPort{
		{Port: 4443, Name: "ssl/http"}, {Port: 4443, Name: "http"}, {Port: 8080, Name: "http"}, {Port: 5986, Name: "winrm-https"}, {Port: 22, Name: "ssh"},
	}}
	var got []string
	for _, tg := range endpoints(d) {
		got = append(got, tg.Input())
	}
	want := []string{"https://10.142.0.20:4443", "http://10.142.0.20:8080", "https://10.142.0.20:5986", "10.142.0.20:22"}
	if !slices.Equal(got, want) {
		t.Fatalf("targets = %q, want %q", got, want)
	}
}

// The device page's Last checks finds the newest run of one device through ?asset=, however many runs of other devices
// came after it (GET /scans/runs alone lists the newest 100 of all).
func TestRunsOf_TheDevicesRunsPastTheNewest100(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	err := r.db.Write(r.ctx(), func(tx *sql.Tx) error {
		at := func(i int) string {
			return time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Minute).Format("2006-01-02T15:04:05.000Z")
		}
		if err := seedRun(r.ctx(), tx, "run-bn340", "done", at(0), "a-bn340", "a-web01"); err != nil {
			return err
		}
		for i := 1; i <= 120; i++ {
			if err := seedRun(r.ctx(), tx, fmt.Sprintf("run-%03d", i), "done", at(i), "a-web01"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h := NewScanHandlers(r.svc)
	all, err := h.ScanGetScansRuns(r.ctx(), oas.ScanGetScansRunsParams{})
	if err != nil || len(all.Items) != 100 || all.Items[0].ID != "run-120" {
		t.Fatalf("every run: %d %v", len(all.Items), err)
	}
	mine, err := h.ScanGetScansRuns(r.ctx(), oas.ScanGetScansRunsParams{Asset: oas.NewOptString("a-bn340")})
	if err != nil || len(mine.Items) != 1 || mine.Items[0].ID != "run-bn340" {
		t.Fatalf("a-bn340: %+v %v", mine, err)
	}
	if web, _ := r.svc.RunsOf(r.ctx(), "a-web01"); len(web) != 100 || web[0].ID != "run-120" {
		t.Fatalf("a-web01: %d", len(web))
	}
	if none, err := r.svc.RunsOf(r.ctx(), "a-unknown"); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("unknown: %+v %v", none, err)
	}
}
