package scan

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/core/server/servertest"
	"github.com/knt048/vedette/modules/scan/nucleiargv"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	"github.com/knt048/vedette/modules/scan/pack"
)

// The sample devices of the tests. a-nas02 is fragile and has the finding of CVE-2022-27593, which the pack has a
// template for; a-web01 has CVE-2024-3400 (template) and CVE-2021-44228 (none); a-srv has no finding.
func sampleDevices() []Device {
	return []Device{
		{ID: "a-nas02", Label: "NAS-PHOTOS", IP: "192.168.10.21", Kind: "nas", Approved: true, Fragile: true, Services: []OpenPort{{Port: 5000, Name: "http"}, {Port: 22, Name: "ssh"}}},
		{ID: "a-web01", Label: "WEB01", IP: "192.168.10.12", Kind: "web", Approved: true, Services: []OpenPort{{Port: 443, Name: "https"}}},
		{ID: "a-srv", Label: "SRV-AD", IP: "192.168.10.10", Kind: "server", Approved: true},
		{ID: "a-unk", Label: "192.168.10.157", IP: "192.168.10.157", Kind: "unknown", Approved: false},
		{ID: "a-box", Label: "vedette", IP: "192.168.10.250", Kind: "server", Approved: true, Box: true},
		{ID: "a-never", Label: "PLC-1", IP: "192.168.20.40", Kind: "iot", Approved: true},
		{ID: "a-far", Label: "FAR", IP: "10.9.9.9", Kind: "pc", Approved: true},
	}
}

// fakePolicy answers VulnScanPolicy like inventory does for the sample: "never" always refused, a fragile device
// and the box only when explicit.
func samplePolicy(id string, explicit bool) Decision {
	switch id {
	case "a-box":
		if !explicit {
			return Decision{Reason: reasonBox}
		}
		return Decision{Allowed: true, Reason: "ok"}
	case "a-never":
		return Decision{Reason: reasonNever}
	case "a-far":
		return Decision{Reason: reasonOutOfScope}
	case "a-nas02":
		if !explicit {
			return Decision{Reason: "fragile_passive_only"}
		}
		return Decision{Allowed: true, Reason: "ok", Careful: true}
	}
	return Decision{Allowed: true, Reason: "ok"}
}

type policyCall struct {
	id       string
	explicit bool
}

// runInventory extends fakeInventory with devices and the policy.
type runInventory struct {
	fakeInventory
	mu      sync.Mutex
	devices []Device
	policy  func(id string, explicit bool) Decision
	calls   []policyCall
	single  int // VulnScanPolicy calls: the per-device re-check right before a job (INV-1)
	// consented is every device the policy was asked about with a person's consent
	consented []string
	batches   int // VulnScanPolicies calls
}

func (f *runInventory) Devices(context.Context) ([]Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.devices), nil
}

func (f *runInventory) VulnScanPolicy(_ context.Context, id string, explicit, consented bool) (Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.single++
	return f.decideWith(id, explicit, consented), nil
}

// VulnScanPolicies records one call per id like VulnScanPolicy (the INV-1 tests read calls) and counts the batch.
func (f *runInventory) VulnScanPolicies(_ context.Context, ids []string, explicit, consented bool) (map[string]Decision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches++
	out := map[string]Decision{}
	for _, id := range ids {
		if slices.ContainsFunc(f.devices, func(d Device) bool { return d.ID == id }) {
			out[id] = f.decideWith(id, explicit, consented)
		}
	}
	return out, nil
}

// decideWith is decide with the person's consent: it crosses a refusal the inventory marks Consentable, as the inventory does.
func (f *runInventory) decideWith(id string, explicit, consented bool) Decision {
	if consented {
		f.consented = append(f.consented, id)
	}
	d := f.decide(id, explicit || consented)
	if consented && !d.Allowed && d.Consentable {
		d = Decision{Allowed: true, Reason: "ok", IP: d.IP, Scope: d.Scope}
	}
	return d
}

// decide records the call and answers the policy; f.mu is held.
func (f *runInventory) decide(id string, explicit bool) Decision {
	f.calls = append(f.calls, policyCall{id, explicit})
	d := f.policy(id, explicit)
	if d.IP == "" {
		for _, dev := range f.devices { // the address the inventory decided on: the device's current one
			if dev.ID == id {
				d.IP = dev.IP
			}
		}
	}
	return d
}

func (f *runInventory) setPolicy(p func(id string, explicit bool) Decision) {
	f.mu.Lock()
	f.policy = p
	f.mu.Unlock()
}

func (f *runInventory) edit(id string, fn func(*Device)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.devices {
		if f.devices[i].ID == id {
			fn(&f.devices[i])
		}
	}
}

type fakeFindings struct {
	mu        sync.Mutex
	list      []FindingRef
	confirmed []Evidence
	confirms  []string        // asset|cve
	lists     int             // List calls
	awaits    map[string]bool // CVEs a device waits for the record of
}

func (f *fakeFindings) listCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists
}

func (f *fakeFindings) List(_ context.Context, assetID string) ([]FindingRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	var out []FindingRef
	for _, r := range f.list {
		if assetID == "" || r.AssetID == assetID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeFindings) OpenFindingsOfCVE(_ context.Context, cve string) ([]FindingRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	var out []FindingRef
	for _, r := range f.list {
		if r.CVE == cve && (r.Status == "suspected" || r.Status == "confirmed") {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeFindings) AwaitsMatch(_ context.Context, cve string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.awaits[cve], nil
}

func (f *fakeFindings) FindingIDsOfCVE(_ context.Context, cve string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	var out []string
	for _, r := range f.list {
		if r.CVE == cve {
			out = append(out, r.ID)
		}
	}
	return out, nil
}

func (f *fakeFindings) CheckCounts(context.Context) ([]CheckRow, map[string]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	open := map[string]int{}
	seen := map[string]bool{}
	var out []CheckRow
	for _, r := range f.list {
		if r.Status == "confirmed" || r.Status == "suspected" {
			open[r.AssetID]++
		}
		if dismissed(r.Status) || seen[r.AssetID+"|"+r.CVE] {
			continue
		}
		seen[r.AssetID+"|"+r.CVE] = true
		out = append(out, CheckRow{AssetID: r.AssetID, CVE: r.CVE, Suspected: r.Status == "suspected"})
	}
	return out, open, nil
}

func (f *fakeFindings) ConfirmFromScan(_ context.Context, assetID, cve string, ev Evidence) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirms = append(f.confirms, assetID+"|"+cve)
	f.confirmed = append(f.confirmed, ev)
	for _, r := range f.list {
		if r.AssetID == assetID && r.CVE == cve {
			return r.ID, nil
		}
	}
	return "", errors.New("no such finding")
}

func sampleFindings() []FindingRef {
	return []FindingRef{
		{ID: "f-1", AssetID: "a-nas02", CVE: "CVE-2022-27593", Status: "confirmed"},
		{ID: "f-2", AssetID: "a-web01", CVE: "CVE-2024-3400", Status: "suspected"},
		{ID: "f-3", AssetID: "a-web01", CVE: "CVE-2021-44228", Status: "suspected"},
	}
}

// runEngine is the scanner seam in tests: it records every job and answers with what reply returns for it.
// block makes Run wait until its context ends (a device that is being scanned when Stop now comes).
type runEngine struct {
	fakeEngine
	mu       sync.Mutex
	jobs     []nucleiargv.Job
	reply    func(j nucleiargv.Job) (Output, error)
	block    chan struct{} // closed: Run is blocking
	onRun    func(j nucleiargv.Job)
	blocked  bool
	stubborn chan struct{} // set: Run ignores its context and returns only when this is closed (a worker that does not stop)
}

// Output is what the fake nuclei printed: its JSONL, or Truncated for output over the cap.
type Output struct {
	JSONL      []byte
	Truncated  bool
	HostErrors []nucleiout.HostError // what the worker counted from nuclei's error log
}

// Run answers with what reply prints and parses it the way the real engine does (nucleiout.Read against the job's
// ids and targets; output over the cap is an error).
func (f *runEngine) Run(ctx context.Context, job Job) (nucleiout.Outcome, error) {
	j := job.Job
	f.mu.Lock()
	f.jobs = append(f.jobs, j)
	reply, onRun, blocked, ch, stubborn := f.reply, f.onRun, f.blocked, f.block, f.stubborn
	f.mu.Unlock()
	if onRun != nil {
		onRun(j)
	}
	if stubborn != nil {
		close(ch)
		<-stubborn
		return nucleiout.Outcome{}, ctx.Err()
	}
	if blocked {
		close(ch)
		<-ctx.Done()
		return nucleiout.Outcome{}, ctx.Err()
	}
	out, err := reply(j)
	if err != nil {
		return nucleiout.Outcome{}, err
	}
	if out.Truncated {
		return nucleiout.Outcome{}, errors.New("the output was over the cap")
	}
	res, skip, err := nucleiout.Read(out.JSONL, job.IDs, hostPorts(j.Targets))
	return nucleiout.Outcome{Results: res, HostErrors: out.HostErrors, Skipped: skip}, err
}

func (f *runEngine) sent() []nucleiargv.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.jobs)
}

// idOf is the template id of a pack path in the test pack (the file is named after its id).
func idOf(p string) string { return strings.TrimSuffix(path.Base(p), ".yaml") }

// lines answers every template of the job on its first target: matched for the ids in hit, an error for every
// template when dead, not matched otherwise.
func lines(hit ...string) func(j nucleiargv.Job) (Output, error) {
	return func(j nucleiargv.Job) (Output, error) {
		var b strings.Builder
		for _, p := range j.Templates {
			id := idOf(p)
			m := slices.Contains(hit, id)
			b.WriteString(`{"template-id":"` + id + `","host":"` + j.Targets[0].Input() + `","matcher-status":`)
			if m {
				b.WriteString(`true,"request":"GET /photo/p/api/video.php HTTP/1.1\r\nHost: x","response":"HTTP/1.1 200 OK\r\n\r\nphoto station"}`)
			} else {
				b.WriteString("false}")
			}
			b.WriteByte('\n')
		}
		return Output{JSONL: []byte(b.String())}, nil
	}
}

func dead(j nucleiargv.Job) (Output, error) {
	var b strings.Builder
	for _, p := range j.Templates {
		b.WriteString(`{"template-id":"` + idOf(p) + `","host":"` + j.Targets[0].Input() + `","matcher-status":false,"error":"context deadline exceeded"}` + "\n")
	}
	return Output{JSONL: []byte(b.String())}, nil
}

type runEnv struct {
	*env
	inv      *runInventory
	findings *fakeFindings
	eng      *runEngine
}

func testPack(t *testing.T) *pack.Index {
	t.Helper()
	b, err := os.ReadFile("pack/testdata/index.json")
	if err != nil {
		t.Fatal(err)
	}
	ix, err := pack.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func newRunEnv(t *testing.T) *runEnv {
	t.Helper()
	e := newEnv(t)
	r := &runEnv{env: e,
		inv:      &runInventory{fakeInventory: fakeInventory{scope: confirmedScope(), checks: defaultChecks()}, devices: sampleDevices(), policy: samplePolicy},
		findings: &fakeFindings{list: sampleFindings()},
		eng:      &runEngine{reply: lines("CVE-2022-27593")},
	}
	cfg := e.svc.cfg
	cfg.Inventory, cfg.Findings, cfg.Engine, cfg.Pack = r.inv, r.findings, r.eng, testPack(t)
	svc, err := e.rebuild(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return r
}

// wait blocks until the run in the background has ended and core/run recorded how.
func (r *runEnv) wait() {
	r.t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timeout := time.After(10 * time.Second)
	for {
		if id, err := r.svc.activeRun(r.ctx(), r.db.Reader()); err != nil {
			r.t.Fatal(err)
		} else if id == "" {
			return
		}
		select {
		case <-tick.C:
		case <-timeout:
			r.t.Fatal("the run did not end")
		}
	}
}

func (r *runEnv) start(ids ...string) RunView {
	r.t.Helper()
	v, err := r.svc.StartRun(r.ctx(), "it@acme.example", ids, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

func (r *runEnv) run(id string) RunView {
	r.t.Helper()
	v, err := r.svc.Run(r.ctx(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

// giveCheck gives each device a suspected finding that has a safe template (CVE-2023-46805), so a run includes it: a device with
// nothing to check is left out of every run.
func (r *runEnv) giveCheck(ids ...string) {
	r.findings.mu.Lock()
	defer r.findings.mu.Unlock()
	for _, id := range ids {
		r.findings.list = append(r.findings.list, FindingRef{ID: "f-chk-" + id, AssetID: id, CVE: "CVE-2023-46805", Status: "suspected"})
	}
}

func rowOf(v RunView, target, result string) *RunRow {
	for i, row := range v.Results {
		if row.TargetID == target && (result == "" || row.Result == result) {
			return &v.Results[i]
		}
	}
	return nil
}

type fakeExternal []ExternalTarget

func (f fakeExternal) Targets(context.Context) ([]ExternalTarget, error) { return f, nil }

func (r *runEnv) cfgExternal(ts ...ExternalTarget) { r.svc.cfg.External = fakeExternal(ts) }

// httpRun serves the run env's service through the real server pipeline.
func (r *runEnv) http() *httpEnv {
	r.t.Helper()
	gate := servertest.NewGate()
	h, err := server.New(server.Config{
		API:     scanOnly{Fallback: server.Fallback{Log: slog.New(slog.DiscardHandler)}, ScanHandlers: NewScanHandlers(r.svc)},
		Auth:    &servertest.Auth{Users: servertest.StandardUsers()},
		Modules: gate,
		Log:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return &httpEnv{env: r.env, h: h, gate: gate}
}

// waitLog blocks until run id's log has the line text.
func (r *runEnv) waitLog(id, text string) {
	r.t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timeout := time.After(10 * time.Second)
	for {
		d, err := r.svc.cfg.Runs.Get(r.ctx(), id)
		if err != nil {
			r.t.Fatal(err)
		}
		if slices.ContainsFunc(d.Log, func(l run.LogLine) bool { return l.Text == text }) {
			return
		}
		select {
		case <-tick.C:
		case <-timeout:
			r.t.Fatalf("run %s never logged %q", id, text)
		}
	}
}
