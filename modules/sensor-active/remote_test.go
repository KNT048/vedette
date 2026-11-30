package sensoractive_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec" //nolint:depguard // the test starts its own binary again with an env var; no external program (SYS-1 is about the product)
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/sensorlink/linktest"
	sa "github.com/knt048/vedette/modules/sensor-active"
	"github.com/knt048/vedette/modules/sensor-active/worker"
)

// The contract tests of INV-1..INV-9 run twice: with the local Prober (nmap through core/exec in this process), and with
// the remote one (SP-3): a Dispatcher, the real mutual-TLS link, the real worker and the same fake nmap script. The second
// run is this binary started again with remoteEnvVar set, so the tests are reused with no change to them.
const remoteEnvVar = "VEDETTE_SA_PROBER"

func remoteMode() bool { return os.Getenv(remoteEnvVar) == "remote" }

// activeBackend is the Backend core serves to the active role: the Dispatcher for jobs and heartbeat. The server never
// routes the passive calls to it (the role decides the route before the Backend is asked).
type activeBackend struct{ *sa.Dispatcher }

func (activeBackend) Config(context.Context, time.Duration, string) (sensorlink.ConfigReply, error) {
	return sensorlink.ConfigReply{}, sensorlink.NewError(sensorlink.CodeForbiddenRoute)
}

func (activeBackend) Observations(context.Context, *sensorlink.ObservationsRequest) (sensorlink.ObservationsReply, error) {
	return sensorlink.ObservationsReply{}, sensorlink.NewError(sensorlink.CodeForbiddenRoute)
}

func (activeBackend) PassiveHeartbeat(context.Context, *sensorlink.PassiveHeartbeat) (string, error) {
	return "", sensorlink.NewError(sensorlink.CodeForbiddenRoute)
}

// remote is the far end of a Dispatcher for an env: the link and a worker running the env's fake nmap.
type remote struct {
	d    *sa.Dispatcher
	link *linktest.Link
	path string // the nmap the worker runs
	stop func() // stops the worker and waits for it; safe to call twice
}

// startRemote wires a Dispatcher, a link and a worker for e, and waits until the worker's first heartbeat has arrived
// (or has failed to find nmap): Health then says what is true.
func startRemote(e *env) *remote {
	e.t.Helper()
	d := sa.NewDispatcher(sa.DispatcherOptions{Tick: 20 * time.Millisecond})
	link := linktest.New(e.t, activeBackend{d})
	w, err := worker.New(worker.Config{Link: link.Client(e.t, sensorlink.Active), NmapPath: e.nm.path, Version: "1.0.0", Wait: time.Second})
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				e.t.Error("the worker did not stop")
			}
		})
	}
	e.t.Cleanup(stop)
	waitFor(e.t, "the first heartbeat of the worker", func() bool {
		return !strings.Contains(d.NmapHealth(), "has not reported")
	})
	return &remote{d: d, link: link, path: e.nm.path, stop: stop}
}

// TestSuiteThroughTheDispatcher runs again, through the remote Prober, every test that builds its Service through the env
// (newEnv, e.build, buildWith/e.prober): this test binary started again with remoteEnvVar set and -test.run naming exactly those
// tests. Each of them must pass there too, and the stop paths (the window closing, a settings change, a lowered rate, a shortened
// window, the deadline, the sweep resuming, the probe row while the run is in progress) must be among them. The local run of the
// same tests is this process itself, and the tests that hand sa.New a Prober of their own (a fake one) or test the package from
// inside are the same in both runs, so neither is run a second time. The child gets what is left of this test's deadline, not a
// fixed limit: a loaded machine (the race detector, other packages at the same time) makes the run slower, not wrong.
func TestSuiteThroughTheDispatcher(t *testing.T) {
	if remoteMode() || os.Getenv(remoteEnvVar) != "" {
		t.Skip("this is a child run")
	}
	t.Parallel()
	names, err := envTests(".")
	if err != nil {
		t.Fatal(err)
	}
	required := []string{
		"TestContract_INV1_NeverOutsideScope", "TestContract_INV3_StopsWhenTheWindowCloses", "TestContract_INV3_SettingsChangeStopsTheRunningScan",
		"TestContract_INV4_LoweringTheRateStopsTheRunningJob", "TestContract_INV9_ProbeLog", "TestProbeRowExistsWhileTheRunIsInProgress",
		"TestWindowShortenedMidRunStopsAtTheNewEnd", "TestQueueDeviceStoppedBySettingsKeepsWaiting", "TestRunsARestartMidSweepGoesOnFromTheCursor",
		"TestSweepCutByTheWindowResumesWhereItStopped", "TestSettingsStopDuringPreChecksIsNotAnAttempt", "TestContract_INV6_MissingNmapIsUnavailable",
	}
	for _, name := range required {
		if !slices.Contains(names, name) {
			t.Errorf("%s does not build its Service through the env, so the remote run would not cover it", name)
		}
	}
	if len(names) < 100 {
		t.Fatalf("only %d tests build their Service through the env: the remote run would prove little", len(names))
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	limit := "0" // no deadline of our own: none for the child either (a test binary started directly has no default)
	if d, ok := t.Deadline(); ok {
		left := time.Until(d)
		limit = (left - left/10).String() // the child's own timeout fires first, so its goroutine dump is what we read
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, d)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run", "^("+strings.Join(names, "|")+")$", "-test.count=1", "-test.timeout="+limit, "-test.v") //nolint:gosec // this test binary itself; the names are Test functions of this package
	cmd.Env = append(os.Environ(), remoteEnvVar+"=remote")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the suite fails with the remote Prober: %v\n%s", err, tail(out, 6000))
	}
	passed := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(l, "--- PASS: "); ok { // top-level tests only: subtests are indented
			passed[strings.Fields(rest)[0]] = true
		}
	}
	for _, name := range names {
		if !passed[name] {
			t.Errorf("%s did not pass in the remote run", name)
		}
	}
}

// envTests lists the tests of the package in dir that build their Service through the env: a Test function of the external test
// package that refers, directly or through other functions of the package, to newEnv or buildWith. A reference counts, not only a
// call, so a helper handed over as a value (a table of cases, t.Run) is followed too.
func envTests(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	refs := map[string]map[string]bool{} // function (or package-level variable) -> the identifiers its body mentions
	var tests []string
	fset := token.NewFileSet()
	for _, f := range files {
		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		if file.Name.Name != "sensoractive_test" {
			continue // the internal tests cannot make an env
		}
		mentions := func(n ast.Node) map[string]bool {
			m := map[string]bool{}
			ast.Inspect(n, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					m[id.Name] = true
				}
				return true
			})
			return m
		}
		for _, d := range file.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv != nil || d.Body == nil {
					continue // a method needs an env (or a value holding one) that a function made first
				}
				refs[d.Name.Name] = mentions(d.Body)
				if strings.HasPrefix(d.Name.Name, "Test") && d.Type.Params.NumFields() == 1 {
					tests = append(tests, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for i, n := range vs.Names {
							if i < len(vs.Values) {
								refs[n.Name] = mentions(vs.Values[i])
							}
						}
					}
				}
			}
		}
	}
	uses := map[string]bool{"newEnv": true, "buildWith": true}
	for changed := true; changed; {
		changed = false
		for name, m := range refs {
			if uses[name] {
				continue
			}
			for ref := range m {
				if uses[ref] {
					uses[name], changed = true, true
					break
				}
			}
		}
	}
	var out []string
	for _, name := range tests {
		if uses[name] && name != "TestSuiteThroughTheDispatcher" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// tail is what a failed child run says worth reading: its failing lines first, then the end of its output.
func tail(b []byte, n int) string {
	var fails []string
	for _, l := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "--- FAIL") || strings.Contains(t, "_test.go:") || strings.HasPrefix(t, "panic") {
			fails = append(fails, t)
		}
	}
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return strings.Join(fails, "\n") + "\n----\n" + string(b)
}
