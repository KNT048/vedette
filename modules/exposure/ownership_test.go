package exposure

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Ownership is checked once, when a scan starts, and only against what is stored: the target is switched on, its proof passed within
// ValidDays and a commitment is recorded. The testing terms are accepted by default.

var termsAdmin = Actor{ID: "u-admin", Email: "admin@acme.example", Admin: true}

// auditDetails are the details of the audit rows with this action.
func (e *env) auditDetails(action string) []string {
	e.t.Helper()
	var out []string
	for _, a := range e.audits() {
		if a.Action == action {
			out = append(out, a.Detail)
		}
	}
	return out
}

// light runs one automatic light check (one round) that sees ip; its error is an outcome, not a failure of the test.
func (e *env) light(ip string) {
	e.t.Helper()
	e.prober.set(ip)
	if _, err := e.svc.Detect(e.ctx(), SystemUser, false); err != nil && !isOutcome(err) {
		e.t.Fatal(err)
	}
}

// fullAs runs a full check (all rounds) as a person; a failed check is an outcome.
func (e *env) fullAs(ips ...string) {
	e.t.Helper()
	e.prober.set(ips...)
	if _, err := e.svc.Detect(e.ctx(), "admin@acme.example", true); err != nil && !isOutcome(err) {
		e.t.Fatal(err)
	}
}

// detectedID returns the id of the IP target with this value.
func (e *env) detectedID(ip string) string {
	e.t.Helper()
	all, err := e.svc.Targets(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, x := range all {
		if x.Value == ip {
			return x.ID
		}
	}
	e.t.Fatalf("no target %s", ip)
	return ""
}

// proofState is the state of a node's proof as the tree shows it.
func (e *env) proofState(id string) string {
	e.t.Helper()
	n, err := e.svc.Node(e.ctx(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return n.Proof.State
}

// twoLines makes the box go out through a and b alternately, as behind a router that balances two Internet lines: a is seen (and
// committed), then b is seen for the first time, then a again, then b. It returns when a was last seen; b is the current egress.
func (e *env) twoLines(a, b string) (aLast time.Time) {
	e.t.Helper()
	e.committedIP(a)
	e.advance(time.Hour)
	e.fullAs(b)
	e.advance(time.Hour)
	e.fullAs(a)
	aLast = e.clock.Now()
	e.advance(time.Hour)
	e.fullAs(b)
	return aLast
}

type modeRunner struct{ modes []ScanMode }

func (r *modeRunner) Scan(_ context.Context, t ScanTarget) (Content, error) {
	r.modes = append(r.modes, t.Mode)
	return Content{}, nil
}

// The gate reads the stored state: a proven, confirmed target passes without any lookup or probe; one never proven, one past its
// ValidDays and one switched off are refused, also without any lookup.
func TestContract_INV1_GateReadsTheStoredStateOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.committedIP(ipA)
	dom := e.committedDomain()
	e.advance(time.Minute)
	// an IP the box saw but nobody confirmed, and a typed IP that was never proven
	b := e.detect(ipB)[0]
	typed, err := e.svc.AddTarget(e.ctx(), "admin@acme.example", KindIP, ipC)
	if err != nil {
		t.Fatal(err)
	}
	probes, lookups := e.prober.count(), e.dns.lookups()
	for _, id := range []string{a.ID, dom.ID} {
		if ok, why := e.scannable(id); !ok || why != "" {
			t.Fatalf("a proven target: %v %q", ok, why)
		}
	}
	if ok, err := e.svc.ScannableIP(e.ctx(), scanModule, netip.MustParseAddr(ipA)); err != nil || !ok {
		t.Fatalf("ScannableIP of a proven IP: %v %v", ok, err)
	}
	if ok, why := e.scannable(b.ID); ok || why != BlockedNoCommitment {
		t.Fatalf("an unconfirmed target: %v %q", ok, why)
	}
	if ok, why := e.scannable(typed.ID); ok || why == "" {
		t.Fatalf("an unproven typed IP: %v %q", ok, why)
	}
	if ok, _ := e.svc.ScannableIP(e.ctx(), scanModule, netip.MustParseAddr(ipC)); ok {
		t.Fatal("an unproven typed IP is scannable")
	}
	if e.prober.count() != probes || e.dns.lookups() != lookups {
		t.Fatalf("the gate asked the network: probes %d -> %d, lookups %d -> %d", probes, e.prober.count(), lookups, e.dns.lookups())
	}
	// past its days
	e.advance(91 * 24 * time.Hour)
	for _, id := range []string{a.ID, dom.ID} {
		if ok, why := e.scannable(id); ok || why != BlockedExpired {
			t.Fatalf("an expired target: %v %q", ok, why)
		}
	}
	if ok, _ := e.svc.ScannableIP(e.ctx(), scanModule, netip.MustParseAddr(ipA)); ok {
		t.Fatal("an IP past its proof is scannable")
	}
	if e.prober.count() != probes || e.dns.lookups() != lookups {
		t.Fatal("the gate asked the network for an expired target")
	}
}

// The box's own IP that the box does not go out through now keeps its proof for ValidDays: it is proven (never "not current") and
// scannable, in the target, in the tree and for the gate, and reading them asks the network nothing.
func TestContract_INV13_AnIPTheBoxNoLongerGoesOutThroughIsStillProvenAndScannable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := e.committedIP(ipA)
	e.advance(time.Minute)
	e.fullAs(ipB) // the box moved to B: the full check did not see A
	probes := e.prober.count()
	if s := e.proofState(a.ID); s != ProofProven {
		t.Fatalf("proof state = %q, want %q", s, ProofProven)
	}
	v := e.target(a.ID)
	if !v.Scannable || v.BlockedReason != nil || v.Status != "verified" {
		t.Fatalf("the target: %+v", v)
	}
	if ok, why := e.scannable(a.ID); !ok || why != "" {
		t.Fatalf("gate: %v %q", ok, why)
	}
	tree, err := e.svc.Tree(e.ctx())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range tree.Items {
		if x.ID == a.ID && (x.Proof.State != ProofProven || x.Blocked != nil) {
			t.Fatalf("tree: %+v", x)
		}
	}
	for _, d := range []time.Duration{10 * time.Minute, 3 * time.Hour, 20 * 24 * time.Hour} {
		e.advance(d)
		if ok, why := e.scannable(a.ID); !ok || why != "" {
			t.Fatalf("after %v: %v %q", d, ok, why)
		}
	}
	if e.prober.count() != probes {
		t.Fatal("reading the state probed the network")
	}
	e.advance(70 * 24 * time.Hour) // 90 days after the last sighting
	if s := e.proofState(a.ID); s != ProofExpired {
		t.Fatalf("proof state after ValidDays = %q", s)
	}
}

// A target needs no acceptance to be scanned deep: its mode is full with the disruptive checks (its deep-scan settings narrow it); a
// person's scan runs them, a scan the box runs by itself never does.
func TestContract_Terms_AcceptedByDefault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.committedIP(ipA).ID
	if m := (Target{}).mode(); m != modeAll {
		t.Fatalf("mode of a target = %+v", m)
	}
	v := e.target(id)
	if !v.FullScan || v.TermsNotice.Version != TermsVersion || !strings.Contains(v.TermsNotice.Text, "By adding "+ipA) {
		t.Fatalf("view: full %v notice %+v", v.FullScan, v.TermsNotice)
	}
	if m, err := e.svc.ModeNow(e.ctx(), "admin@acme.example", id); err != nil || m != modeDefault { // the default settings leave out DoS
		t.Fatalf("a person's scan: %+v %v", m, err)
	}
	if m, err := e.svc.ModeNow(e.ctx(), SystemUser, id); err != nil || m != modeDeepOnly {
		t.Fatalf("a scan the box runs by itself: %+v %v", m, err)
	}
	r := &modeRunner{}
	e.svc.SetRunner(r)
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if len(r.modes) != 1 || r.modes[0] != modeDefault {
		t.Fatalf("Scan now: %+v", r.modes)
	}
	e.allGroups(id)
	e.advance(ScanEvery)
	if _, err := e.svc.Scan(e.ctx(), "operator@acme.example", id); err != nil {
		t.Fatal(err)
	}
	if len(r.modes) != 2 || r.modes[1] != modeAll {
		t.Fatalf("Scan now with every group on: %+v", r.modes)
	}
}

// recheck is a person's check of a target's proof (Verify): the one thing besides the box's own re-check that renews or warns about a
// proof. A scan never does; it reads what is stored.
func (e *env) recheck(id string) {
	e.t.Helper()
	e.advance(DomainCheckEvery)
	if _, err := e.svc.Verify(e.ctx(), "operator@acme.example", id); err != nil && !isOutcome(err) {
		e.t.Fatal(err)
	}
}
