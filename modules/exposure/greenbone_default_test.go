package exposure

import (
	"slices"
	"strings"
	"testing"
)

// defaultEnv is gbEnv where no administrator has chosen yet: OpenVAS is on by default.
func defaultEnv(t *testing.T) (*env, *fakeGB) {
	t.Helper()
	e, h := gbEnv(t)
	e.exec(`UPDATE exp_setting SET greenbone = 0, greenbone_by = NULL, greenbone_at = NULL WHERE id = 1`)
	return e, h
}

// INV-25: on by default, OpenVAS waits for something to scan. Reading the setting never starts it; the first acceptance of testing
// terms does; withdrawing nothing is needed for that. An administrator's explicit "on" starts it at once and is recorded.
func TestGreenboneIsOnByDefaultAndWaitsForTerms(t *testing.T) {
	t.Parallel()
	e, h := defaultEnv(t)
	v := e.gbState()
	if v.State != GBWaiting || !v.Enabled || v.ChangedBy != nil || str(v.Reason) != gbWaitingReason || h.ups != 0 || h.dialCount() != 0 {
		t.Fatalf("default = %+v, ups %d", v, h.ups)
	}
	if e.svc.GreenboneEnabled(e.ctx()) { // privacy flow 16 sends nothing yet
		t.Fatal("waiting OpenVAS reported as enabled")
	}
	e.svc.GreenboneAtStart(e.ctx()) // a box start with nothing to scan
	e.svc.gb().upWG.Wait()
	if h.ups != 0 {
		t.Fatalf("started at box start with no terms: ups %d", h.ups)
	}
	dom := e.addVerifiedDomain()
	e.acceptTerms(dom.ID, true)
	e.svc.gb().upWG.Wait()
	if h.ups != 1 || !e.svc.GreenboneEnabled(e.ctx()) {
		t.Fatalf("after the first terms: ups %d", h.ups)
	}
	if v := e.gbState(); v.State == GBWaiting || v.State == GBOff {
		t.Fatalf("after the terms = %+v", v)
	}
	// the first start by default is said once, by the system, with its cause and its download; the page says it starts now
	var rows []auditRow
	for _, a := range e.audits() {
		if a.Action == "exposure.greenbone" {
			rows = append(rows, a)
		}
	}
	if len(rows) != 1 || rows[0].User != SystemUser || !strings.Contains(rows[0].Detail, "started by default (the testing terms of "+dom.Value+" were accepted)") ||
		!strings.Contains(rows[0].Detail, "41 GB feed") {
		t.Fatalf("audit = %+v", rows)
	}
	e.svc.GreenboneAtStart(e.ctx()) // a later start (the box restarts) adds no row
	e.svc.gb().upWG.Wait()
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'exposure.greenbone'`); n != 1 {
		t.Fatalf("audit rows after a restart = %d", n)
	}
}

// An administrator's "on" while it is on by default is still recorded and starts it at once, without any terms.
func TestGreenboneOnByDefaultAnAdministratorsOnStartsItNow(t *testing.T) {
	t.Parallel()
	e, h := defaultEnv(t)
	v := e.enable()
	if h.ups != 1 || str(v.ChangedBy) != "admin@acme.example" || !slices.Contains(e.auditActions(), "exposure.greenbone") {
		t.Fatalf("enable = %+v, ups %d", v, h.ups)
	}
}

// An administrator's "off" wins over the default: the terms do not start it.
func TestGreenboneOffByAnAdministratorStaysOffAfterTerms(t *testing.T) {
	t.Parallel()
	e, h := defaultEnv(t)
	if _, err := e.svc.SetGreenbone(e.ctx(), "admin@acme.example", false); err != nil {
		t.Fatal(err)
	}
	dom := e.addVerifiedDomain()
	e.acceptTerms(dom.ID, true)
	e.svc.gb().upWG.Wait()
	if v := e.gbState(); v.State != GBOff || h.ups != 0 {
		t.Fatalf("off then terms = %+v, ups %d", v, h.ups)
	}
}

// On by default on a box below the preflight floors: it never starts, the page says why, a scan's line says why.
func TestGreenboneOnByDefaultStaysOffOnASmallBox(t *testing.T) {
	t.Parallel()
	e, h := defaultEnv(t)
	e.svc.gb().memInfo = func() (int64, int64, error) { return 4_000_000_000, 2e9, nil }
	dom := e.addVerifiedDomain()
	e.acceptTerms(dom.ID, true)
	e.svc.gb().upWG.Wait()
	v := e.gbState()
	const why = "OpenVAS is on by default but cannot run on this box: This box has 4.0 GB of memory; OpenVAS needs at least 6.0 GB."
	if v.State != GBOff || str(v.Reason) != why || h.ups != 0 {
		t.Fatalf("small box = %+v, ups %d", v, h.ups)
	}
	run, line, err := e.svc.greenbonePlan(e.ctx(), ScanTarget{Kind: KindIP, Value: "203.0.113.7", Mode: ScanMode{Full: true, OpenVAS: true}})
	if err != nil || run || line != why {
		t.Fatalf("plan = %v %q %v", run, line, err)
	}
}
