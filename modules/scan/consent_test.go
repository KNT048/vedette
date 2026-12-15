package scan

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/scan/nucleiargv"
)

// consentIdentify records the consent each identification carried (ConsentOf), as the wiring hands it to sensor-active.
type consentIdentify struct {
	fakeIdentify
	got map[string]string // device -> address of the consent it carried
}

func (c *consentIdentify) Identify(ctx context.Context, assetID string) (Identification, error) {
	if asset, ip, ok := ConsentOf(ctx); ok && asset == assetID {
		c.mu.Lock()
		c.got[assetID] = ip
		c.mu.Unlock()
	}
	return c.fakeIdentify.Identify(ctx, assetID)
}

// INV-1: a device outside the automatic scope (here outside the networks) is a needs_consent target: Scan now refuses it unless the
// person consented to it in override, an override that is not a target is refused, and with consent the device is identified with
// that consent (at the address it had when the person consented), checked, and the consent is audited per device before anything is
// sent. The policy is asked with
// consented only for that device; the automatic decision never carries it.
func TestContract_INV1_APickWithConsentCrossesTheScope(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	r.giveCheck("a-far")
	r.inv.setPolicy(func(id string, explicit bool) Decision {
		if id == "a-far" {
			return Decision{Reason: reasonOutOfScope, Scope: "outside_networks", Consentable: true}
		}
		return samplePolicy(id, explicit)
	})
	ident := &consentIdentify{got: map[string]string{}}
	r.svc.cfg.Identify = ident
	targets, err := r.svc.Targets(r.ctx())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(targets, func(t TargetView) bool { return t.ID == "a-far" })
	if i < 0 || targets[i].Selectable || targets[i].Reason == nil || *targets[i].Reason != "needs_consent" {
		t.Fatalf("the target list: %+v", targets[i])
	}
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-far"}, nil)
	wantAPI(t, err, 400, "needs_consent")
	_, err = r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01"}, []string{"a-far"})
	wantAPI(t, err, 400, "bad_override")
	if len(r.eng.sent()) != 0 || r.count(`SELECT count(*) FROM core_run`) != 0 {
		t.Fatal("a refused start sent or wrote something")
	}

	v, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-far"}, []string{"a-far"})
	if err != nil {
		t.Fatal(err)
	}
	r.wait()
	if !slices.ContainsFunc(r.eng.sent(), func(j nucleiargv.Job) bool { return j.Targets[0].Host == "10.9.9.9" }) {
		t.Fatalf("the consented device was not checked: %+v", r.eng.sent())
	}
	if ident.got["a-far"] != "10.9.9.9" {
		t.Fatalf("the identification did not carry the consent: %v", ident.got)
	}
	if n := r.count(`SELECT count(*) FROM core_audit WHERE action = 'scan.pick' AND target = 'a-far' AND detail = 'run ` + v.ID + `, with consent outside the automatic scope'`); n != 1 {
		t.Fatalf("scan.pick rows with consent = %d", n)
	}
	if n := r.count(`SELECT count(*) FROM core_audit WHERE action = 'scan.start' AND detail LIKE '%1 with consent outside the automatic scope'`); n != 1 {
		t.Fatalf("scan.start rows naming the consent = %d", n)
	}
}

// consentEnv is a run environment where a-far is outside the automatic scope (a person may consent to it) and has a check to run.
func consentEnv(t *testing.T) *runEnv {
	t.Helper()
	r := newRunEnv(t)
	r.giveCheck("a-far")
	r.inv.setPolicy(func(id string, explicit bool) Decision {
		if id == "a-far" {
			return Decision{Reason: reasonOutOfScope, Scope: "outside_networks", Consentable: true}
		}
		return samplePolicy(id, explicit)
	})
	return r
}

func sentTo(r *runEnv, host string) bool {
	return slices.ContainsFunc(r.eng.sent(), func(j nucleiargv.Job) bool { return j.Targets[0].Host == host })
}

// INV-1: the consent holds for the device at the address it had when the person consented. A device that moved between the press and
// its turn in the run is skipped (moved) and nothing is sent to either address.
func TestContract_INV1_AConsentDoesNotFollowADeviceThatMoved(t *testing.T) {
	t.Parallel()
	r := consentEnv(t)
	r.eng.onRun = func(j nucleiargv.Job) {
		if j.Targets[0].Host == "192.168.10.12" { // while the first device is checked, a-far moves
			r.inv.edit("a-far", func(d *Device) { d.IP = "10.9.9.77" })
		}
	}
	v, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-web01", "a-far"}, []string{"a-far"})
	if err != nil {
		t.Fatal(err)
	}
	r.wait()
	if sentTo(r, "10.9.9.9") || sentTo(r, "10.9.9.77") {
		t.Fatalf("a device that moved after the consent was checked: %+v", r.eng.sent())
	}
	if row := rowOf(r.run(v.ID), "a-far", "skipped"); row == nil || row.Note != skipNote["moved"] {
		t.Fatalf("a-far: %+v", r.run(v.ID).Results)
	}
}

// INV-1: DeviceChanged re-reads the consented device with its consent: a change that keeps it at the consented address does not stop
// its check; one that moves it does.
func TestContract_INV1_DeviceChangedHonoursTheConsent(t *testing.T) {
	t.Parallel()
	for _, moved := range []bool{false, true} {
		r := consentEnv(t)
		r.eng.onRun = func(j nucleiargv.Job) {
			if j.Targets[0].Host != "10.9.9.9" {
				return
			}
			if moved {
				r.inv.edit("a-far", func(d *Device) { d.IP = "10.9.9.77" })
			}
			if err := r.svc.DeviceChanged(r.ctx(), "a-far"); err != nil {
				t.Error(err)
			}
		}
		v, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{"a-far"}, []string{"a-far"})
		if err != nil {
			t.Fatal(err)
		}
		r.wait()
		row := rowOf(r.run(v.ID), "a-far", "")
		if stopped := row != nil && row.Note == noteTurnedOff; stopped != moved {
			t.Fatalf("moved=%v: the device's row %+v", moved, row)
		}
	}
}

// INV-1: a schedule never carries a consent: a device outside the automatic scope is skipped by it, and the policy is never asked with
// consent outside a person's Scan now.
func TestContract_INV1_ASchedulesRunCarriesNoConsent(t *testing.T) {
	t.Parallel()
	r, sched := schedEnv(t)
	r.giveCheck("a-far")
	r.inv.setPolicy(func(id string, explicit bool) Decision {
		if id == "a-far" {
			return Decision{Reason: reasonOutOfScope, Scope: "outside_networks", Consentable: true}
		}
		return samplePolicy(id, explicit)
	})
	save(t, r, sched)
	r.setNow(r.clock.Now().Add(13*time.Hour + 30*time.Second))
	tick(t, r, sched, r.clock.Now())
	if r.scheduled() != 1 {
		t.Fatalf("%d scheduled runs", r.scheduled())
	}
	r.inv.mu.Lock()
	asked := slices.Clone(r.inv.consented)
	r.inv.mu.Unlock()
	if len(asked) != 0 || sentTo(r, "10.9.9.9") {
		t.Fatalf("a schedule's run carried a consent: asked %v, sent %+v", asked, r.eng.sent())
	}
}

// INV-1: a device whose address changes while it is identified is not checked afterwards, with or without a consent: its policy was
// decided for the old address. Its result line says it moved and no job goes to either address.
func TestContract_INV1_ADeviceThatMovesDuringItsIdentificationIsNotChecked(t *testing.T) {
	t.Parallel()
	for _, consent := range []bool{false, true} {
		r := consentEnv(t)
		target := "a-web01"
		old := "192.168.10.12"
		var override []string
		if consent {
			target, old, override = "a-far", "10.9.9.9", []string{"a-far"}
		} else {
			r.giveCheck("a-web01")
		}
		ident := &consentIdentify{got: map[string]string{}}
		ident.then = func(id string) {
			if id == target {
				r.inv.edit(target, func(d *Device) { d.IP = "10.9.9.77" })
			}
		}
		r.svc.cfg.Identify = ident
		v, err := r.svc.StartRun(r.ctx(), "it@acme.example", []string{target}, override)
		if err != nil {
			t.Fatal(err)
		}
		r.wait()
		if sentTo(r, old) || sentTo(r, "10.9.9.77") {
			t.Fatalf("consent=%v: a device that moved during its identification was checked: %+v", consent, r.eng.sent())
		}
		if row := rowOf(r.run(v.ID), target, "skipped"); row == nil || row.Note != skipNote["moved"] {
			t.Fatalf("consent=%v: %+v", consent, r.run(v.ID).Results)
		}
	}
}
