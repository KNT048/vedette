package scan

import (
	"context"
	"slices"
	"testing"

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
// that consent (at its address), checked, and the consent is audited per device before anything is sent. The policy is asked with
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
