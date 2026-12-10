package inventory_test

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// INV-60: a person's answer about the system a software line runs on is a correction of the line, never of the device's OS. Findings
// reads it on the line (MatchSoftware.Platform) with the ports a scan read the line on (Ports). It holds when the version moves; it is
// set aside, with one history row, when the evidence it was given against moves (the same product on another port, a container), and
// holds again when that evidence is back.
func TestPlatformSaid_ALineCorrectionThatLapsesWithItsEvidence(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.47"
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	if err := e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	scan := func(version string, ports ...int) {
		t.Helper()
		e.tick(time.Minute)
		sw := []observe.Software{{Display: "OpenSSH " + version, Vendor: "OpenBSD", Product: "OpenSSH", Version: version, Confidence: 0.9, KevKeys: []string{"openbsd|openssh"}}}
		e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Nmap, nil, sw))
		var svcs []observe.Service
		for _, p := range ports {
			svcs = append(svcs, observe.Service{Port: p, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: version, Confidence: 0.9})
		}
		e.ok(e.svc.ReplaceServices(e.ctx(), hint, observe.Nmap, observe.ServiceScope{}, svcs))
	}
	scan("6.9", 22)
	id := e.idOf(ip)
	line := func() inventory.MatchSoftware {
		t.Helper()
		d, ok, err := e.svc.MatchInput(e.ctx(), id)
		if err != nil || !ok {
			t.Fatalf("MatchInput: %v %v", ok, err)
		}
		if d.ManualOS == "" && d.OS != "JUNOS 15.1R7.9" {
			t.Fatalf("the device's OS is %q: an answer about a line never changes it", d.OS)
		}
		for _, s := range d.Software {
			if s.Product == "OpenSSH" {
				return s
			}
		}
		t.Fatal("no OpenSSH line")
		return inventory.MatchSoftware{}
	}
	sw := line()
	if !slices.Equal(sw.Ports, []int{22}) || sw.Platform != nil {
		t.Fatalf("before the answer: ports %v, platform %+v", sw.Ports, sw.Platform)
	}
	edit := func(p inventory.PlatformEdit) bool {
		t.Helper()
		changed, err := e.svc.Edit(e.ctx(), "op@acme.example", id, sw.ID, inventory.SoftwareEdit{Platform: &p})
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	e.ev.reset()
	if !edit(inventory.PlatformEdit{Not: []string{"alpine"}}) {
		t.Fatal("the first answer changed nothing")
	}
	if n := len(e.ev.named(inventory.EventSoftwareChanged)); n != 1 {
		t.Fatalf("%d software events after the answer, want 1 (findings matches the device again)", n)
	}
	if p := line().Platform; p == nil || !slices.Equal(p.Not, []string{"alpine"}) || p.By != "op@acme.example" {
		t.Fatalf("the answer reads %+v", p)
	}
	if edit(inventory.PlatformEdit{Not: []string{"alpine"}}) {
		t.Fatal("the same answer again wrote something")
	}
	edit(inventory.PlatformEdit{Not: []string{"windows"}}) // another question's "Another system": both hold
	if p := line().Platform; p == nil || !slices.Equal(p.Not, []string{"alpine", "windows"}) {
		t.Fatalf("answers to two questions read %+v", p)
	}
	if _, err := e.svc.Edit(e.ctx(), "op@acme.example", id, sw.ID, inventory.SoftwareEdit{Platform: &inventory.PlatformEdit{Is: "Alpine <b>"}}); !isCode(err, "bad_platform") {
		t.Fatalf("a system name with markup: %v", err)
	}
	v := "7.0"
	if _, err := e.svc.Edit(e.ctx(), "op@acme.example", id, sw.ID, inventory.SoftwareEdit{Platform: &inventory.PlatformEdit{Not: []string{"alpine"}}, Version: &v}); !isCode(err, "bad_edit") {
		t.Fatalf("a system with a version: %v", err)
	}

	scan("7.0", 22) // a new version on the same port: the build's system does not move with it
	if p := line().Platform; p == nil || len(p.Not) != 2 {
		t.Fatalf("after a version change the answer reads %+v", p)
	}
	scan("7.0") // a scan that read the product but not its port: transitional, the answer holds
	if p := line().Platform; p == nil {
		t.Fatal("a scan that missed the port set the answer aside")
	}
	scan("7.0", 22)
	e.ev.reset()
	scan("7.0", 22, 2222) // the same product on another port (a container may forward it): asked again
	if p := line(); p.Platform != nil || !slices.Equal(p.Ports, []int{22, 2222}) {
		t.Fatalf("after a second port: platform %+v, ports %v", p.Platform, p.Ports)
	}
	if n := len(e.ev.named(inventory.EventSoftwareChanged)); n == 0 {
		t.Fatal("setting the answer aside did not tell findings")
	}
	scan("7.0", 22, 2222)
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE software_id = ? AND kind = 'platform_set_aside' AND to_version = 'nmap, ports 22,2222; device OS junos'`, sw.ID); n != 1 {
		t.Fatalf("%d history rows setting the answer aside, want one naming the new ports", n)
	}
	scan("7.0", 22) // the container is gone: the answer holds again, said once
	if p := line().Platform; p == nil || len(p.Not) != 2 {
		t.Fatalf("after the second port went: %+v", p)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE software_id = ? AND kind = 'platform_holds'`, sw.ID); n != 1 {
		t.Fatalf("%d history rows saying the answer holds again", n)
	}
	// a scan that misses the line altogether, then reads it again: the line comes back with the answer
	e.tick(time.Minute)
	e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Nmap, nil, nil))
	e.ok(e.svc.ReplaceServices(e.ctx(), hint, observe.Nmap, observe.ServiceScope{}, nil))
	scan("7.0", 22)
	if p := line(); p.ID != sw.ID || p.Platform == nil {
		t.Fatalf("after a missed scan: line %s (was %s), platform %+v", p.ID, sw.ID, p.Platform)
	}
	// the device's own OS: a person sets it to Alpine, which the answer said the line is not: set aside
	alpine := "Alpine Linux 3.21"
	e.ok(e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{OS: &alpine}))
	if p := line().Platform; p != nil {
		t.Fatalf("after the device's OS became Alpine the answer reads %+v", p)
	}
	scan("7.0") // a scan that misses the port excuses the port only, never the device's OS
	if p := line().Platform; p != nil {
		t.Fatalf("a scan without the port brought back an answer the device's OS contradicts: %+v", p)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE software_id = ? AND kind = 'platform_set_aside' AND to_version LIKE '%device OS alpine%'`, sw.ID); n != 1 {
		t.Fatalf("%d history rows setting the answer aside for the device's OS", n)
	}
	none := ""
	e.ok(e.svc.PatchDevice(e.ctx(), "op@acme.example", id, inventory.Patch{OS: &none}))
	scan("7.0", 22, 2222)
	edit(inventory.PlatformEdit{Is: "Alpine Linux 3.23"}) // a system replaces "not" answers
	if p := line().Platform; p == nil || p.Is != "Alpine Linux 3.23" || len(p.Not) != 0 {
		t.Fatalf("a system the line runs on reads %+v", p)
	}
	edit(inventory.PlatformEdit{}) // cleared
	if p := line().Platform; p != nil {
		t.Fatalf("a cleared answer reads %+v", p)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.software_platform'`); n != 4 {
		t.Fatalf("%d audit rows, want one per change (4)", n)
	}
}

// An agent's line: the answer is given against the system the device's OS names. A new release of that system keeps it; another system
// (the machine was reinstalled) sets it aside.
func TestPlatformSaid_AnAgentLineLapsesWhenTheAgentNamesAnotherSystem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.48"
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	os := func(v string) {
		t.Helper()
		e.tick(time.Minute)
		e.ok(e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: v, Source: observe.Agent, Confidence: 0.95}}))
	}
	os("Arch Linux 2026.11")
	e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Osquery, nil, []observe.Software{
		{Display: "OpenSSH", Vendor: "OpenBSD", Product: "OpenSSH", Version: "10.2p1", Confidence: 0.95, KevKeys: []string{"openbsd|openssh"}}}))
	id := e.idOf(ip)
	platform := func() *inventory.PlatformSaid {
		t.Helper()
		d, _, err := e.svc.MatchInput(e.ctx(), id)
		e.ok(err)
		for _, s := range d.Software {
			if s.Product == "OpenSSH" {
				return s.Platform
			}
		}
		t.Fatal("no OpenSSH line")
		return nil
	}
	d, _, err := e.svc.MatchInput(e.ctx(), id)
	e.ok(err)
	_, err = e.svc.Edit(e.ctx(), "op@acme.example", id, d.Software[0].ID, inventory.SoftwareEdit{Platform: &inventory.PlatformEdit{Not: []string{"alpine"}}})
	e.ok(err)
	os("Arch Linux 2026.12") // a new release of the same system
	if platform() == nil {
		t.Fatal("a new release of the agent's system lapsed the answer")
	}
	os("Alpine Linux 3.23.2") // reinstalled
	if p := platform(); p != nil {
		t.Fatalf("another system reported by the agent kept the answer %+v", p)
	}
	if n := e.count(`SELECT count(*) FROM inv_software_event WHERE asset_id = ? AND kind = 'platform_set_aside' AND to_version = 'agent; device OS alpine'`, id); n != 1 {
		t.Fatalf("%d history rows setting the answer aside, want 1", n)
	}
}

// isCode says err is an API error with that code.
func isCode(err error, code string) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Code == code
}
