package inventory_test

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// The device page shows a person's answer about a line's system (INV-60): what they said, named in words, who and when; set aside with
// the evidence it moved to while the line's evidence differs; nothing once it is cleared or on a line marked not installed.
func TestSoftwareLines_ShowAPersonsAnswerAboutTheLinesSystem(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.48"
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	e.ok(e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9}}))
	scan := func(ports ...int) {
		t.Helper()
		e.tick(time.Minute)
		sw := []observe.Software{{Display: "OpenSSH 6.9", Vendor: "OpenBSD", Product: "OpenSSH", Version: "6.9", Confidence: 0.9, KevKeys: []string{"openbsd|openssh"}}}
		e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Nmap, nil, sw))
		var svcs []observe.Service
		for _, p := range ports {
			svcs = append(svcs, observe.Service{Port: p, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "6.9", Confidence: 0.9})
		}
		e.ok(e.svc.ReplaceServices(e.ctx(), hint, observe.Nmap, observe.ServiceScope{}, svcs))
	}
	scan(22)
	id := e.idOf(ip)
	line := func() inventory.SoftwareLine {
		t.Helper()
		ls, err := e.svc.SoftwareLines(e.ctx(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range ls {
			if l.Product == "OpenSSH" {
				return l
			}
		}
		t.Fatal("no OpenSSH line")
		return inventory.SoftwareLine{}
	}
	edit := func(p inventory.PlatformEdit) {
		t.Helper()
		if _, err := e.svc.Edit(e.ctx(), "op@acme.example", id, line().ID, inventory.SoftwareEdit{Platform: &p}); err != nil {
			t.Fatal(err)
		}
	}
	if p := line().Platform; p != nil {
		t.Fatalf("before any answer: %+v", p)
	}
	edit(inventory.PlatformEdit{Not: []string{"alpine", "windows"}})
	p := line().Platform
	if p == nil || p.Is != "" || !slices.Equal(p.NotOn, []string{"Alpine Linux", "Windows"}) || p.By != "op@acme.example" || p.At == "" || p.Aside != "" {
		t.Fatalf("the answer reads %+v", p)
	}
	scan(22, 2222) // the same product on another port: set aside, with the evidence it moved to
	if p := line().Platform; p == nil || !strings.Contains(p.Aside, "2222") || !slices.Equal(p.NotOn, []string{"Alpine Linux", "Windows"}) {
		t.Fatalf("set aside, the answer reads %+v", p)
	}
	scan(22) // its evidence is back: it holds again
	if p := line().Platform; p == nil || p.Aside != "" {
		t.Fatalf("holding again, the answer reads %+v", p)
	}
	edit(inventory.PlatformEdit{Is: "Alpine Linux 3.23"})
	if p := line().Platform; p == nil || p.Is != "Alpine Linux 3.23" || len(p.NotOn) != 0 {
		t.Fatalf("a system the line runs on reads %+v", p)
	}
	edit(inventory.PlatformEdit{})
	if p := line().Platform; p != nil {
		t.Fatalf("a cleared answer reads %+v", p)
	}
}
