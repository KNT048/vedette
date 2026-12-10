package main

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// What the pages read of a platform question through the API (the typed responses): the possible list carries the question's
// answers, each with what it decides and the suggested one with its evidence; once answered, the device page shows the answer on the
// software line, and clearing it asks again.
func TestWiringThePagesReadAPlatformQuestionAndItsAnswer(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-123158", "OpenBSD", "OpenSSH")
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.30.48")}
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Nmap, nil, []observe.Software{
		{Display: "OpenSSH 6.9", Vendor: "OpenBSD", Product: "OpenSSH", Version: "6.9", KevKeys: []string{"openbsd|openssh"}, Confidence: 0.9},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.d.Inventory.ReplaceServices(ctx, hint, observe.Nmap, observe.ServiceScope{}, []observe.Service{
		{Port: 22, Proto: "tcp", Name: "ssh", Product: "OpenSSH", Version: "6.9", Confidence: 0.9},
	}); err != nil {
		t.Fatal(err)
	}
	addrs, err := s.d.Inventory.AddressMap(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := addrs["192.168.30.48"]

	possible := func() map[string]any {
		t.Helper()
		c, b := s.do("GET", "/findings/possible?device="+id+"&limit=50", "viewer", "")
		if c != 200 {
			t.Fatalf("possible: %d %v", c, b)
		}
		items, _ := at(b, "items").([]any)
		for _, it := range items {
			if at(it, "cve") == "CVE-2026-123158" {
				return it.(map[string]any)
			}
		}
		return nil
	}
	row := possible()
	if row == nil || at(row, "kind") != "platform" {
		t.Fatalf("the platform question's row: %v", row)
	}
	choices, _ := at(row, "choices").([]any)
	if len(choices) < 2 {
		t.Fatalf("choices %v", at(row, "choices"))
	}
	other := choices[len(choices)-1]
	if at(other, "label") != "Another system" || at(other, "outcome") != "not_affected" || at(other, "chosen") != true ||
		at(other, "evidence") != "The device states JUNOS 15.1R7.9 over SNMP." || at(other, "platform", "not", 0) != "alpine" || at(other, "os") != nil {
		t.Fatalf("another system %v", other)
	}
	if at(choices[0], "outcome") == nil || at(choices[0], "says") == nil || at(choices[0], "platform", "is") == nil {
		t.Fatalf("the first answer %v", choices[0])
	}
	line, _ := at(row, "software", "id").(string)

	softwareLine := func() map[string]any {
		t.Helper()
		c, b := s.do("GET", "/inventory/devices/"+id, "viewer", "")
		if c != 200 {
			t.Fatalf("device: %d %v", c, b)
		}
		sw, _ := at(b, "asset", "software").([]any)
		for _, l := range sw {
			if at(l, "id") == line {
				return l.(map[string]any)
			}
		}
		t.Fatalf("no line %s in %v", line, sw)
		return nil
	}
	if p := at(softwareLine(), "platform"); p != nil {
		t.Fatalf("before the answer the line says %v", p)
	}
	if c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", `{"platform":{"not":["alpine"]}}`); c != 200 || at(b, "changed") != true {
		t.Fatalf("answer: %d %v", c, b)
	} else if prev, ok := b["previous"]; !ok || prev != nil {
		t.Fatalf("the line held no answer before: previous must be null, got %v (present %v)", prev, ok)
	}
	if c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", `{"platform":{"not":["alpine"]}}`); c != 200 || at(b, "changed") != false {
		t.Fatalf("the same answer again: %d %v", c, b)
	} else if _, ok := b["previous"]; ok {
		t.Fatalf("nothing changed, so nothing to undo: %v", b)
	}
	// another question's "Another system" on the same line, then its Undo: the first answer stays
	c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", `{"platform":{"not":["windows"]}}`)
	if c != 200 || at(b, "previous", "not", 0) != "alpine" {
		t.Fatalf("a second answer: %d %v", c, b)
	}
	if c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", `{"platform":{"not":["alpine"],"replace":true}}`); c != 200 || at(b, "changed") != true {
		t.Fatalf("undo of the second answer: %d %v", c, b)
	}
	if n, _ := at(softwareLine(), "platform", "not_on").([]any); len(n) != 1 || n[0] != "Alpine Linux" {
		t.Fatalf("after the undo the line says %v", at(softwareLine(), "platform"))
	}
	p := at(softwareLine(), "platform")
	if by, _ := at(p, "by").(string); at(p, "not_on", 0) != "Alpine Linux" || by == "" || at(p, "at") == nil || at(p, "aside") != nil {
		t.Fatalf("after the answer the line says %v", p)
	}
	if possible() != nil {
		t.Fatal("the question is still listed after the answer")
	}
	if c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", `{"platform":{}}`); c != 200 || at(b, "changed") != true {
		t.Fatalf("clear: %d %v", c, b)
	}
	if p := at(softwareLine(), "platform"); p != nil {
		t.Fatalf("a cleared answer reads %v", p)
	}
	if possible() == nil {
		t.Fatal("clearing the answer did not ask again")
	}
}
