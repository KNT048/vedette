package main

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/findings"
)

// The real case through the API, inventory, the bus and findings: a Juniper switch that states its Junos to Vedette's SNMP read, an
// OpenSSH a network scan read on port 22, and CVE-2026-123158, which the hand list limits to Alpine's build. The question's answers
// carry what each decides, "Another system" chosen with the switch's own statement. The person's answer is a correction of the line:
// the question goes, the outcome says so, and the device keeps its OS.
func TestWiringAPlatformAnswerSettlesTheQuestionAndKeepsTheDevicesOS(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	s.kev("CVE-2026-123158", "OpenBSD", "OpenSSH")
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.168.30.47")}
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
	id := addrs["192.168.30.47"]
	if n := s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = ? AND kind = 'platform'`, id); n != 1 {
		t.Fatalf("%d platform questions, want 1", n)
	}
	var detail string
	if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT detail FROM fnd_question WHERE asset_id = ? AND kind = 'platform'`, id).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	var d findings.QuestionDetail
	if err := json.Unmarshal([]byte(detail), &d); err != nil {
		t.Fatal(err)
	}
	if n := len(d.Answers); n < 2 {
		t.Fatalf("answers %+v", d.Answers)
	}
	other := d.Answers[len(d.Answers)-1]
	if other.Label != "Another system" || other.Outcome != findings.AnswerOutcomeNotAffected || !other.Chosen ||
		other.Evidence != "The device states JUNOS 15.1R7.9 over SNMP." || other.Platform == nil {
		t.Fatalf("another system %+v", other)
	}
	m, _, err := s.d.Inventory.MatchInput(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	line := ""
	for _, sw := range m.Software {
		if sw.Product == "OpenSSH" {
			line = sw.ID
		}
	}
	body, _ := json.Marshal(map[string]any{"platform": other.Platform})
	c, b := s.do("PATCH", "/inventory/devices/"+id+"/software/"+line, "operator", string(body))
	if c != 200 || at(b, "changed") != true || at(b, "outcome", "state") != "settled" || at(b, "outcome", "questions", "removed") != 1.0 {
		t.Fatalf("answer: %d %v", c, b)
	}
	if n := s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = ?`, id); n != 0 {
		t.Fatalf("%d questions left after the answer", n)
	}
	if n := s.nf(id, ""); n != 0 {
		t.Fatalf("%d findings after another system", n)
	}
	if m, _, _ = s.d.Inventory.MatchInput(ctx, id); m.OS != "JUNOS 15.1R7.9" || m.ManualOS != "" {
		t.Fatalf("the device's OS is %q (person's %q) after an answer about a line", m.OS, m.ManualOS)
	}
}
