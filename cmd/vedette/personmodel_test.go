package main

import (
	"database/sql"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// A person's model of a device (inventory INV-66) may add or narrow what matching reads where the device states no model; where the
// device's own answer states another, that statement keeps deciding, so a claim nobody verified never hides a finding the device's own
// model supports. Through the real wiring: Record, PatchDevice, MatchInput, the findings match.
func TestPersonsModelNeverHidesTheDevicesOwnFinding(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	now := time.Now().UTC()
	// both flaws are NVD's "junos before 20.4"; CISA names the EX Series for the first and the MX Series for the second
	for _, v := range []struct{ cve, name string }{
		{"CVE-2099-73001", "Juniper Junos OS EX Series Missing Authentication Vulnerability"},
		{"CVE-2099-73002", "Juniper Junos OS MX Series Denial of Service Vulnerability"},
	} {
		if err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
			if err := seedKEVRow(ctx, tx, v.cve, "Juniper", "Junos OS", v.name, now.AddDate(0, -1, 0), false, false); err != nil {
				return err
			}
			if err := seedNVD(ctx, tx, v.cve, now.AddDate(-1, 0, 0), 0); err != nil {
				return err
			}
			return seedRange(ctx, tx, v.cve, "cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*", "", "", "", "20.4")
		}); err != nil {
			t.Fatal(err)
		}
	}
	device := func(mac, ip string, snmp map[observe.Field]string) string {
		t.Helper()
		hint := observe.AssetHint{MAC: mac, IP: netip.MustParseAddr(ip)}
		if err := s.d.Inventory.Record(ctx, []observe.Observation{
			{AssetHint: hint, Field: observe.MAC, Value: mac, Source: observe.Passive, Confidence: 0.9, SeenAt: now},
			{AssetHint: hint, Field: observe.Vendor, Value: "Juniper Networks", Source: observe.Passive, Confidence: 0.6, SeenAt: now},
			{AssetHint: hint, Field: observe.Kind, Value: "switch", Source: observe.Passive, Confidence: 0.6, SeenAt: now},
		}); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT id FROM inv_asset WHERE mac = ?`, mac).Scan(&id); err != nil {
			t.Fatal(err)
		}
		var batch []observe.Observation
		for f, v := range snmp {
			batch = append(batch, observe.Observation{AssetHint: observe.AssetHint{Device: id}, Field: f, Value: v, Source: observe.SNMP, Confidence: 0.9, SeenAt: now})
		}
		if len(batch) > 0 {
			if err := s.d.Inventory.Record(ctx, batch); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	person := func(id string, model *string) {
		t.Helper()
		if err := s.d.Inventory.PatchDevice(ctx, "op@example.test", id, inventory.Patch{Model: model}); err != nil {
			t.Fatal(err)
		}
		if err := findingsJobs(*s.d)[0].Run(ctx); err != nil {
			t.Fatal(err)
		}
		s.idleWithin(ctx)
	}
	open := func(id string) []string {
		t.Helper()
		recs, err := s.d.Findings.List(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range recs {
			out = append(out, r.CVE)
		}
		slices.Sort(out)
		return out
	}
	model := func(id string) (string, string) {
		t.Helper()
		m, ok, err := s.d.Inventory.MatchInput(ctx, id)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return m.Model, m.ModelCorrection
	}

	// (1) the device states EX4300-48T over SNMP: the EX flaw is a finding; a typed MX480 changes none of it
	stated := device("3c:8a:b0:73:00:01", "192.0.2.73", map[observe.Field]string{observe.Model: "EX4300-48T", observe.OS: "JUNOS 15.1R7.9"})
	if err := findingsJobs(*s.d)[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	s.idle()
	before := open(stated)
	if !slices.Contains(before, "CVE-2099-73001") {
		t.Fatalf("the EX flaw is no finding on a device that states EX4300-48T: %v", before)
	}
	person(stated, ptrStr2("MX480"))
	if m, said := model(stated); m != "EX4300-48T" || said == "" {
		t.Errorf("matching reads %q (%q): the device's own model must decide", m, said)
	}
	if got := open(stated); !slices.Equal(got, before) {
		t.Errorf("a typed MX480 changed the findings of a device that states EX4300-48T: %v -> %v", before, got)
	}
	// "keep mine" on the page does not change what is matched
	if err := s.d.Inventory.KeepEntered(ctx, "op@example.test", stated, "model", "EX4300-48T"); err != nil {
		t.Fatal(err)
	}
	if m, _ := model(stated); m != "EX4300-48T" {
		t.Errorf("after Keep mine matching reads %q", m)
	}
	person(stated, ptrStr2("")) // cleared: the device's own model, no correction named
	if m, said := model(stated); m != "EX4300-48T" || said != "" {
		t.Errorf("after the clear: %q %q", m, said)
	}

	// (2) the device states no model: a typed model stands as one the device has, so the EX-only flaw is ruled out, and clearing opens it again
	// (the model is typed before the first match: a series that rules a flaw out stops a new finding, it does not close an open one)
	bare := device("3c:8a:b0:73:00:02", "192.0.2.74", nil)
	person(bare, ptrStr2("MX480"))
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: observe.AssetHint{Device: bare}, Field: observe.OS, Value: "JUNOS 15.1R7.9", Source: observe.SNMP, Confidence: 0.9, SeenAt: now}}); err != nil {
		t.Fatal(err)
	}
	if err := findingsJobs(*s.d)[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	s.idle()
	if m, said := model(bare); m != "MX480" || said == "" {
		t.Errorf("matching reads %q (%q)", m, said)
	}
	if got := open(bare); slices.Contains(got, "CVE-2099-73001") {
		t.Errorf("a typed MX480 on a device that states no model behaves as a stated model: the EX-only flaw stays open: %v", got)
	}
	person(bare, ptrStr2(""))
	if m, said := model(bare); m != "" || said != "" {
		t.Errorf("after the clear: %q %q", m, said)
	}
	if got := open(bare); !slices.Contains(got, "CVE-2099-73001") || !slices.Contains(got, "CVE-2099-73002") {
		t.Errorf("clearing restores the finding: %v", got)
	}
}

func ptrStr2(s string) *string { return &s }
