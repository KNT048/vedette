package main

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/findings"
)

// A firewall's FortiOS line as the active sensor writes it (one reading per port whose service names the OS: SSH on 22, the web admin
// on 443), through inventory's real match input into findings: a person marks the exploited flaw mitigated ("SSH turned off"), then
// the scans see what they see. The mitigation is checked on the services it is about, whatever reading inventory folds into another.
func TestWiringAMitigationIsCheckedOnThePortsItsLineAnsweredOn(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-7301"
	type scan struct {
		ports []int // open TCP ports whose service names FortiOS 7.0.12
		os    bool  // the readings name their port (the sensor writes one per port); false: one reading of the whole device, no port
		// top: a normal scan that looks at ports 1..1000 only (a high port the weekly follow-up found stays); follow: the weekly
		// follow-up's read of these ports alone
		top, follow bool
	}
	run := func(t *testing.T, snmp bool, before ...scan) (findings.Finding, func(scan) findings.Finding) {
		t.Helper()
		var mu sync.Mutex
		now := time.Now().UTC().Truncate(time.Millisecond)
		s := newStackWith(t, func(d *deps) {
			d.Clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		})
		tick := func() { mu.Lock(); now = now.Add(time.Minute); mu.Unlock() }
		ctx := t.Context()
		s.kevAdded(cve, "Fortinet", "FortiOS", now.AddDate(0, -1, 0))
		s.exec(`UPDATE feeds_cve SET nvd_at = ?2, nvd_status = 'Analyzed' WHERE cve = ?1`, cve, store.FormatTS(now))
		s.exec(`INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl) VALUES (?, 'nvd', 'o', 'fortinet', 'fortios', 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*', '', '', '', '7.0.13')`, cve)
		hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.91")}
		if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Hostname, Value: "fw-01", Source: observe.Nmap, Confidence: 0.6}}); err != nil {
			t.Fatal(err)
		}
		os := func(inst string) observe.Software {
			return observe.Software{Display: "fortinet fortios 7.0.12", Vendor: "fortinet", Product: "fortios", Version: "7.0.12", CPE: "cpe:/o:fortinet:fortios",
				Confidence: 0.7, Instance: inst}
		}
		device := ""
		read := func(c scan) {
			t.Helper()
			tick()
			scope := []string{"", "stated"}
			if c.follow {
				scope = nil
			}
			var sw []observe.Software
			var svcs []observe.Service
			for _, p := range c.ports {
				scope = append(scope, observe.PortInstance(p))
				svcs = append(svcs, observe.Service{Port: p, Proto: "tcp", Name: map[bool]string{true: "ssh", false: "https"}[p == 22],
					Product: map[bool]string{true: "FortiSSH", false: "FortiGate web admin"}[p == 22], Confidence: 0.9})
				if c.os {
					sw = append(sw, os(observe.PortInstance(p)))
				}
			}
			if !c.os && len(c.ports) > 0 {
				sw = append(sw, os(""))
			}
			if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Nmap, scope, sw); err != nil {
				t.Fatal(err)
			}
			var within observe.ServiceScope
			switch {
			case c.top:
				within = observe.ServiceScope{Ports: []observe.PortRange{{From: 1, To: 1000}}, KeepFor: 14 * 24 * time.Hour}
			case c.follow:
				for _, p := range c.ports {
					within.Ports = append(within.Ports, observe.PortRange{From: p, To: p})
				}
			}
			if err := s.d.Inventory.ReplaceServices(ctx, hint, observe.Nmap, within, svcs); err != nil {
				t.Fatal(err)
			}
			if device == "" {
				l, err := s.d.Inventory.Devices(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range l.Items {
					if d.IP == "192.0.2.91" {
						device = d.ID
					}
				}
				if device == "" {
					t.Fatal("the scanned firewall is not in the list")
				}
			}
			tick()
			if _, err := s.d.Findings.OnMatchChanged(ctx, device); err != nil {
				t.Fatal(err)
			}
		}
		the := func() findings.Finding {
			t.Helper()
			var id string
			if err := s.d.DB.Reader().QueryRowContext(ctx, `SELECT id FROM fnd_finding WHERE asset_id = ? AND cve = ?`, device, cve).Scan(&id); err != nil {
				t.Fatalf("the firewall's finding: %v", err)
			}
			f, err := s.d.Findings.Finding(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
		for _, c := range before {
			read(c)
		}
		if snmp { // the device's own SNMP answer states the same release: it wins over the scan's readings, which inventory folds
			tick()
			if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.SNMP, nil, []observe.Software{{Display: "FortiOS 7.0.12", Vendor: "fortinet",
				Product: "fortios", Version: "7.0.12", CPE: "cpe:/o:fortinet:fortios", Confidence: 0.9}}); err != nil {
				t.Fatal(err)
			}
		}
		tick()
		if n, _, err := s.d.Findings.Handle(ctx, []string{the().ID}, findings.ResolutionMitigated, "SSH turned off, admin from the console only", time.Time{}, "it@acme.example"); err != nil || n != 1 {
			t.Fatalf("mitigate: %d %v", n, err)
		}
		marked := the()
		return marked, func(c scan) findings.Finding { read(c); return the() }
	}

	t.Run("SSH turned off while the web admin answers on the same line", func(t *testing.T) {
		t.Parallel()
		marked, next := run(t, false, scan{ports: []int{22, 443}, os: true})
		if marked.MitigationPorts == nil || len(marked.MitigationPorts.Ports) != 2 {
			t.Fatalf("the mark's ports: %+v, want 22 and 443", marked.MitigationPorts)
		}
		for range 2 {
			if f := next(scan{ports: []int{443}, os: true}); !f.MitigationSeenAt.IsZero() || f.Resolution != findings.ResolutionMitigated {
				t.Fatalf("SSH closed, the web admin answering: %s %q", f.Resolution, f.MitigationSeen)
			}
		}
		if f := next(scan{ports: []int{22, 443}, os: true}); f.MitigationSeenAt.IsZero() || !strings.HasPrefix(f.MitigationSeen, "ports 22 and 443 still answer") {
			t.Fatalf("SSH answering again: %q", f.MitigationSeen)
		}
	})
	t.Run("SSH still answers", func(t *testing.T) {
		t.Parallel()
		_, next := run(t, false, scan{ports: []int{22}, os: true})
		if f := next(scan{ports: []int{22}, os: true}); !strings.HasPrefix(f.MitigationSeen, "port 22 still answers") {
			t.Fatalf("SSH answering after the mark: %q", f.MitigationSeen)
		}
	})
	t.Run("the device's SNMP answer wins over the scan's readings", func(t *testing.T) {
		t.Parallel()
		marked, next := run(t, true, scan{ports: []int{22, 443}, os: true})
		if marked.MitigationPorts == nil || len(marked.MitigationPorts.Ports) != 2 {
			t.Fatalf("the mark's ports behind the SNMP reading: %+v", marked.MitigationPorts)
		}
		if f := next(scan{ports: []int{443}, os: true}); !f.MitigationSeenAt.IsZero() {
			t.Fatalf("SSH closed: %q", f.MitigationSeen)
		}
		if f := next(scan{ports: []int{22, 443}, os: true}); !strings.HasPrefix(f.MitigationSeen, "ports 22 and 443 still answer") {
			t.Fatalf("SSH answering again behind the SNMP reading: %q", f.MitigationSeen)
		}
	})
	t.Run("a port only the weekly follow-up reads", func(t *testing.T) {
		t.Parallel()
		// the normal scan reads SSH; the weekly follow-up read the line on 8443, outside the normal scan's ports
		marked, next := run(t, false, scan{ports: []int{22}, os: true, top: true}, scan{ports: []int{8443}, os: true, follow: true})
		if marked.MitigationPorts == nil || len(marked.MitigationPorts.Ports) != 2 {
			t.Fatalf("the mark's ports: %+v, want 22 and 8443", marked.MitigationPorts)
		}
		// SSH was not turned off: the next normal scan reads it again; 8443 stays open, unread until the next weekly follow-up
		if f := next(scan{ports: []int{22}, os: true, top: true}); !strings.HasPrefix(f.MitigationSeen, "ports 22 and 8443 still answer") {
			t.Fatalf("SSH answering at the first scan after the mark: %q, want it told at once", f.MitigationSeen)
		}
	})
	t.Run("readings that name no port keep the older rule", func(t *testing.T) {
		t.Parallel()
		marked, next := run(t, false, scan{ports: []int{22, 443}})
		if marked.MitigationPorts == nil || len(marked.MitigationPorts.Ports) != 0 {
			t.Fatalf("the mark's ports: %+v, want none known", marked.MitigationPorts)
		}
		if f := next(scan{ports: []int{443}}); f.MitigationSeenAt.IsZero() || !strings.HasPrefix(f.MitigationSeen, "a network scan still saw") {
			t.Fatalf("a network reading after a mark that knows no port: %q, want it told (noisier, never silent)", f.MitigationSeen)
		}
	})
}

// Two services name a switch's OS, each with its banner version (Cisco SSH 1.25, the web admin 16.5), and their CPE names no release:
// the active sensor writes the OS's readings with no version, so a service's version is never matched as the OS release ("cisco ios
// 1.25" inside "IOS before 16.0"); the match asks for the version instead.
func TestWiringTheOSAServiceNamesNeverTakesTheServicesVersion(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	const cve = "CVE-2026-7399"
	now := time.Now().UTC()
	s.kevAdded(cve, "Cisco", "IOS", now.AddDate(0, -1, 0))
	s.exec(`UPDATE feeds_cve SET nvd_at = ?2, nvd_status = 'Analyzed' WHERE cve = ?1`, cve, store.FormatTS(now))
	s.exec(`INSERT INTO feeds_cve_range (cve, origin, part, vendor, product, cpe, start_incl, start_excl, end_incl, end_excl) VALUES (?, 'nvd', 'o', 'cisco', 'ios', 'cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*', '', '', '', '16.0')`, cve)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.106")}
	if err := s.d.Inventory.Record(ctx, []observe.Observation{{AssetHint: hint, Field: observe.Hostname, Value: "sw-01", Source: observe.Nmap, Confidence: 0.6}}); err != nil {
		t.Fatal(err)
	}
	var sw []observe.Software
	for _, p := range []int{22, 443} { // what softwareOf writes for these services: the CPE's version, none
		sw = append(sw, observe.Software{Display: "cisco ios", Vendor: "cisco", Product: "ios", CPE: "cpe:/o:cisco:ios", Confidence: 0.6, Instance: observe.PortInstance(p)})
	}
	if err := s.d.Inventory.ReplaceSoftware(ctx, hint, observe.Nmap, []string{"", "stated", observe.PortInstance(22), observe.PortInstance(443)}, sw); err != nil {
		t.Fatal(err)
	}
	if err := s.d.Inventory.ReplaceServices(ctx, hint, observe.Nmap, observe.ServiceScope{}, []observe.Service{
		{Port: 22, Proto: "tcp", Name: "ssh", Product: "Cisco SSH", Version: "1.25", Confidence: 0.9},
		{Port: 443, Proto: "tcp", Name: "https", Product: "Cisco IOS http config", Version: "16.5", Confidence: 0.9}}); err != nil {
		t.Fatal(err)
	}
	l, err := s.d.Inventory.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	device := ""
	for _, d := range l.Items {
		if d.IP == "192.0.2.106" {
			device = d.ID
		}
	}
	if _, err := s.d.Findings.OnMatchChanged(ctx, device); err != nil {
		t.Fatal(err)
	}
	if n := s.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = '` + device + `'`); n != 0 {
		t.Errorf("%d findings of the switch from a service's banner version, want none", n)
	}
	if n := s.count(`SELECT count(*) FROM fnd_question WHERE asset_id = '` + device + `'`); n == 0 {
		t.Error("no question asks for the OS release")
	}
}
