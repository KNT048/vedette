package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// Every row of a line findings reads carries what all the line's network readings say: the open TCP ports they were read on, each with
// its newest reading, and the newest of them, also the readings the resolver folds into another row (one release read on two ports,
// the device's SNMP answer winning over the scan's). A port that closed goes with the scan's list of services (ReplaceServices takes
// its reading); an open port counts whether or not the scan named a product on it; a guess counts for nothing.
func TestMatchInput_EveryRowCarriesTheLinesPorts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.79"
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	e.ok(e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: hint, Field: observe.Hostname, Value: "fw2", Source: observe.Nmap, Confidence: 0.5}}))
	osRow := func(inst string) observe.Software {
		return observe.Software{Display: "fortinet fortios 7.0.12", Vendor: "fortinet", Product: "fortios", Version: "7.0.12", CPE: "cpe:/o:fortinet:fortios",
			Confidence: 0.7, KevKeys: []string{"fortinet|fortios"}, Instance: inst}
	}
	scan := func(ports ...int) {
		t.Helper()
		e.tick(time.Minute)
		scope := []string{"", "stated"}
		var sw []observe.Software
		var svcs []observe.Service
		for _, p := range ports {
			scope = append(scope, observe.PortInstance(p))
			sw = append(sw, osRow(observe.PortInstance(p)))
			product := "FortiGate service"
			if p == 8443 { // a service whose banner names the OS but no product (nmap's v// with an OS CPE and no p//)
				product = ""
			}
			svcs = append(svcs, observe.Service{Port: p, Proto: "tcp", Name: "svc", Product: product, Confidence: 0.9})
		}
		e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Nmap, scope, sw))
		e.ok(e.svc.ReplaceServices(e.ctx(), hint, observe.Nmap, observe.ServiceScope{}, svcs))
	}
	id := e.idOf(ip)
	line := func(tag string) (rows []inventory.MatchSoftware) {
		t.Helper()
		d, _, err := e.svc.MatchInput(e.ctx(), id)
		e.ok(err)
		for _, s := range d.Software {
			if s.Product == "fortios" {
				rows = append(rows, s)
			}
		}
		if len(rows) == 0 {
			t.Fatalf("%s: no row of the line", tag)
		}
		for _, r := range rows[1:] {
			if len(r.LinePorts) != len(rows[0].LinePorts) || r.LineReadAt != rows[0].LineReadAt {
				t.Fatalf("%s: rows of one line carry different ports: %+v", tag, rows)
			}
		}
		return rows
	}
	ports := func(rows []inventory.MatchSoftware) (out []int) {
		for _, p := range rows[0].LinePorts {
			out = append(out, p.Port)
		}
		return out
	}

	scan(22, 443)
	rows := line("SSH and the web admin")
	if got := ports(rows); len(got) != 2 || got[0] != 22 || got[1] != 443 {
		t.Fatalf("SSH and the web admin: ports %v, want [22 443] (%d rows reach findings)", got, len(rows))
	}
	first := rows[0].LinePorts[0].SeenAt

	scan(443) // SSH turned off: the scan's list of services no longer has port 22, and its reading goes with it
	rows = line("SSH off")
	if got := ports(rows); len(got) != 1 || got[0] != 443 || rows[0].LinePorts[0].SeenAt <= first || rows[0].LineReadAt != rows[0].LinePorts[0].SeenAt {
		t.Fatalf("SSH off: %+v, want only 443, read again", rows[0].LinePorts)
	}

	scan(22, 443, 8443)
	if got := ports(line("a port with no product")); len(got) != 3 || got[2] != 8443 {
		t.Fatalf("a port the scan named no product on: ports %v, want [22 443 8443]", got)
	}

	scan(22, 443)
	e.tick(time.Minute) // the device's own SNMP answer states the same release: its reading wins, the scan's are folded
	e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.SNMP, nil, []observe.Software{{Display: "FortiOS 7.0.12", Vendor: "fortinet", Product: "fortios",
		Version: "7.0.12", CPE: "cpe:/o:fortinet:fortios", Confidence: 0.9, KevKeys: []string{"fortinet|fortios"}}}))
	rows = line("with SNMP")
	if got := ports(rows); len(got) != 2 || rows[0].LineReadAt == "" {
		t.Fatalf("with SNMP: ports %v, newest %q (sources %v), want the scan's two ports behind the SNMP row", got, rows[0].LineReadAt, rows[0].Source)
	}
}

// Two services name a switch's OS, each with its own banner version (Cisco SSH 1.25, the web admin 16.5): the active sensor writes the
// OS's readings with the CPE's version only (none here), so findings never reads a service's version as the OS release, and the line
// still knows both ports.
func TestMatchInput_TheOSTwoServicesNameReadsNoServicesVersion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const ip = "192.0.2.84"
	hint := observe.AssetHint{IP: netip.MustParseAddr(ip)}
	e.ok(e.svc.Record(e.ctx(), []observe.Observation{{AssetHint: hint, Field: observe.Hostname, Value: "sw3", Source: observe.Nmap, Confidence: 0.5}}))
	for range 2 {
		e.tick(time.Minute)
		var sw []observe.Software
		for _, p := range []int{22, 443} {
			sw = append(sw, observe.Software{Display: "cisco ios", Vendor: "cisco", Product: "ios", CPE: "cpe:/o:cisco:ios", Confidence: 0.6,
				KevKeys: []string{"cisco|ios"}, Instance: observe.PortInstance(p)})
		}
		e.ok(e.svc.ReplaceSoftware(e.ctx(), hint, observe.Nmap, []string{"", "stated", observe.PortInstance(22), observe.PortInstance(443)}, sw))
		e.ok(e.svc.ReplaceServices(e.ctx(), hint, observe.Nmap, observe.ServiceScope{}, []observe.Service{
			{Port: 22, Proto: "tcp", Name: "ssh", Product: "Cisco SSH", Version: "1.25", Confidence: 0.9},
			{Port: 443, Proto: "tcp", Name: "https", Product: "Cisco IOS http config", Version: "16.5", Confidence: 0.9}}))
	}
	d, _, err := e.svc.MatchInput(e.ctx(), e.idOf(ip))
	e.ok(err)
	n := 0
	for _, s := range d.Software {
		if s.Product != "ios" {
			continue
		}
		n++
		if s.Version != "" || len(s.LinePorts) != 2 {
			t.Errorf("a row of the OS line: version %q, ports %+v; want no version and both ports", s.Version, s.LinePorts)
		}
	}
	if n == 0 {
		t.Fatal("no row of the OS line")
	}
}
