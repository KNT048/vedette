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
// the device's SNMP answer winning over the scan's). A port that closed is left out though its reading stays until a scan reads that
// port again; a guess counts for nothing.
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
			svcs = append(svcs, observe.Service{Port: p, Proto: "tcp", Name: "svc", Product: "FortiGate service", Confidence: 0.9})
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

	scan(443) // SSH turned off: its reading stays (the scan did not read port 22), its port is gone from the open ports
	rows = line("SSH off")
	if got := ports(rows); len(got) != 1 || got[0] != 443 || rows[0].LinePorts[0].SeenAt <= first || rows[0].LineReadAt != rows[0].LinePorts[0].SeenAt {
		t.Fatalf("SSH off: %+v, want only 443, read again", rows[0].LinePorts)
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
