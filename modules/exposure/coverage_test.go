package exposure

import (
	"testing"
)

// topThousand is a stand-in for the ports the default scan's nmap says it probed (its own most common ports): 1 to 1000.
func topThousand() []int {
	out := make([]int, 0, 1000)
	for p := 1; p <= 1000; p++ {
		out = append(out, p)
	}
	return out
}

// verdictOf is the verdict a written scan of the replay's IP gave a port ("" when none: the scan did not probe it).
func verdictOf(w written, port int) string {
	v, _ := w.verdicts.of("198.51.100.2", port)
	return v.v
}

// INV-22: a port outside the fixed list counts as checked only by a scan whose service step probed it, in this scan and in the scan
// before alike. 666 is open from a deep scan; scan A is a default scan whose nmap step failed (it probed only the fixed list); scan B
// probed 666 and missed it. A did not probe 666, so it is not the first miss: after B the service is still open. Scan C probes and
// misses it too: two scans that probed it missed it, so C closes it.
func TestCoverage_TopPortNeedsTwoScansThatProbedIt(t *testing.T) {
	t.Parallel()
	f := loadReplay(t)
	e := replayEnv(t, f)
	const ip = "198.51.100.2"
	port := func(p int) PortRow { return PortRow{IP: ip, Port: p, Service: "http", Ident: IdentProbed} }
	state := func(p int) string {
		var st string
		if err := e.db.Reader().QueryRowContext(e.ctx(), `SELECT state FROM exp_service WHERE target_id = 'xt-ip' AND port = ?`, p).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	partial := []NotCheckedRow{{Kind: "ports", Text: notOtherPortsIP}}

	deep := e.replay("xt-ip", "2026-11-18T02:00:00.000Z", Content{Ports: []PortRow{port(80), port(666)}})
	if v := verdictOf(deep, 666); v != verdictOpen {
		t.Fatalf("the deep scan's verdict of 666: %q", v)
	}
	a := e.replay("xt-ip", "2026-11-19T02:00:00.000Z", Content{Ports: []PortRow{port(80)}, NotChecked: partial})
	if v := verdictOf(a, 666); v != "" || state(666) != ServiceOpen {
		t.Fatalf("scan A (nmap failed): verdict of 666 %q, 666 %s", v, state(666))
	}
	probed := map[string][]int{ip: topThousand()}
	b := e.replay("xt-ip", "2026-11-20T02:00:00.000Z", Content{Ports: []PortRow{port(80)}, NotChecked: partial, Probed: probed})
	if v := verdictOf(b, 666); v != verdictClosed || b.counts.ClosedServices != 0 || state(666) != ServiceOpen {
		t.Fatalf("scan B (first scan that probed 666): verdict %q, counts %+v, 666 %s", v, b.counts, state(666))
	}
	c := e.replay("xt-ip", "2026-11-21T02:00:00.000Z", Content{Ports: []PortRow{port(80)}, NotChecked: partial, Probed: probed})
	if c.counts.ClosedServices != 1 || state(666) != ServiceClosed {
		t.Fatalf("scan C (second scan that probed 666): counts %+v, 666 %s", c.counts, state(666))
	}
}

// A scan whose service step probed other ports than this one (its batch did not finish, or it is not among nmap's ports) never
// counts toward closing it, before or after a scan that probed it.
func TestCoverage_ScanThatDidNotProbeThePortIsNotAMiss(t *testing.T) {
	t.Parallel()
	f := loadReplay(t)
	e := replayEnv(t, f)
	const ip = "198.51.100.2"
	port := func(p int) PortRow { return PortRow{IP: ip, Port: p, Service: "http", Ident: IdentProbed} }
	partial := []NotCheckedRow{{Kind: "ports", Text: notOtherPortsIP}}
	e.replay("xt-ip", "2026-11-18T02:00:00.000Z", Content{Ports: []PortRow{port(80), port(18443)}}) // deep
	other := map[string][]int{ip: topThousand()}                                                    // 18443 is not among them
	for i, at := range []string{"2026-11-19T02:00:00.000Z", "2026-11-20T02:00:00.000Z", "2026-11-21T02:00:00.000Z"} {
		out := e.replay("xt-ip", at, Content{Ports: []PortRow{port(80)}, NotChecked: partial, Probed: other})
		if v := verdictOf(out, 18443); out.counts.ClosedServices != 0 || v != "" {
			t.Fatalf("scan %d that did not probe 18443: counts %+v, verdict %q", i+1, out.counts, v)
		}
	}
	probed := map[string][]int{ip: append(topThousand(), 18443)}
	if out := e.replay("xt-ip", "2026-11-22T02:00:00.000Z", Content{Ports: []PortRow{port(80)}, NotChecked: partial, Probed: probed}); out.counts.ClosedServices != 0 {
		t.Fatalf("the first scan that probed 18443 closed it: %+v", out.counts)
	}
	if out := e.replay("xt-ip", "2026-11-23T02:00:00.000Z", Content{Ports: []PortRow{port(80)}, NotChecked: partial, Probed: probed}); out.counts.ClosedServices != 1 {
		t.Fatalf("the second scan that probed 18443 did not close it: %+v", out.counts)
	}
}
