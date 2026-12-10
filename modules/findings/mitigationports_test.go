package findings

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The Close dialog's Mitigated offers the open TCP ports the findings' lines answer on (MitigationPorts), and the person picks the ones
// the measure closes (handle's ports): the mark keeps those of the finding's line, and the answer names them. A port the line does not
// answer on is refused and nothing is written; none chosen keeps the older rule (any network reading counts); not given, every open
// port of the line, as before; ports go with Mitigated only.
func TestMitigationPorts_ThePersonPicksThePortsTheMeasureCloses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		res       Resolution
		ports     []int
		given     bool
		err       error
		stored    []int // the mark's ports (nil: none known)
		answered  []int
		mitigated bool
	}{
		{"one of the two", ResolutionMitigated, []int{443}, true, nil, []int{443}, []int{443}, true},
		{"none chosen", ResolutionMitigated, []int{}, true, nil, nil, []int{}, true},
		{"not given: every open port", ResolutionMitigated, nil, false, nil, []int{80, 443}, []int{80, 443}, true},
		{"a port the line does not answer on", ResolutionMitigated, []int{443, 8080}, true, ErrBadPorts, nil, nil, false},
		{"with another resolution", ResolutionNotRelevant, []int{443}, true, ErrPortsNotMitig, nil, nil, false},
	} {
		e := newEnv(t)
		e.device(lineAt("nmap", t0.Add(-time.Hour), seenOn(80, t0.Add(-time.Hour)), seenOn(443, t0.Add(-2*time.Hour))))
		id := e.seed()
		if tc.name == "one of the two" { // what the dialog offers
			read, ports, err := e.svc.MitigationPorts(t.Context(), []string{id})
			if err != nil || !read || len(ports) != 2 || ports[0].Port != 80 || ports[1].Port != 443 || ports[0].Findings != 1 || ports[0].Software == "" ||
				!ports[0].SeenAt.Equal(t0.Add(-time.Hour)) {
				t.Fatalf("offered: %v %+v %v", read, ports, err)
			}
		}
		r, err := e.svc.handle(t.Context(), []string{id}, tc.res, "web interface limited to the management network", time.Time{}, "anna@example.com",
			handleOpts{ports: tc.ports, portsGiven: tc.given})
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: err %v, want %v", tc.name, err, tc.err)
			continue
		}
		f := e.load(id)
		if got := f.Resolution == ResolutionMitigated; got != tc.mitigated {
			t.Errorf("%s: mitigated %v (%s)", tc.name, got, f.Resolution)
		}
		if tc.err != nil {
			continue
		}
		if !slices.Equal(portsOfMark(f), tc.stored) || f.MitigationPorts == nil {
			t.Errorf("%s: the mark's ports %+v, want %v", tc.name, f.MitigationPorts, tc.stored)
		}
		if !slices.Equal(r.ports, tc.answered) || r.ports == nil {
			t.Errorf("%s: answered ports %v, want %v", tc.name, r.ports, tc.answered)
		}
	}
}

// A mark on the ports the person chose is checked on those only: the line answering on another of its ports after the mark says
// nothing; the chosen one answering again is "mitigation not seen", in words that name it.
func TestMitigationPorts_TheCheckReadsTheChosenPortsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.device(lineAt("nmap", t0.Add(-time.Hour), seenOn(80, t0.Add(-time.Hour)), seenOn(443, t0.Add(-2*time.Hour))))
	id := e.seed()
	e.advance(time.Minute)
	if _, err := e.svc.handle(t.Context(), []string{id}, ResolutionMitigated, "port 443 closed on the firewall", time.Time{}, "anna@example.com",
		handleOpts{ports: []int{443}, portsGiven: true}); err != nil {
		t.Fatal(err)
	}
	mark := *e.clock
	e.pub.take()
	// a scan after the mark reads the line on 80 only; 443 is still open, not read since
	if f := e.rematch(lineAt("nmap", mark.Add(time.Hour), seenOn(80, mark.Add(time.Hour)), seenOn(443, t0.Add(-2*time.Hour)))); f.MitigationSeen != "" {
		t.Fatalf("another port of the line: %q", f.MitigationSeen)
	}
	f := e.rematch(lineAt("nmap", mark.Add(2*time.Hour), seenOn(80, mark.Add(2*time.Hour)), seenOn(443, mark.Add(2*time.Hour))))
	if f.Resolution != ResolutionMitigated || !strings.Contains(f.MitigationSeen, "port 443") || strings.Contains(f.MitigationSeen, "80") {
		t.Fatalf("the chosen port answers again: %s %q", f.Resolution, f.MitigationSeen)
	}
}

// Through the API: POST /findings/mitigation-ports lists the line's open ports; POST /findings/handle takes the chosen ones, refuses a
// port the line does not answer on and ports with another resolution (400 bad_ports), and answers the ports the mark is checked on.
func TestContract_HandleMitigationPorts(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	id := e.seed()
	code, b := e.call("POST", "/findings/mitigation-ports", "operator", `{"ids":["`+id+`"]}`)
	if code != 200 || b["read"] != true {
		t.Fatalf("mitigation-ports: %d %v", code, b)
	}
	if code, _ := e.call("POST", "/findings/mitigation-ports", "viewer", `{"ids":["`+id+`"]}`); code != 403 {
		t.Errorf("a viewer reads the mark's ports: %d", code)
	}
	open, _ := b["ports"].([]any)
	bad := `{"ids":["` + id + `"],"resolution":"mitigated","note":"SSH turned off","ports":[65000]}`
	if code, b := e.call("POST", "/findings/handle", "operator", bad); code != 400 || errCode(b) != "bad_ports" {
		t.Errorf("a port the line does not answer on: %d %v (open %v)", code, b, open)
	}
	if code, b := e.call("POST", "/findings/handle", "operator", `{"ids":["`+id+`"],"resolution":"not_relevant","note":"not here","ports":[22]}`); code != 400 || errCode(b) != "bad_ports" {
		t.Errorf("ports with not relevant: %d %v", code, b)
	}
	code, b = e.call("POST", "/findings/handle", "operator", `{"ids":["`+id+`"],"resolution":"mitigated","note":"SSH turned off","ports":[]}`)
	if ports, ok := b["ports"].([]any); code != 200 || b["handled"] != 1.0 || !ok || len(ports) != 0 {
		t.Fatalf("none chosen: %d %v", code, b)
	}
}
