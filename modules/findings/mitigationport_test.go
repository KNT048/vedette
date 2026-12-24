package findings

import (
	"database/sql"
	"testing"
	"time"
)

// seenOn is port p read at at (Software.LinePorts).
func seenOn(p int, at time.Time) PortRead { return PortRead{Port: p, SeenAt: at} }

// lineAt is nas01 as inventory's match input gives it: one row of its Photo Station line from source, read at seen, carrying what all
// the line's network readings say (the open ports they were read on, the newest of them), also the ones inventory folded into it.
func lineAt(source string, seen time.Time, ports ...PortRead) Asset {
	a := nas("6.1.1")
	s := &a.Software[0]
	s.Source, s.SeenAt, s.LinePorts = source, seen, ports
	if source == "nmap" || len(ports) > 0 {
		s.LineReadAt = seen
	}
	for _, p := range ports {
		if p.SeenAt.After(s.LineReadAt) {
			s.LineReadAt = p.SeenAt
		}
	}
	return a
}

// mitigateAt marks finding id mitigated with measure and returns the mark's time.
func (e *env) mitigateAt(id, measure string) time.Time {
	e.t.Helper()
	if n, _, err := e.svc.Handle(e.t.Context(), []string{id}, ResolutionMitigated, measure, time.Time{}, "anna@example.com"); err != nil || n != 1 {
		e.t.Fatalf("mitigate: %d %v", n, err)
	}
	e.pub.take()
	return *e.clock
}

// rematch matches device a-1 as it reads now, an hour later.
func (e *env) rematch(a Asset) Finding {
	e.t.Helper()
	e.device(a)
	e.advance(time.Hour)
	if _, err := e.svc.OnMatchChanged(e.t.Context(), "a-1"); err != nil {
		e.t.Fatal(err)
	}
	return e.only(e.t.(*testing.T))
}

// A mitigation is checked on the ports the line answered on when the person marked it: when none of them went quiet (left the line's open
// ports) and one answers again after the mark, the measure is not seen, and the words name them. A port gone quiet is the measure's own
// effect (SSH turned off while the web admin still answers on the same line); a port still open that no scan read since is not looked
// at yet. A mark that knows no port keeps the older rule: any network reading after it counts.
func TestMitigation_ThePortsOfTheMarkAreChecked(t *testing.T) {
	t.Parallel()
	const measure = "SSH turned off, console only"
	before := t0.Add(-2 * time.Hour)

	t.Run("SSH closed, the web admin still answers on the same line", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before, seenOn(22, before), seenOn(443, before)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		if f := e.load(id); f.MitigationPorts == nil || len(f.MitigationPorts.Ports) != 2 || !f.MitigationPorts.At.Equal(f.ResolvedAt) {
			t.Fatalf("the mark's ports: %+v", f.MitigationPorts)
		}
		for _, after := range []time.Duration{30 * time.Minute, 3 * time.Hour} {
			seen := mark.Add(after)
			if f := e.rematch(lineAt("nmap", seen, seenOn(443, seen))); f.Resolution != ResolutionMitigated || !f.MitigationSeenAt.IsZero() {
				t.Fatalf("SSH closed, a scan %s after the mark: %+v", after, f)
			}
		}
		if e.eventKinds(id, EvMitigationNotSeen) != 0 || len(e.mitigationChecks()) != 0 {
			t.Fatal("a closed port and a service that still answers were told")
		}
		back := mark.Add(5 * time.Hour)
		f := e.rematch(lineAt("nmap", back, seenOn(22, back), seenOn(443, back)))
		if !f.MitigationSeenAt.Equal(back) || f.MitigationSeen != "ports 22 and 443 still answer with Photo Station 6.1.1" {
			t.Fatalf("SSH answering again: %+v", f)
		}
		if n := e.eventKinds(id, EvMitigationNotSeen); n != 1 {
			t.Errorf("%d mitigation_not_seen events, want 1", n)
		}
	})

	t.Run("port 22 still answers", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before, seenOn(22, before)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		seen := mark.Add(30 * time.Minute)
		f := e.rematch(lineAt("nmap", seen, seenOn(22, seen)))
		if f.Resolution != ResolutionMitigated || !f.MitigationSeenAt.Equal(seen) || f.MitigationSeen != "port 22 still answers with Photo Station 6.1.1" {
			t.Fatalf("port 22 after the mark: %+v", f)
		}
		checks := e.mitigationChecks()
		if len(checks) != 1 || checks[0].Kind != MitigationNotSeen || checks[0].Seen != f.MitigationSeen || checks[0].Measure != measure {
			t.Fatalf("published %+v, want one not_seen check naming the port", checks)
		}
	})

	t.Run("the device's SNMP answer won over the scan's readings", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("snmp", before, seenOn(22, before)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		seen := mark.Add(30 * time.Minute)
		if f := e.rematch(lineAt("snmp", seen, seenOn(22, seen))); f.MitigationSeen != "port 22 still answers with Photo Station 6.1.1" {
			t.Fatalf("SSH answering behind the SNMP row: %+v", f)
		}
	})

	t.Run("a mark that knows no port", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		if f := e.load(id); f.MitigationPorts == nil || f.MitigationPorts.Ports != nil {
			t.Fatalf("the mark's ports: %+v, want none known", f.MitigationPorts)
		}
		seen := mark.Add(30 * time.Minute)
		if f := e.rematch(lineAt("nmap", seen)); !f.MitigationSeenAt.Equal(seen) || f.MitigationSeen != "a network scan still saw Photo Station 6.1.1 answering" {
			t.Fatalf("a network reading after a mark that knows no port: %+v", f)
		}
	})

	t.Run("an SNMP row hides the scan's reading of a line with no port", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("snmp", before))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		a := lineAt("snmp", mark.Add(-time.Hour))
		a.Software[0].LineReadAt = mark.Add(20 * time.Minute) // the folded scan reading, newer than the mark
		if f := e.rematch(a); !f.MitigationSeenAt.Equal(mark.Add(20*time.Minute)) || f.MitigationSeen == "" {
			t.Fatalf("a folded network reading after the mark: %+v", f)
		}
	})

	t.Run("marked again: the ports are taken again", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before, seenOn(22, before), seenOn(443, before)))
		id := e.seed()
		e.advance(time.Minute)
		e.mitigateAt(id, measure)
		e.device(lineAt("nmap", e.clock.Add(10*time.Minute), seenOn(443, e.clock.Add(10*time.Minute))))
		e.advance(time.Hour)
		mark := e.mitigateAt(id, "web admin limited to the management network")
		seen := mark.Add(30 * time.Minute)
		if f := e.rematch(lineAt("nmap", seen, seenOn(443, seen))); f.MitigationSeen != "port 443 still answers with Photo Station 6.1.1" {
			t.Fatalf("after marking it again: %+v", f)
		}
	})

	t.Run("a port only the weekly follow-up reads is not looked at yet", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before, seenOn(22, before), seenOn(8443, before)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		day := mark.Add(24 * time.Hour) // SSH read again by the daily scan; 8443 still open, not read since the mark
		if f := e.rematch(lineAt("nmap", day, seenOn(22, day), seenOn(8443, before))); !f.MitigationSeenAt.Equal(day) ||
			f.MitigationSeen != "ports 22 and 8443 still answer with Photo Station 6.1.1" {
			t.Fatalf("SSH answering a day after the mark: %+v", f)
		}
	})

	t.Run("no port read since the mark", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(lineAt("nmap", before, seenOn(22, before), seenOn(443, before)))
		id := e.seed()
		e.advance(time.Minute)
		e.mitigateAt(id, measure)
		if f := e.rematch(lineAt("nmap", before, seenOn(22, before), seenOn(443, before))); !f.MitigationSeenAt.IsZero() {
			t.Fatalf("no scan since the mark: %+v", f)
		}
	})

	t.Run("many ports are counted", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		var at, again []PortRead
		for _, p := range []int{21, 22, 80, 443, 8443} {
			at, again = append(at, seenOn(p, before)), append(again, seenOn(p, t0.Add(3*time.Hour)))
		}
		e.device(lineAt("nmap", before, at...))
		id := e.seed()
		e.advance(time.Minute)
		e.mitigateAt(id, measure)
		if f := e.rematch(lineAt("nmap", t0.Add(3*time.Hour), again...)); f.MitigationSeen != "ports 21, 22 and 3 more still answer with Photo Station 6.1.1" {
			t.Fatalf("five ports answering again: %+v", f)
		}
	})
}

// A mitigation an older build marked (no ports stored), or one whose device could not be read at the mark, keeps the older rule: any
// network reading of its line after the mark counts. Noisier than the ports' rule, never silent.
func TestMitigation_AMarkWithoutItsPortsKeepsTheOlderRule(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	before := t0.Add(-2 * time.Hour)
	e.device(lineAt("nmap", before, seenOn(22, before), seenOn(443, before)))
	id := e.seed()
	e.advance(time.Minute)
	mark := e.mitigateAt(id, "SSH turned off")
	ctx := t.Context()
	if err := e.db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE fnd_finding SET mitigation_ports = NULL, mitigation_ports_at = NULL WHERE id = ?`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	seen := mark.Add(30 * time.Minute)
	if f := e.rematch(lineAt("nmap", seen, seenOn(443, seen))); f.MitigationPorts != nil || !f.MitigationSeenAt.Equal(seen) ||
		f.MitigationSeen != "a network scan still saw Photo Station 6.1.1 answering" {
		t.Fatalf("a mark without its ports, a scan after it: %+v", f)
	}
}

// Transition reads a reaching on the ports of the mark when it knows them: another port and a banner the match compares (one reading
// of one port) say nothing then. A mark that knows none counts any scan's banner. A safe check tries the flaw itself, on any port.
func TestTransition_AMitigationIsReachedOnItsPorts(t *testing.T) {
	t.Parallel()
	was := Finding{ID: "f-1", AssetID: "a-1", CVE: "CVE-2026-0001", SoftwareID: "s-1", Detected: true, Basis: DetectBannerVersion, Verified: VerifiedNo,
		RangeOrigin: RangeNVD, MatchedVersion: "1.0", Fix: Fix{Kind: FixUnknown}, FixKey: "acme|app|unknown|", State: StateHandled,
		Resolution: ResolutionMitigated, Via: ViaPerson, ResolvedBy: "anna@example.com", ResolvedAt: t0.Add(-time.Hour), Note: "SSH turned off",
		ReviewAt: dayOf(t0).AddDate(0, 0, 80), Urgency: 2, UrgencyAt: t0.Add(-2 * time.Hour), FirstSeen: t0.Add(-2 * time.Hour), LastSeen: t0.Add(-2 * time.Hour)}
	onPorts := was
	onPorts.MitigationPorts = markPorts(was.ResolvedAt, []int{22})
	read := &Evidence{Read: &Reading{Software: "App", Source: "nmap", Version: "1.0", At: t0}}
	reached := func(ports ...int) Trigger {
		return Trigger{Kind: TrReached, At: t0, Detection: Detection{SoftwareID: "s-1", Basis: DetectBannerVersion, Verified: VerifiedNo,
			MatchedVersion: "1.0", ReadAt: t0, Evidence: read, Ports: ports}}
	}
	banner := Trigger{Kind: TrDetected, At: t0, Detection: Detection{SoftwareID: "s-1", Basis: DetectBannerVersion, Verified: VerifiedNo,
		MatchedVersion: "1.0", ProductKey: "acme|app", ReadAt: t0, Evidence: read}}
	safe := Trigger{Kind: TrDetected, At: t0, Detection: Detection{SoftwareID: "s-1", Basis: DetectScan, Verified: VerifiedScan, ProductKey: "acme|app",
		ReadAt: t0, Evidence: &Evidence{Template: "CVE-2026-0001"}}}
	for name, c := range map[string]struct {
		f    Finding
		t    Trigger
		seen string
	}{
		"its port":                  {onPorts, reached(22), "port 22 still answers with App 1.0"},
		"another port":              {onPorts, reached(443), ""},
		"no port":                   {onPorts, reached(), ""},
		"a banner, ports known":     {onPorts, banner, ""},
		"a banner, no port known":   {was, banner, "a network scan still saw App 1.0 answering"},
		"a reading, no port known":  {was, reached(), "a network scan still saw App 1.0 answering"},
		"a safe check, ports known": {onPorts, safe, "a safe check (CVE-2026-0001) still found the flaw"},
	} {
		got, _, err := Transition(c.f, c.t)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.MitigationSeen != c.seen || got.Resolution != ResolutionMitigated {
			t.Errorf("%s: seen %q (%s), want %q", name, got.MitigationSeen, got.Resolution, c.seen)
		}
	}
}

// Marking a question's line mitigated takes the ports its line answers on, like the Close dialog does.
func TestMitigation_AMarkTakesTheLinesPorts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.device(lineAt("nmap", t0.Add(-time.Hour), seenOn(80, t0.Add(-time.Hour)), seenOn(443, t0.Add(-2*time.Hour))))
	id := e.seed()
	e.advance(time.Minute)
	if _, err := e.svc.MitigateQuestions(t.Context(), "a-1", "s-1", nil, "web interface limited to the management network", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	f := e.load(id)
	if f.MitigationPorts == nil || !f.MitigationPorts.At.Equal(f.ResolvedAt) || len(f.MitigationPorts.Ports) != 2 || f.MitigationPorts.Ports[0] != 80 || f.MitigationPorts.Ports[1] != 443 {
		t.Fatalf("the mark's ports: %+v", f.MitigationPorts)
	}
}
