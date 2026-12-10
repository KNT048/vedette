package findings

import (
	"database/sql"
	"testing"
	"time"
)

// photoStation is a network scan's reading of nas01's Photo Station line (s-1) on ports, at seen; no ports is a reading that names
// none (a scan's OS row, a firmware the device states on a web page).
func photoStation(seen time.Time, ports ...int) Software {
	s := nas("6.1.1").Software[0]
	s.Source, s.SeenAt, s.Ports = "nmap", seen, ports
	return s
}

// onNAS is nas01 with these readings of its Photo Station line.
func onNAS(rows ...Software) Asset {
	a := nas("6.1.1")
	a.Software = rows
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

// A mitigation is checked on the ports the line answered on when the person marked it, not on any reading of the line: a switch whose
// SSH (22) is turned off still answers on HTTPS (443), and both ports read the same line. Only when every port of the mark answers again
// after it is the measure not seen, and the words name the ports. A reading that names no port says the software is there, not which
// service answers: like the device's own list, it is no sign.
func TestMitigation_ThePortsOfTheMarkAreChecked(t *testing.T) {
	t.Parallel()
	const measure = "SSH turned off, console only"

	t.Run("SSH closed, HTTPS still answers on the same line", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		before := t0.Add(-2 * time.Hour)
		e.device(onNAS(photoStation(before, 22), photoStation(before, 443)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)

		// port 22 went quiet; 443 answers, and a scan's row that names no port too
		f := e.rematch(onNAS(photoStation(mark.Add(30*time.Minute), 443), photoStation(mark.Add(30*time.Minute))))
		if f.Resolution != ResolutionMitigated || !f.MitigationSeenAt.IsZero() || e.eventKinds(id, EvMitigationNotSeen) != 0 || len(e.mitigationChecks()) != 0 {
			t.Fatalf("a closed port and a service that still answers marked it not seen: %+v", f)
		}
		f = e.rematch(onNAS(photoStation(mark.Add(3*time.Hour), 443), photoStation(mark.Add(3*time.Hour))))
		if !f.MitigationSeenAt.IsZero() {
			t.Fatalf("the next scan marked it: %+v", f)
		}

		// SSH comes back: every port of the mark answers again
		back := mark.Add(5 * time.Hour)
		f = e.rematch(onNAS(photoStation(back, 22), photoStation(back, 443)))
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
		e.device(onNAS(photoStation(t0.Add(-2*time.Hour), 22)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		seen := mark.Add(30 * time.Minute)
		f := e.rematch(onNAS(photoStation(seen, 22)))
		if f.Resolution != ResolutionMitigated || !f.MitigationSeenAt.Equal(seen) || f.MitigationSeen != "port 22 still answers with Photo Station 6.1.1" {
			t.Fatalf("port 22 after the mark: %+v", f)
		}
		checks := e.mitigationChecks()
		if len(checks) != 1 || checks[0].Kind != MitigationNotSeen || checks[0].Seen != f.MitigationSeen || checks[0].Measure != measure {
			t.Fatalf("published %+v, want one not_seen check naming the port", checks)
		}
	})

	t.Run("a line read on no port", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(onNAS(photoStation(t0.Add(-2 * time.Hour))))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, measure)
		if f := e.rematch(onNAS(photoStation(mark.Add(30 * time.Minute)))); !f.MitigationSeenAt.IsZero() {
			t.Fatalf("a reading that names no port marked it: %+v", f)
		}
		// a port read later was not one the line answered on at the mark: not the service the measure is about
		if f := e.rematch(onNAS(photoStation(mark.Add(2*time.Hour), 8080))); !f.MitigationSeenAt.IsZero() {
			t.Fatalf("a port the mark did not read marked it: %+v", f)
		}
	})

	t.Run("marked again: the ports are taken again", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(onNAS(photoStation(t0.Add(-2*time.Hour), 22), photoStation(t0.Add(-2*time.Hour), 443)))
		id := e.seed()
		e.advance(time.Minute)
		e.mitigateAt(id, measure)
		// 22 closed; the person marks it again with another measure while only 443 answers: the mark is about 443 now
		e.device(onNAS(photoStation(e.clock.Add(10*time.Minute), 443)))
		e.advance(time.Hour)
		mark := e.mitigateAt(id, "web interface limited to the management network")
		f := e.rematch(onNAS(photoStation(mark.Add(30*time.Minute), 443)))
		if f.MitigationSeen != "port 443 still answers with Photo Station 6.1.1" {
			t.Fatalf("after marking it again: %+v", f)
		}
	})
}

// A mitigation an older build marked has no ports: the next match takes them from the line's readings at or before the mark and says
// nothing; a later scan is then checked on them. A line whose readings all came after the mark keeps none (only its review day reminds).
func TestMitigation_AMarkWithoutItsPortsTakesThemQuietly(t *testing.T) {
	t.Parallel()
	older := func(e *env, id string) {
		e.t.Helper()
		ctx := e.t.Context()
		if err := e.db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE fnd_finding SET mitigation_ports = NULL WHERE id = ?`, id)
			return err
		}); err != nil {
			e.t.Fatal(err)
		}
	}

	t.Run("taken from the readings before the mark", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		before := t0.Add(-2 * time.Hour)
		e.device(onNAS(photoStation(before, 22)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, "SSH turned off")
		older(e, id)
		// the first match after the update: a reading of 22 before the mark, and one after it on another address's row
		f := e.rematch(onNAS(photoStation(before, 22), photoStation(mark.Add(20*time.Minute), 22)))
		if !f.MitigationSeenAt.IsZero() || f.MitigationPorts == nil || len(f.MitigationPorts.Ports) != 1 || f.MitigationPorts.Ports[0] != 22 {
			t.Fatalf("the first match after the update: %+v", f)
		}
		seen := mark.Add(2 * time.Hour)
		if f := e.rematch(onNAS(photoStation(seen, 22))); !f.MitigationSeenAt.Equal(seen) || f.MitigationSeen != "port 22 still answers with Photo Station 6.1.1" {
			t.Fatalf("a scan after the ports were taken: %+v", f)
		}
	})

	t.Run("no reading before the mark", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.device(onNAS(photoStation(t0.Add(-2*time.Hour), 22)))
		id := e.seed()
		e.advance(time.Minute)
		mark := e.mitigateAt(id, "SSH turned off")
		older(e, id)
		f := e.rematch(onNAS(photoStation(mark.Add(20*time.Minute), 22)))
		if !f.MitigationSeenAt.IsZero() || f.MitigationPorts == nil || len(f.MitigationPorts.Ports) != 0 {
			t.Fatalf("the first match after the update: %+v", f)
		}
		if f := e.rematch(onNAS(photoStation(mark.Add(3*time.Hour), 22))); !f.MitigationSeenAt.IsZero() {
			t.Fatalf("ports read only after the mark marked it: %+v", f)
		}
	})
}

// Transition reads a reaching only on the ports of the mark: another port, a mark whose ports are not taken yet and a banner the match
// compares (one reading of one port) say nothing; a safe check tries the flaw itself and counts on whatever port.
func TestTransition_AMitigationIsReachedOnItsPorts(t *testing.T) {
	t.Parallel()
	was := Finding{ID: "f-1", AssetID: "a-1", CVE: "CVE-2026-0001", SoftwareID: "s-1", Detected: true, Basis: DetectBannerVersion, Verified: VerifiedNo,
		RangeOrigin: RangeNVD, MatchedVersion: "1.0", Fix: Fix{Kind: FixUnknown}, FixKey: "acme|app|unknown|", State: StateHandled,
		Resolution: ResolutionMitigated, Via: ViaPerson, ResolvedBy: "anna@example.com", ResolvedAt: t0.Add(-time.Hour), Note: "SSH turned off",
		ReviewAt: dayOf(t0).AddDate(0, 0, 80), Urgency: 2, UrgencyAt: t0.Add(-2 * time.Hour), FirstSeen: t0.Add(-2 * time.Hour), LastSeen: t0.Add(-2 * time.Hour)}
	was.MitigationPorts = markPorts(was.ResolvedAt, []int{22})
	read := &Evidence{Read: &Reading{Software: "App", Source: "nmap", Version: "1.0", At: t0}}
	reached := func(ports ...int) Trigger {
		return Trigger{Kind: TrReached, At: t0, Detection: Detection{SoftwareID: "s-1", Basis: DetectBannerVersion, Verified: VerifiedNo,
			MatchedVersion: "1.0", ReadAt: t0, Evidence: read, Ports: ports}}
	}
	for name, c := range map[string]struct {
		f    Finding
		t    Trigger
		seen string
	}{
		"its port":            {was, reached(22), "port 22 still answers with App 1.0"},
		"another port":        {was, reached(443), ""},
		"no port":             {was, reached(), ""},
		"ports not taken yet": {func() Finding { f := was; f.MitigationPorts = nil; return f }(), reached(22), ""},
		"a banner the match compares": {was, Trigger{Kind: TrDetected, At: t0, Detection: Detection{SoftwareID: "s-1", Basis: DetectBannerVersion,
			Verified: VerifiedNo, MatchedVersion: "1.0", ProductKey: "acme|app", ReadAt: t0, Evidence: read}}, ""},
		"a safe check, ports not taken": {func() Finding { f := was; f.MitigationPorts = nil; return f }(), Trigger{Kind: TrDetected, At: t0,
			Detection: Detection{SoftwareID: "s-1", Basis: DetectScan, Verified: VerifiedScan, ProductKey: "acme|app", ReadAt: t0,
				Evidence: &Evidence{Template: "CVE-2026-0001"}}}, "a safe check (CVE-2026-0001) still found the flaw"},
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
	e.device(onNAS(photoStation(t0.Add(-time.Hour), 443, 80)))
	id := e.seed()
	e.advance(time.Minute)
	if _, err := e.svc.MitigateQuestions(t.Context(), "a-1", "s-1", "", "web interface limited to the management network", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	f := e.load(id)
	if f.MitigationPorts == nil || !f.MitigationPorts.At.Equal(f.ResolvedAt) || len(f.MitigationPorts.Ports) != 2 || f.MitigationPorts.Ports[0] != 80 || f.MitigationPorts.Ports[1] != 443 {
		t.Fatalf("the mark's ports: %+v", f.MitigationPorts)
	}
}
