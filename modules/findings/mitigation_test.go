package findings

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// nmapNAS is nas01 with its Photo Station read by a network scan on port 80 at seen.
func nmapNAS(seen time.Time) Asset {
	a := nas("6.1.1")
	a.Software[0].Source, a.Software[0].SeenAt, a.Software[0].Ports = "nmap", seen, []int{80}
	return a
}

func (e *env) device(a Asset) {
	e.inv.mu.Lock()
	defer e.inv.mu.Unlock()
	e.inv.match[a.ID] = a
}

func (e *env) load(id string) Finding {
	e.t.Helper()
	f, err := loadFinding(e.t.Context(), e.db.Reader(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

func (e *env) eventKinds(id string, kind EventKind) int {
	e.t.Helper()
	var n int
	if err := e.db.Reader().QueryRowContext(e.t.Context(), `SELECT count(*) FROM fnd_finding_event WHERE finding_id = ? AND kind = ?`, id, string(kind)).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// mitigationChecks are the findings.finding.mitigation_check events published since the last take.
func (e *env) mitigationChecks() []MitigationCheckEvent {
	var out []MitigationCheckEvent
	for _, p := range e.pub.take() {
		if p.Name == EventMitigationCheck {
			out = append(out, p.Payload.(MitigationCheckEvent))
		}
	}
	return out
}

// A mitigation is the person's measure, with a review day, and it holds while the flaw is detected. A network scan that still reads the
// service after the mark marks it "mitigation not seen", said once (history, audit, one bus event for notify); a later scan only moves
// the time; nothing reopens or closes it. Marking it again clears the mark, and the next sighting is said again.
func TestMitigation_ANetworkReadingAfterTheMarkIsNotSeen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.device(nmapNAS(t0.Add(-2 * time.Hour)))
	id := e.seed()
	e.advance(time.Minute)
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "  ", time.Time{}, "anna@example.com"); !errors.Is(err, ErrMeasureRequired) {
		t.Fatalf("a mitigation without its measure: %v, want measure_required", err)
	}
	measure := "Photo Station turned off, LAN only"
	if n, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, measure, time.Time{}, "anna@example.com"); err != nil || n != 1 {
		t.Fatalf("mitigate: %d %v", n, err)
	}
	mark := *e.clock
	if f := e.load(id); f.State != StateHandled || f.Resolution != ResolutionMitigated || f.Note != measure || !f.Detected ||
		!f.ReviewAt.Equal(dayOf(mark).AddDate(0, 0, MitigationReviewDays)) {
		t.Fatalf("after the mark: %+v", f)
	}
	e.pub.take()

	// the scan's reading is older than the mark: nothing to say
	e.advance(time.Hour)
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	if f := e.load(id); !f.MitigationSeenAt.IsZero() || len(e.mitigationChecks()) != 0 {
		t.Fatalf("an older reading marked it: %+v", f)
	}

	// a scan after the mark still reads the service: not seen, once
	seen := mark.Add(30 * time.Minute)
	e.device(nmapNAS(seen))
	e.advance(time.Hour)
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	f := e.load(id)
	if f.State != StateHandled || f.Resolution != ResolutionMitigated || !f.MitigationSeenAt.Equal(seen) ||
		f.MitigationSeen != "port 80 still answers with Photo Station 6.1.1" {
		t.Fatalf("after a newer scan: %+v", f)
	}
	checks := e.mitigationChecks()
	if len(checks) != 1 || checks[0].Kind != MitigationNotSeen || checks[0].Measure != measure || checks[0].By != "anna@example.com" ||
		checks[0].Seen != f.MitigationSeen || checks[0].SeenAt != seen.Format(time.RFC3339) {
		t.Fatalf("published %+v, want one not_seen check", checks)
	}
	if n := e.eventKinds(id, EvMitigationNotSeen); n != 1 {
		t.Errorf("%d mitigation_not_seen events, want 1", n)
	}
	if !strings.Contains(strings.Join(e.auditActions(), " "), "findings.mitigation_not_seen") {
		t.Errorf("no audit row of the sighting: %v", e.auditActions())
	}

	// a later scan moves the time, quietly
	later := seen.Add(3 * time.Hour)
	e.device(nmapNAS(later))
	e.advance(4 * time.Hour)
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	if f := e.load(id); !f.MitigationSeenAt.Equal(later) || e.eventKinds(id, EvMitigationNotSeen) != 1 || len(e.mitigationChecks()) != 0 {
		t.Fatalf("a second sighting: %+v", f)
	}

	// marked again (the person checked the measure): the mark clears, and the next sighting is said again
	if n, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, measure, time.Time{}, "anna@example.com"); err != nil || n != 1 {
		t.Fatalf("mitigate again: %d %v", n, err)
	}
	if f := e.load(id); !f.MitigationSeenAt.IsZero() || f.MitigationSeen != "" {
		t.Fatalf("marked again: %+v", f)
	}
	e.device(nmapNAS(e.clock.Add(time.Minute)))
	e.advance(time.Hour)
	if _, err := e.svc.OnMatchChanged(ctx, "a-1"); err != nil {
		t.Fatal(err)
	}
	if n := e.eventKinds(id, EvMitigationNotSeen); n != 2 || len(e.mitigationChecks()) != 1 {
		t.Errorf("after marking it again, a new sighting: %d events", n)
	}
	if f := e.load(id); f.State != StateHandled || f.Resolution != ResolutionMitigated {
		t.Errorf("a sighting changed the handling: %+v", f)
	}
}

// The check also reads a line the match does not compare with the CVE (a mitigation made from a question): the newest reading of the
// finding's line from a network source after the mark on the port the line answered on at the mark marks it. The device's own list
// (its agent) is no such sign.
func TestMitigation_ALineReadingTheMatchDoesNotCompareIsChecked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	id := e.seed()
	web := nas("6.1.1")
	web.Software[0].Source, web.Software[0].SeenAt, web.Software[0].Ports = "nmap", e.clock.Add(-time.Hour), []int{443}
	e.device(web) // the web interface answers on 443 when the person marks it
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "web interface off", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	mark := *e.clock
	e.advance(2 * time.Hour)
	check := func(rows ...Software) Finding {
		t.Helper()
		a := Asset{ID: "a-1", Software: rows}
		if err := e.svc.write(ctx, func(tx *sql.Tx, now time.Time, emit func(string, any)) error {
			existing, err := findingsOf(ctx, tx, "a-1")
			if err != nil {
				return err
			}
			return e.svc.checkMitigations(ctx, tx, a, existing, now, emit)
		}); err != nil {
			t.Fatal(err)
		}
		f, err := loadFinding(ctx, e.db.Reader(), id)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	agent := Software{ID: "s-1", Display: "Photo Station", Version: "6.1.1", Source: "agent", SeenAt: mark.Add(time.Hour)}
	if f := check(agent); !f.MitigationSeenAt.IsZero() {
		t.Fatalf("the agent's list marked it: %+v", f)
	}
	old := Software{ID: "s-1", Display: "Photo Station", Version: "6.1", Source: "nmap", SeenAt: mark.Add(-time.Hour), Ports: []int{443}}
	if f := check(agent, old); !f.MitigationSeenAt.IsZero() {
		t.Fatalf("a scan before the mark marked it: %+v", f)
	}
	// what the device announces by itself (LLDP every 30 s, stored as source passive) and a sensor's OS guess say nothing of the blocked
	// service: a switch whose SSH is off keeps announcing its system
	lldp := Software{ID: "s-1", Display: "Photo Station", Version: "6.1", Source: "passive", SeenAt: mark.Add(80 * time.Minute)}
	guess := Software{ID: "s-1", Display: "Photo Station", Version: "6.1", Source: "nmap", Guess: true, SeenAt: mark.Add(80 * time.Minute), Ports: []int{443}}
	if f := check(agent, old, lldp, guess); !f.MitigationSeenAt.IsZero() {
		t.Fatalf("an announcement or a guess marked it: %+v", f)
	}
	scan := Software{ID: "s-1", Display: "Photo Station", Version: "6.1", Source: "nmap", SeenAt: mark.Add(90 * time.Minute), Ports: []int{443}}
	other := Software{ID: "s-2", Display: "Apache", Version: "2.4", Source: "nmap", SeenAt: mark.Add(100 * time.Minute), Ports: []int{443}}
	f := check(agent, old, scan, other)
	if !f.MitigationSeenAt.Equal(scan.SeenAt) || f.MitigationSeen != "port 443 still answers with Photo Station 6.1" || f.Resolution != ResolutionMitigated {
		t.Fatalf("a scan of the line after the mark: %+v", f)
	}
	if n := e.eventKinds(id, EvMitigationNotSeen); n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

// The review day reminds once (history, audit, one bus event) and the finding stays mitigated; marking it again starts a new review.
func TestMitigation_TheReviewDayRemindsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	id := e.seed()
	review := dayOf(t0).AddDate(0, 0, 10)
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "SSH turned off, console only", review, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "SSH turned off, console only", dayOf(t0).AddDate(0, 0, 400), "anna@example.com"); !errors.Is(err, ErrBadReview) {
		t.Fatalf("a review day too far: %v, want bad_review", err)
	}
	e.pub.take()
	if exp, rev, err := e.svc.expireAcceptances(ctx); err != nil || exp != 0 || rev != 0 {
		t.Fatalf("before the day: %d %d %v", exp, rev, err)
	}
	e.advance(10 * 24 * time.Hour)
	if exp, rev, err := e.svc.expireAcceptances(ctx); err != nil || exp != 0 || rev != 1 {
		t.Fatalf("on the day: %d %d %v", exp, rev, err)
	}
	f := e.load(id)
	if f.State != StateHandled || f.Resolution != ResolutionMitigated || !f.ReviewTold || !f.ReviewAt.Equal(review) {
		t.Fatalf("after the review day: %+v", f)
	}
	checks := e.mitigationChecks()
	if len(checks) != 1 || checks[0].Kind != MitigationReviewDue || checks[0].Review != review.Format(time.DateOnly) {
		t.Fatalf("published %+v", checks)
	}
	if !strings.Contains(strings.Join(e.auditActions(), " "), "findings.mitigation_review_due") {
		t.Errorf("no audit row of the review: %v", e.auditActions())
	}
	if _, rev, err := e.svc.expireAcceptances(ctx); err != nil || rev != 0 || e.eventKinds(id, EvReviewDue) != 1 {
		t.Fatalf("the day after: %d %v", rev, err)
	}
	if _, _, err := e.svc.Handle(ctx, []string{id}, ResolutionMitigated, "SSH turned off, console only", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	if f := e.load(id); f.ReviewTold || !f.ReviewAt.Equal(dayOf(*e.clock).AddDate(0, 0, MitigationReviewDays)) {
		t.Fatalf("marked again: %+v", f)
	}
}

// Mitigated is an answer to a question too (admin, as answering affected): one question, a line or a device; the finding is recorded on
// the person's word and handled as mitigated with its measure and review day, in one transaction with one summary audit row. The API
// names what it did and refuses a missing measure, a bad day, an operator and a scope with nothing open.
func TestMitigateQuestions(t *testing.T) {
	e := modelEnv(t)
	askTwenty(t, e)
	day := func(d int) string { return dayOf(t0).AddDate(0, 0, d).Format(time.DateOnly) }
	post := func(user, body string) (int, map[string]any) {
		t.Helper()
		return e.call("POST", "/findings/questions/mitigate", user, body)
	}
	for name, c := range map[string]struct {
		user, body, code string
		status           int
	}{
		"no measure":    {"admin", `{"device":"a-fw","question":"q-s-j21-0","note":" "}`, "measure_required", 400},
		"short measure": {"admin", `{"device":"a-fw","question":"q-s-j21-0","note":"x"}`, "measure_required", 400},
		"yesterday":     {"admin", `{"device":"a-fw","question":"q-s-j21-0","note":"web start off","review":"` + day(-1) + `"}`, "bad_review", 400},
		"too far":       {"admin", `{"device":"a-fw","question":"q-s-j21-0","note":"web start off","review":"` + day(400) + `"}`, "bad_review", 400},
		"operator":      {"operator", `{"device":"a-fw","question":"q-s-j21-0","note":"web start off"}`, "", 403},
		"unknown scope": {"admin", `{"device":"a-nope","software":"s-nope","note":"web start off"}`, "not_found", 404},
		"whole device":  {"admin", `{"device":"a-fw","note":"web start off"}`, "invalid", 400},
	} {
		if status, b := post(c.user, c.body); status != c.status || c.code != "" && errCode(b) != c.code {
			t.Errorf("%s: %d %v, want %d %s", name, status, b, c.status, c.code)
		}
	}
	status, b := post("admin", `{"device":"a-fw","software":"s-j21","question":"q-s-j21-0","note":"Java web start turned off"}`)
	if status != 200 || b["questions"] != 1.0 || b["findings"] != 1.0 || b["review"] != day(MitigationReviewDays) {
		t.Fatalf("mitigate one question: %d %v", status, b)
	}
	var id string
	if err := e.db.Reader().QueryRowContext(t.Context(), `SELECT id FROM fnd_finding WHERE asset_id = 'a-fw' AND software_id = 's-j21'
		AND state = 'handled' AND resolution = 'mitigated' AND note = 'Java web start turned off' AND review_at = ?`, day(MitigationReviewDays)).Scan(&id); err != nil {
		t.Fatalf("the mitigated finding: %v", err)
	}
	n := 0
	for _, a := range e.auditActions() {
		if a == "findings.mitigated_in_bulk" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d summary audit rows, want 1", n)
	}
	status, v := e.call("GET", "/findings/"+id+"/view", "viewer", "")
	h, _ := v["handled"].(map[string]any)
	if status != 200 || h["resolution"] != "mitigated" || h["review_at"] != day(MitigationReviewDays) || h["review_due"] != false || h["mitigation_seen"] != nil {
		t.Fatalf("the finding's handling: %d %v", status, v["handled"])
	}
	if status, b := post("admin", `{"device":"a-fw","question":"q-s-j21-0","note":"again"}`); status != 404 {
		t.Errorf("the question again: %d %v", status, b)
	}
	// Home counts it as a mitigation, never as closed; once its review day came it is one to check
	m := func() map[string]any {
		t.Helper()
		if _, err := e.fh.refreshOverview(t.Context(), HomeSources{}); err != nil { // the kept answer, computed now
			t.Fatal(err)
		}
		status, o := e.call("GET", "/findings/overview", "viewer", "")
		mm, _ := o["mitigations"].(map[string]any)
		if status != 200 || mm == nil {
			t.Fatalf("overview: %d %v", status, o)
		}
		return mm
	}
	if mm := m(); mm["total"] != 1.0 || mm["check"] != 0.0 {
		t.Errorf("mitigations after the mark: %v", mm)
	}
	e.advance(time.Duration(MitigationReviewDays) * 24 * time.Hour)
	if _, rev, err := e.svc.expireAcceptances(t.Context()); err != nil || rev != 1 {
		t.Fatalf("the review day: %d %v", rev, err)
	}
	if mm := m(); mm["total"] != 1.0 || mm["review_due"] != 1.0 || mm["not_seen"] != 0.0 || mm["check"] != 1.0 {
		t.Errorf("mitigations on the review day: %v", mm)
	}
}

// "Mitigated" in the Handle dialog: the note is the measure, the review day is its own field (none: 90 days ahead), and a day of the
// other kind is refused.
func TestHandle_MitigatedTakesAMeasureAndAReviewDay(t *testing.T) {
	t.Parallel()
	e := newHTTPEnv(t)
	id := e.seed()
	day := func(d int) string { return dayOf(t0).AddDate(0, 0, d).Format(time.DateOnly) }
	for name, c := range map[string]struct{ body, code string }{
		"no measure":           {`{"ids":["` + id + `"],"resolution":"mitigated","note":""}`, "measure_required"},
		"until on mitigated":   {`{"ids":["` + id + `"],"resolution":"mitigated","note":"VPN only","until":"` + day(30) + `"}`, "bad_until"},
		"review on patched":    {`{"ids":["` + id + `"],"resolution":"patched","note":"","review":"` + day(30) + `"}`, "bad_until"},
		"review on accepted":   {`{"ids":["` + id + `"],"resolution":"accepted","note":"window","until":"` + day(30) + `","review":"` + day(30) + `"}`, "bad_until"},
		"review day yesterday": {`{"ids":["` + id + `"],"resolution":"mitigated","note":"VPN only","review":"` + day(-1) + `"}`, "bad_review"},
	} {
		if status, b := e.call("POST", "/findings/handle", "operator", c.body); status != 400 || errCode(b) != c.code {
			t.Errorf("%s: %d %v, want 400 %s", name, status, b, c.code)
		}
	}
	if status, b := e.call("POST", "/findings/handle", "operator", `{"ids":["`+id+`"],"resolution":"mitigated","note":"VPN only","review":"`+day(30)+`"}`); status != 200 || b["handled"] != 1.0 {
		t.Fatalf("mitigate: %d %v", status, b)
	}
	status, v := e.call("GET", "/findings/"+id+"/view", "viewer", "")
	if h, _ := v["handled"].(map[string]any); status != 200 || h["resolution"] != "mitigated" || h["note"] != "VPN only" || h["review_at"] != day(30) {
		t.Fatalf("view: %d %v", status, v["handled"])
	}
}

// A mitigation the network went silent on (what the mitigation makes) stays mitigated, and a person's reopen of it never closes it on
// that silence: it opens held, for the closing gate to decide at the next match. Any sequence of silence, reopen and sightings keeps
// the invariants and never credits a patch the data did not prove.
func TestTransition_ASilentMitigationReopensHeld(t *testing.T) {
	t.Parallel()
	f := transitionStates()["mitigated"]
	for _, via := range []Via{ViaScanClear, ViaSoftwareRemoved} {
		g, evs, err := Transition(f, Trigger{Kind: TrGone, At: t0, Via: via})
		if err != nil || g.Resolution != ResolutionMitigated || g.Detected || len(evs) != 1 || evs[0].Detail.Why != WhyMitigationSilence || evs[0].Detail.Via != "" {
			t.Fatalf("silence via %s: %+v %+v %v", via, g, evs, err)
		}
		// the person reopens it; the caller passes how the data last said it went away, which the silence never is
		h, evs, err := Transition(g, Trigger{Kind: TrReopen, At: t0.Add(time.Minute), Actor: "bob@example.com", Via: via})
		if err != nil || h.State != StateOpen || !h.Detected || h.held() != CauseNoProof {
			t.Fatalf("reopened after silence via %s: %+v %v", via, h, err)
		}
		if slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvHandled }) {
			t.Fatalf("a reopen after silence closed it again: %+v", evs)
		}
	}
	// any sequence from the silent state: never patched on the silence alone. A line gone or a clear safe check reaches the finding as
	// the match sends it, through the closing gate (gateGoneOf, goneTrigger, the line no longer on the device), so the chain also
	// walks the silence again after a reopen, another handling or a sighting; the other ways it goes model a gate that proved it gone.
	rng := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // a seeded sequence of test cases
	triggers := mapValues(transitionTriggers())
	for range 5000 {
		g := transitionStates()["mitigated, network silent"]
		silent := true // no detection since the network went quiet while a mitigation held it
		at := t0
		var chain []string
		for range 1 + rng.IntN(10) {
			at = at.Add(time.Duration(1+rng.IntN(48)) * time.Hour)
			tr := triggers[rng.IntN(len(triggers))]
			tr.At = at
			if tr.Kind == TrGone && (tr.Via == ViaScanClear || tr.Via == ViaSoftwareRemoved) {
				gg := gateGoneOf(Asset{ID: g.AssetID}, nil, nil, nil, g, tr.Via, false, nil, at)
				tr = goneTrigger(gg, goneHow{via: tr.Via}, "", "", at)
			}
			chain = append(chain, string(tr.Kind)+":"+string(tr.Via))
			h, evs, err := Transition(g, tr)
			if err != nil || h.State == "" {
				continue
			}
			if err := h.Validate(); err != nil {
				t.Fatalf("after %v: %v", chain, err)
			}
			if silent && h.State == StateHandled && (h.Via == ViaScanClear || h.Via == ViaSoftwareRemoved) {
				t.Fatalf("closed on a mitigation's silence after %v: %+v", chain, h)
			}
			if silent && tr.Kind == TrReopen && h.State != StateOpen {
				t.Fatalf("a reopen of a silent finding closed it again after %v: %+v", chain, h)
			}
			switch {
			case tr.Kind == TrDetected:
				silent = false
			case tr.Kind == TrGone && slices.ContainsFunc(evs, func(e Event) bool { return e.Kind == EvHandled }):
				silent = false // closed on the data's word (a way that is no silence): a later reopen reads that word
			case slices.ContainsFunc(evs, func(e Event) bool { return e.Detail.Why == WhyMitigationSilence }):
				silent = true
			}
			if silent != h.silenced() && h.State != "" {
				t.Fatalf("the silence mark is %v after %v, want %v: %+v", h.silenced(), chain, silent, h)
			}
			g = h
		}
	}
}

// A network-only line goes quiet after a person mitigated its flaw (the firewall the measure added hides the service): that silence is
// the measure's, not proof the flaw is gone, and no later path closes the finding on it. Reopened, it opens held and the next match
// keeps it open; marked accepted instead, its reopen or the end of the acceptance holds it the same; reopened and marked again, the
// silence still credits no patch. A reading of the service again lifts the silence: the finding is detected as before.
func TestMitigation_TheSilenceOfAMitigationNeverClosesItLater(t *testing.T) {
	t.Parallel()
	silent := func(t *testing.T) (*env, string) {
		t.Helper()
		e := newEnv(t)
		e.device(nmapNAS(t0.Add(-2 * time.Hour)))
		id := e.seed()
		e.advance(time.Minute)
		if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionMitigated, "port closed by firewall", time.Time{}, "anna@example.com"); err != nil {
			t.Fatal(err)
		}
		e.device(Asset{ID: "a-1", Name: "nas01"}) // the scan no longer reads the network-only line
		e.match()
		if f := e.load(id); f.State != StateHandled || f.Resolution != ResolutionMitigated || f.Detected || !f.silenced() {
			t.Fatalf("after the silence: %+v", f)
		}
		return e, id
	}
	notClosedOnSilence := func(t *testing.T, e *env, id, when string) Finding {
		t.Helper()
		f := e.load(id)
		if f.State == StateHandled && f.Via != ViaPerson {
			t.Fatalf("%s: the box closed it on the mitigation's silence: state=%s res=%s via=%s by=%s", when, f.State, f.Resolution, f.Via, f.ResolvedBy)
		}
		return f
	}
	reopen := func(t *testing.T, e *env, id string) {
		t.Helper()
		e.advance(time.Hour)
		if _, err := e.svc.Reopen(t.Context(), id, "measure not trusted", "anna@example.com"); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("reopened, then matched", func(t *testing.T) {
		t.Parallel()
		e, id := silent(t)
		reopen(t, e, id)
		if f := notClosedOnSilence(t, e, id, "reopen"); f.State != StateOpen || !f.Detected || f.held() != CauseNoProof {
			t.Fatalf("after the reopen: %+v", f)
		}
		for i := range 3 {
			e.match()
			if f := notClosedOnSilence(t, e, id, fmt.Sprintf("match %d", i+1)); f.State != StateOpen || f.held() != CauseNoProof || !f.silenced() {
				t.Fatalf("match %d after the reopen: %+v", i+1, f)
			}
		}
		// the scan reads the service again: detected, the silence over
		e.device(nmapNAS(*e.clock))
		e.match()
		if f := e.load(id); f.State != StateOpen || !f.Detected || f.held() != "" || f.silenced() {
			t.Fatalf("read again: %+v", f)
		}
	})
	t.Run("marked accepted, then reopened", func(t *testing.T) {
		t.Parallel()
		e, id := silent(t)
		if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionAccepted, "until the upgrade", dayOf(*e.clock).AddDate(0, 0, 3), "anna@example.com"); err != nil {
			t.Fatal(err)
		}
		reopen(t, e, id)
		if f := notClosedOnSilence(t, e, id, "reopen"); f.State != StateOpen || f.held() != CauseNoProof {
			t.Fatalf("after the reopen: %+v", f)
		}
		e.match()
		notClosedOnSilence(t, e, id, "match")
	})
	t.Run("marked accepted, the acceptance ends", func(t *testing.T) {
		t.Parallel()
		e, id := silent(t)
		if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionAccepted, "until the upgrade", dayOf(*e.clock).AddDate(0, 0, 3), "anna@example.com"); err != nil {
			t.Fatal(err)
		}
		e.advance(5 * 24 * time.Hour)
		if exp, _, err := e.svc.expireAcceptances(t.Context()); err != nil || exp != 1 {
			t.Fatalf("expire: %d %v", exp, err)
		}
		if f := notClosedOnSilence(t, e, id, "expiry"); f.State != StateOpen || f.held() != CauseNoProof {
			t.Fatalf("after the acceptance ended: %+v", f)
		}
		e.match()
		notClosedOnSilence(t, e, id, "match")
	})
	t.Run("reopened, marked again", func(t *testing.T) {
		t.Parallel()
		e, id := silent(t)
		reopen(t, e, id)
		for _, r := range []Resolution{ResolutionAccepted, ResolutionMitigated} {
			until := time.Time{}
			if r == ResolutionAccepted {
				until = dayOf(*e.clock).AddDate(0, 0, 30)
			}
			if _, _, err := e.svc.Handle(t.Context(), []string{id}, r, "measure in place", until, "anna@example.com"); err != nil {
				t.Fatal(err)
			}
			e.match()
			e.match()
			if f := notClosedOnSilence(t, e, id, "match after "+string(r)); f.Resolution != r || f.Detected || !f.silenced() {
				t.Fatalf("marked %s again on the gone line: %+v (want not detected, still silent)", r, f)
			}
		}
	})
}

// silentRanged is nas01 with its Photo Station read only by a network scan at 6.1.1 (affected below 6.1.2), mitigated by a person, then
// gone silent on the network: the finding mitigated, not detected, the silence marked.
func silentRanged(t *testing.T) (*env, string) {
	t.Helper()
	e := newEnv(t)
	e.feeds.vulns = []Vuln{qnapRanged}
	e.device(nmapNAS(t0.Add(-2 * time.Hour)))
	id := e.seed()
	e.advance(time.Minute)
	if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionMitigated, "port closed by firewall", time.Time{}, "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	e.device(Asset{ID: "a-1", Name: "nas01"})
	e.match()
	if f := e.load(id); f.State != StateHandled || f.Resolution != ResolutionMitigated || f.Detected || !f.silenced() {
		t.Fatalf("after the silence: %+v", f)
	}
	return e, id
}

// readsFixed puts nas01's Photo Station at the fixed 6.1.2, read now by src.
func (e *env) readsFixed(src string) {
	a := nas("6.1.2")
	a.Software[0].Source, a.Software[0].SeenAt = src, *e.clock
	e.device(a)
}

func (e *env) reopen(id string) {
	e.t.Helper()
	e.advance(time.Hour)
	if _, err := e.svc.Reopen(e.t.Context(), id, "check it again please", "anna@example.com"); err != nil {
		e.t.Fatal(err)
	}
}

// The silence of a mitigation holds a finding only until the data speaks: a reading of the fixed version (the device's agent, or the
// scan once the port answers again) still closes it through the closing gate, after a reopen or the end of an acceptance marked since;
// and that close ends the silence, so a later reopen reads the data's word (the version moved) and closes it again at once, also after
// the line went quiet again.
func TestMitigation_TheDataStillClosesASilentFinding(t *testing.T) {
	t.Parallel()
	for _, src := range []string{"agent", "nmap"} {
		t.Run("reopened, then "+src+" reads the fix", func(t *testing.T) {
			t.Parallel()
			e, id := silentRanged(t)
			e.reopen(id)
			e.readsFixed(src)
			e.match()
			if f := e.load(id); f.State != StateHandled || f.Via != ViaVersionMoved || f.ResolvedBy != SystemUser || f.silenced() {
				t.Fatalf("a reading of the fixed version: %+v, want closed as version_moved, the silence over", f)
			}
		})
		t.Run("accepted since, expired, then "+src+" reads the fix", func(t *testing.T) {
			t.Parallel()
			e, id := silentRanged(t)
			if _, _, err := e.svc.Handle(t.Context(), []string{id}, ResolutionAccepted, "until the upgrade", dayOf(*e.clock).AddDate(0, 0, 3), "anna@example.com"); err != nil {
				t.Fatal(err)
			}
			e.advance(5 * 24 * time.Hour)
			if _, _, err := e.svc.expireAcceptances(t.Context()); err != nil {
				t.Fatal(err)
			}
			e.readsFixed(src)
			e.match()
			if f := e.load(id); f.State != StateHandled || f.Via != ViaVersionMoved || f.ResolvedBy != SystemUser || f.silenced() {
				t.Fatalf("a reading of the fixed version: %+v, want closed as version_moved, the silence over", f)
			}
		})
	}
	closedOnTheFix := func(t *testing.T) (*env, string) {
		t.Helper()
		e, id := silentRanged(t)
		e.reopen(id)
		e.readsFixed("nmap")
		e.match()
		if f := e.load(id); f.State != StateHandled || f.Via != ViaVersionMoved || f.silenced() {
			t.Fatalf("setup: %+v", f)
		}
		return e, id
	}
	t.Run("reopened while the fixed line is read", func(t *testing.T) {
		t.Parallel()
		e, id := closedOnTheFix(t)
		e.reopen(id)
		if f := e.load(id); f.State != StateHandled || f.Via != ViaVersionMoved || f.held() != "" {
			t.Fatalf("a reopen of a finding the gate closed on the fixed version: %+v, want closed again as version_moved", f)
		}
		if n := e.eventKinds(id, EvHeld); n != 1 { // the one of the first reopen
			t.Errorf("%d held events, want 1: the reopen of a closed finding is held on no silence", n)
		}
	})
	t.Run("the line goes quiet after the close, then a reopen", func(t *testing.T) {
		t.Parallel()
		e, id := closedOnTheFix(t)
		e.device(Asset{ID: "a-1", Name: "nas01"})
		e.match()
		e.reopen(id)
		for i := range 2 {
			e.match()
			if f := e.load(id); f.State != StateHandled || f.Via == ViaPerson {
				t.Fatalf("match %d: a finding the gate closed on the fixed version is held open on the old silence: %+v", i+1, f)
			}
		}
	})
}

// match advances the clock by an hour and runs the match of a-1.
func (e *env) match() {
	e.t.Helper()
	e.advance(time.Hour)
	if _, err := e.svc.OnMatchChanged(e.t.Context(), "a-1"); err != nil {
		e.t.Fatal(err)
	}
}
