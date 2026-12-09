package run

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// summary is the one line of words a run's state reads as on every page (Run.Summary): the Runs tab, the run page and every
// "Open the run" place show it instead of putting it together from the columns themselves.
func (m *Manager) summary(ctx context.Context, r Run) string {
	k, known := m.kind(r.Module, r.Kind)
	count := ""
	if r.Total > 0 {
		count = Count(r.Done, r.Total, k.Unit)
	}
	estimate := func() string {
		if !known || k.Estimate == nil {
			return ""
		}
		return k.Estimate(ctx, r)
	}
	switch r.Status {
	case Queued:
		if why := m.whyQueued(r.ID); why != "" { // its lane's Admit keeps it queued: the module's words say why
			return why
		}
		if p := m.place(ctx, r); p.message != "" {
			return p.message
		}
		if r.StartedAt != nil {
			return join("Queued to go on where it stopped", count)
		}
		return "Queued; it starts in a moment"
	case Waiting:
		what := "a person to resume it"
		if r.WaitingFor != nil {
			what = *r.WaitingFor
		}
		return join("Waiting for "+what, count) // what it waits for, not a time left: it does not move while it waits
	case Running:
		if count == "" {
			return "Running"
		}
		est := estimate()
		if r.Total == 1 && r.Done == 0 && est != "" { // one item under way: "0 of 1 devices" says nothing its estimate does not
			return est
		}
		return join(count, est)
	case Stopping:
		return join("Stopping: "+deref(r.StopReason, "a stop was asked"), count)
	case Done:
		if r.Total > 0 {
			return "Done: " + Count(r.Done, r.Total, k.Unit)
		}
		return "Done"
	case Partial:
		return join("Partly done: "+deref(r.Error, "part of the work was not done"), count)
	case Failed:
		return "Failed: " + deref(r.Error, "the run did not finish")
	case Stopped:
		s := deref(r.StopReason, "a stop was asked")
		if !strings.HasPrefix(s, "Stopped") { // "Stopped by ann@example.com" says it already
			s = "Stopped: " + s
		}
		if r.Total > 0 && r.Done < r.Total {
			s = join(s, count+" done")
		}
		return s
	}
	return string(r.Status)
}

// placement is where a queued run stands in its lane: the one answer that a queued run's summary (summary) and GET /runs/forecast (Forecast,
// for a run that is not written) are both made from, so the words a person reads before pressing are the words the box gives after.
type placement struct {
	cause   string        // why it does not start at once (ReasonEngineFull, a lane's own, ReasonModuleOff); "" when it does
	after   *Ref          // the run in its way, nil when there is none or it is not one run
	ahead   int           // the runs queued before it
	wait    time.Duration // when it starts, from now; meaningful with known
	known   bool          // the box can tell wait (never a bound such as "within about 9 minutes")
	message string        // the summary of a queued run that waits; "" when it starts at once
}

// place reads lane of queued run r now and decides what the dispatcher would do with it: which slot it may use, whether its lane's
// Admit takes it, and otherwise the run it waits behind, the runs queued before it and, as far as their kinds can tell (Kind.Hold),
// when it starts. r need not be written: a run being forecast has no id and stands last of its priority.
func (m *Manager) place(ctx context.Context, r Run) placement {
	spec, _ := m.lane(r.Lane)
	live := m.liveIn(ctx, r.Lane, r.ID)
	ls := laneState{spec: spec, live: live}
	for _, l := range live {
		ls.held[min(max(slotOf(l), 0), 1)] = true
	}
	if ls.freeSlot(r) < 0 {
		for _, l := range live {
			if slotOf(l) == 0 { // the run in slot 0, as the blocker of a read run says
				ahead := m.queuedAhead(ctx, r)
				text, wait, known := m.queuedBehind(ctx, r, l, live, ahead)
				return placement{cause: ReasonEngineFull, after: &Ref{ID: l.ID, Title: l.Title}, ahead: len(ahead), wait: wait, known: known, message: text}
			}
		}
	}
	if m.cfg.Gate != nil && !m.cfg.Gate.Enabled(r.Module) {
		return placement{cause: ReasonModuleOff, message: "Queued; it starts when its module is turned on again"}
	}
	if spec.Admit != nil {
		if a := m.admit(ctx, spec, r, live); !a.OK {
			p := placement{cause: cmp.Or(a.Reason, ReasonEngineFull), ahead: len(m.queuedAhead(ctx, r)), message: admitWhy(a)}
			if i := slices.IndexFunc(live, func(l Run) bool { return l.ID == a.Behind }); a.Behind != "" && i >= 0 {
				p.after = &Ref{ID: live[i].ID, Title: live[i].Title}
			}
			return p
		}
	}
	return placement{}
}

// queuedBehind is the summary of a queued run whose lane another run holds: the run in its way, the runs queued ahead of it (its place
// in line) and, as far as their kinds can tell (Kind.Hold), when it starts: "Queued behind “LAN sweep of 10.20.0.0/16” and 2 runs
// queued before it (3rd in line); it starts in about 25 minutes". known says the time is the box's own count, not a bound.
func (m *Manager) queuedBehind(ctx context.Context, r, blocker Run, live, ahead []Run) (text string, wait time.Duration, known bool) {
	head := "Queued behind " + quote(blocker.Title)
	if l, ok := m.lane(r.Lane); ok && l.PersonSlot && r.Priority == Person {
		return m.queuedForTwo(ctx, head, ahead, live)
	}
	unknown := 0
	if d, ok := m.holdOf(ctx, &blocker); ok {
		wait += d
	} else {
		unknown++
	}
	for i := range ahead {
		if d, ok := m.holdOf(ctx, &ahead[i]); ok {
			wait += d
		} else {
			unknown++
		}
	}
	if len(ahead) == 0 {
		if unknown == 0 {
			return head + "; it starts in " + about(wait), wait, true
		}
		if left := m.blockerLeft(ctx, blocker.ID); left != "" { // its kind tells its time left in words only
			return head + ", which has " + left + "; it starts when that run ends", 0, false
		}
		return head + "; it starts when that run ends", 0, false
	}
	runs := "1 run"
	if len(ahead) > 1 {
		runs = strconv.Itoa(len(ahead)) + " runs"
	}
	head += " and " + runs + " queued before it (" + ordinal(len(ahead)+1) + " in line)"
	switch {
	case unknown == 0:
		return head + "; it starts in " + about(wait), wait, true
	case unknown < len(ahead)+1 && wait >= time.Minute:
		return head + "; it starts in more than " + durationWords(wait, math.Floor), 0, false
	}
	return head + "; it starts when they end", 0, false
}

// queuedForTwo is queuedBehind for a person's run in a lane with a person slot: both slots serve it and every run ahead of it (all a
// person's too), so the line moves as two queues. Each run ahead takes the slot that is free first, and the run starts when the first
// slot is free after them: "Queued behind “Check of printer” and 2 runs queued before it (3rd in line); it starts in about 9 minutes".
// When a run in the way cannot tell how long it holds its slot, the line says what it knows: a time it starts within when only the
// other slot's holder cannot tell (one slot alone would serve the line in that time), else when they end.
func (m *Manager) queuedForTwo(ctx context.Context, head string, ahead, live []Run) (text string, wait time.Duration, known bool) {
	var free [2]time.Duration
	tells := [2]bool{true, true} // a slot no run holds is free now
	for _, l := range live {
		i := 0
		if l.Slot != nil && *l.Slot == 1 {
			i = 1
		}
		free[i], tells[i] = m.holdOf(ctx, &l)
	}
	unknownAhead := false
	for i := range ahead {
		d, ok := m.holdOf(ctx, &ahead[i])
		unknownAhead = unknownAhead || !ok
		j := 0 // the slot that is free first takes it; one that cannot tell is free last
		if !tells[0] || tells[1] && free[1] < free[0] {
			j = 1
		}
		free[j] += d
	}
	if len(ahead) > 0 {
		runs := "1 run"
		if len(ahead) > 1 {
			runs = strconv.Itoa(len(ahead)) + " runs"
		}
		head += " and " + runs + " queued before it (" + ordinal(len(ahead)+1) + " in line)"
	}
	switch {
	case unknownAhead || !tells[0] && !tells[1]:
		if len(ahead) == 0 {
			return head + "; it starts when one of the runs in its way ends", 0, false
		}
		return head + "; it starts when they end", 0, false
	case !tells[0] || !tells[1]: // one slot that tells is enough to bound it
		at := free[0]
		if !tells[0] {
			at = free[1]
		}
		return head + "; it starts within " + about(at), 0, false
	}
	d := min(free[0], free[1])
	return head + "; it starts in " + about(d), d, true
}

// liveIn are the runs that hold a slot of lane now (running or stopping), but except.
func (m *Manager) liveIn(ctx context.Context, lane, except string) []Run {
	rows, err := m.cfg.DB.Reader().QueryContext(ctx, `SELECT `+runCols+` FROM core_run r WHERE r.lane = ? AND r.id <> ? AND r.status IN (?, ?)
		ORDER BY r.slot`, lane, except, string(Running), string(Stopping))
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []Run
	for rows.Next() {
		a, err := m.scanBare(rows)
		if err != nil {
			return nil
		}
		out = append(out, a)
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

// queuedAhead are the runs that start before queued run r in its lane, in the order the dispatcher starts them (by priority, then the
// oldest queued first), leaving out those that wait for their module to be turned on or whose kind this process does not know. Read without their
// own summaries.
func (m *Manager) queuedAhead(ctx context.Context, r Run) []Run {
	query := `SELECT ` + runCols + ` FROM core_run r WHERE r.status = 'queued' AND r.lane = ?1 AND r.id <> ?2
		AND (r.priority < ?5 OR (r.priority = ?5 AND (r.queued_at < ?3 OR (r.queued_at = ?3 AND r.rowid < (SELECT rowid FROM core_run WHERE id = ?2)))))
		ORDER BY r.priority, r.queued_at, r.rowid LIMIT ?4`
	if r.ID == "" { // a run that is not written (Forecast) stands last of its priority: every run of its priority or before is ahead
		query = `SELECT ` + runCols + ` FROM core_run r WHERE r.status = 'queued' AND r.lane = ?1 AND r.id <> ?2 AND r.priority <= ?5 ORDER BY r.priority, r.queued_at, r.rowid LIMIT ?4`
	}
	rows, err := m.cfg.DB.Reader().QueryContext(ctx, query, r.Lane, r.ID, r.QueuedAt, MaxPage, int(r.Priority))
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []Run
	for rows.Next() {
		a, err := m.scanBare(rows)
		if err != nil {
			return nil
		}
		if _, ok := m.kind(a.Module, a.Kind); !ok || (m.cfg.Gate != nil && !m.cfg.Gate.Enabled(a.Module)) {
			continue
		}
		out = append(out, a)
	}
	if rows.Err() != nil {
		return nil
	}
	return out
}

// holdOf is Kind.Hold of run a; ok is false when its kind gives none.
func (m *Manager) holdOf(ctx context.Context, a *Run) (time.Duration, bool) {
	k, ok := m.kind(a.Module, a.Kind)
	if !ok || k.Hold == nil {
		return 0, false
	}
	return k.Hold(ctx, *a)
}

// about writes a wait: "about a minute", "about 25 minutes", "about 3 hours". Minutes round up; hours round to the nearest, so 3 hours
// and 10 minutes is "about 3 hours", not 4.
func about(d time.Duration) string {
	if d < 90*time.Second {
		return "about a minute"
	}
	if d >= 90*time.Minute {
		return "about " + durationWords(d, math.Round)
	}
	return "about " + durationWords(d, math.Ceil)
}

// durationWords writes d in minutes below an hour and a half, else in hours, rounded by round: "25 minutes", "3 hours".
func durationWords(d time.Duration, round func(float64) float64) string {
	n, unit := int(round(d.Minutes())), "minute"
	if d >= 90*time.Minute {
		n, unit = int(round(d.Hours())), "hour"
	}
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

// ordinal writes n as "1st", "2nd", "3rd", "4th", "11th", "22nd".
func ordinal(n int) string {
	suffix := "th"
	if n%100 < 11 || n%100 > 13 {
		switch n % 10 {
		case 1:
			suffix = "st"
		case 2:
			suffix = "nd"
		case 3:
			suffix = "rd"
		}
	}
	return strconv.Itoa(n) + suffix
}

// blockerLeft is the estimate of the run that holds a queued run's lane ("about 12 minutes left at 100 packets/s"), "" when its kind
// gives none or it cannot be read. The holder is running, so its own summary never reads another run in turn.
func (m *Manager) blockerLeft(ctx context.Context, id string) string {
	var module, kind string
	if err := m.cfg.DB.Reader().QueryRowContext(ctx, `SELECT module, kind FROM core_run WHERE id = ?`, id).Scan(&module, &kind); err != nil {
		return ""
	}
	if k, ok := m.kind(module, kind); !ok || k.Estimate == nil {
		return ""
	}
	b, err := m.Read(ctx, id)
	if err != nil || (b.Status != Running && b.Status != Stopping) {
		return ""
	}
	k, _ := m.kind(module, kind)
	return k.Estimate(ctx, b)
}

// Count is "6,272 of 65,792 addresses": done of total, with the unit when there is one.
func Count(done, total int, unit string) string {
	s := Number(done) + " of " + Number(total)
	if unit != "" {
		s += " " + unit
	}
	return s
}

// Number writes n with a comma between thousands (12,345).
func Number(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// join joins the non-empty parts with "; ".
func join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

func quote(s string) string { return "“" + s + "”" }

func deref(s *string, def string) string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return def
	}
	return *s
}
