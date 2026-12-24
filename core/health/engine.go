package health

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/store"
)

// Timing of the engine.
const (
	passEvery    = time.Minute
	firstPass    = 2 * time.Minute // after a start: what the box runs is still coming up
	checkTimeout = 10 * time.Second
	clockGap     = 5 * time.Minute  // a longer break between passes starts every grace again (HINV-6)
	beatEvery    = 5 * time.Minute  // how often the time of the last pass is stored
	settleFor    = 30 * time.Minute // quiet after an update or a restore (HINV-7)
	summaryLag   = 15 * time.Minute // after the quiet, what is found until then goes as one message
	endAfter     = 2                // passes in a row without a problem before it ends, so a flapping state does not repeat
	restartLimit = 3                // starts within restartSpan that are box.restarting
	restartSpan  = time.Hour
	burstAt      = 4 // this many new alerts in one pass go as one message
)

// codeRestarting is told at once: waiting is what a box that keeps dying cannot do.
const codeRestarting Code = "box.restarting"

// Keys of core_health_state.
const (
	keyLastPass     = "last_pass"
	keyVersion      = "version"
	keyQuietUntil   = "quiet_until"
	keySummaryUntil = "summary_until"
	keyRestoreSeen  = "restore_seen"
	keyStarts       = "starts"
)

// Config wires an Engine. DB, Registry, Box and Version are required.
type Config struct {
	DB       *store.DB
	Registry *Registry
	Box      Box
	// Sink tells people; nil records episodes only.
	Sink Sink
	// Version is the running build. A change of it is an update.
	Version string
	// Busy reports an update or a restore running now; nil means never.
	Busy  func(ctx context.Context) bool
	Log   *slog.Logger
	Clock func() time.Time
}

// Engine runs the checks and keeps the episodes.
type Engine struct {
	cfg Config

	// mu serialises passes.
	mu       sync.Mutex
	started  bool // the first pass has read what outlives a restart
	noted    bool // this start is recorded (begin, or the first pass when that could not be)
	lastPass time.Time
	lastBeat time.Time
	lastTidy time.Time
	missed   map[string]int  // episode id -> passes in a row without its problem
	unknown  map[string]bool // checks that could not read in this pass
	starts   []time.Time

	ran       atomic.Int64 // unix nanoseconds of the last finished pass, for readers
	passes    atomic.Int64 // counted for the watchdog, which must not trust the clock
	setupDone atomic.Bool
	// storageDown is set while writes fail: that is told as storage.failing, not also as checks that stopped.
	storageDown atomic.Bool
	retry       atomic.Bool

	broken     time.Time // since when the database has refused writes
	brokenTold bool
}

// New returns an Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.DB == nil || cfg.Registry == nil || cfg.Box == nil || cfg.Version == "" {
		return nil, errors.New("health: DB, Registry, Box and Version are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Engine{cfg: cfg, missed: map[string]int{}}, nil
}

// LastPass is when the checks last ran in this process; zero before the first pass.
func (e *Engine) LastPass() time.Time {
	n := e.ran.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// Retry makes the next pass try again every alert that no channel has, without waiting out its backoff. Call it when a
// channel is turned on or the alert settings let more through.
func (e *Engine) Retry() { e.retry.Store(true) }

// found is what one check said in one pass.
type found struct {
	check    Check
	off      EndReason // set when the check did not run: its module or part is not there
	unknown  bool
	problems []Problem
}

type objectKey struct {
	code   Code
	object string
}

// Pass runs every check once, records what changed and tells the Sink. Run calls it; tests call it with their own clock.
func (e *Engine) Pass(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.cfg.Clock().UTC().Truncate(time.Millisecond)
	err := e.pass(ctx, now)
	e.watchStorage(ctx, now, err)
	if err != nil {
		return err
	}
	e.lastPass = now
	e.ran.Store(now.UnixNano())
	e.passes.Add(1)
	return nil
}

func (e *Engine) pass(ctx context.Context, now time.Time) error {
	setup, err := setupComplete(ctx, e.cfg.DB.Reader())
	if err != nil {
		return err
	}
	e.setupDone.Store(setup)
	st, err := loadState(ctx, e.cfg.DB.Reader())
	if err != nil {
		return err
	}
	w := &changes{state: map[string]string{}}
	gap := e.open(st, w, now, setup)
	restored, err := e.restored(ctx, st, w, now)
	if err != nil {
		return err
	}
	if !setup { // nothing before the first-run setup is finished
		w.dropPending = true
		return e.commit(ctx, w, now)
	}
	rows, err := openRows(ctx, e.cfg.DB.Reader())
	if err != nil {
		return err
	}
	if restored {
		for _, r := range rows {
			w.end(r, EndRestored, now)
		}
		return e.commit(ctx, w, now)
	}
	busy := e.cfg.Busy != nil && e.cfg.Busy(ctx)
	quiet := now.Before(parseTime(st.value(w, keyQuietUntil))) || busy
	if quiet || gap {
		for _, r := range rows {
			if r.opened.IsZero() { // the grace starts again
				r.firstSeen = now
				w.update(r)
			}
		}
	}

	results := e.runChecks(ctx)
	results = append(results, e.ownChecks(results, parentsOf(rows, results), now)...)
	if err := e.apply(ctx, w, rows, results, now, quiet, busy); err != nil {
		return err
	}
	return e.commit(ctx, w, now)
}

// begin records this start at once and returns how long the first pass waits. A process that dies before its first pass must
// still count; one that has started too often checks and tells at once, or it never gets that far.
func (e *Engine) begin(ctx context.Context) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.cfg.Clock().UTC().Truncate(time.Millisecond)
	err := func() error {
		setup, err := setupComplete(ctx, e.cfg.DB.Reader())
		if err != nil {
			return err
		}
		st, err := loadState(ctx, e.cfg.DB.Reader())
		if err != nil {
			return err
		}
		w := &changes{state: map[string]string{}}
		e.noteStart(st, w, now, setup)
		b, err := json.Marshal(e.starts)
		if err != nil {
			return err
		}
		w.state[keyStarts] = string(b)
		return e.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			for k, v := range w.state {
				if err := setState(ctx, tx, k, v, now); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	if err != nil {
		e.noted = false // the first pass records it
		e.cfg.Log.WarnContext(ctx, "health: this start could not be recorded yet", "error", err)
		return firstPass
	}
	if len(e.starts) >= restartLimit {
		return 0
	}
	return firstPass
}

// noteStart adds this start to those of the last hour. A change of version is an update: a quiet time, and no start counted
// before it.
func (e *Engine) noteStart(st state, w *changes, now time.Time, setup bool) {
	var starts []time.Time
	_ = json.Unmarshal([]byte(st[keyStarts]), &starts) // a damaged value counts as no earlier start
	if v, known := st[keyVersion], st[keyVersion] != ""; v != e.cfg.Version {
		w.state[keyVersion] = e.cfg.Version
		if known || setup { // an update (also from a build without this engine), not a new box
			w.settle(now)
			starts = nil
		}
	}
	e.starts = append(slices.DeleteFunc(starts, func(t time.Time) bool { return now.Sub(t) >= restartSpan }), now)
	e.noted = true
}

// open reads what outlives a restart on the first pass, and reports whether the passes were interrupted long enough to
// start every grace again.
func (e *Engine) open(st state, w *changes, now time.Time, setup bool) (gap bool) {
	if !e.lastPass.IsZero() {
		d := now.Sub(e.lastPass)
		gap = d > clockGap || d < -time.Minute
	}
	if e.started {
		return gap
	}
	if last := parseTime(st[keyLastPass]); !last.IsZero() {
		gap = now.Sub(last) > clockGap+beatEvery // the stored time is up to beatEvery old
	}
	if !e.noted {
		e.noteStart(st, w, now, setup)
	}
	return gap
}

// restored notices a restore that the database records and ends what was open in the restored data.
func (e *Engine) restored(ctx context.Context, st state, w *changes, now time.Time) (bool, error) {
	var at sql.NullString
	// Only a restore recent enough to matter is looked for, so the read stays small however long the audit log is.
	err := e.cfg.DB.Reader().QueryRowContext(ctx, `SELECT MAX(ts) FROM core_audit WHERE ts > ? AND action = 'data.restore_done'`,
		store.FormatTS(now.Add(-settleFor))).Scan(&at)
	if err != nil {
		return false, fmt.Errorf("health: read the last restore: %w", err)
	}
	when := parseTime(at.String)
	if !when.After(parseTime(st[keyRestoreSeen])) {
		return false, nil
	}
	w.state[keyRestoreSeen] = at.String
	w.settle(now)
	e.starts = []time.Time{now}
	return true, nil
}

func (e *Engine) runChecks(ctx context.Context) []found {
	checks := e.cfg.Registry.Checks()
	out := make([]found, 0, len(checks))
	for _, c := range checks {
		f := found{check: c}
		switch {
		case c.Module != "core" && !e.cfg.Box.Enabled(c.Module):
			f.off = EndTurnedOff
		case slices.ContainsFunc(c.Needs, func(n Need) bool { return !e.cfg.Box.Installed(n) }):
			f.off = EndRemoved
		default:
			problems, known, err := run(ctx, c)
			if err != nil {
				e.cfg.Log.WarnContext(ctx, "health: a check could not read", "check", c.Name, "error", err)
			}
			f.unknown, f.problems = err != nil || !known, problems
			if f.unknown {
				f.problems = nil
			}
		}
		out = append(out, f)
	}
	return out
}

func run(ctx context.Context, c Check) (problems []Problem, known bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			problems, known, err = nil, false, fmt.Errorf("panic: %v", p)
		}
	}()
	return c.Run(ctx)
}

// areaNames are the words a person reads for an area.
var areaNames = map[Area]string{
	AreaBox: "The box", AreaBackup: "Backups", AreaUpdates: "Updates", AreaThreatData: "Threat data", AreaSensors: "Sensors",
	AreaLogs: "Logs", AreaTraps: "Traps", AreaScanning: "Scanning", AreaExposure: "Internet exposure", AreaAgents: "Agents",
	AreaNotifications: "Alerts and reports", AreaAI: "AI", AreaResponse: "Response", AreaAccounts: "Accounts",
}

// behind says whether a check cannot read because of a failure that is told already: the host it needs does not answer, or
// its module did not start.
func (p parents) behind(c Check) bool {
	owner, _, _ := strings.Cut(c.Name, "/")
	return p.box && slices.Contains(c.Needs, NeedHost) || p.modules[c.Module] || p.modules[owner]
}

// ownChecks are the engine's own: a check that cannot read, and a box that keeps restarting.
func (e *Engine) ownChecks(results []found, up parents, now time.Time) []found {
	unknown := found{check: Check{Name: "core/health-unknown", Module: "core", Codes: []Code{"check.unknown"}}}
	for _, f := range results {
		if !f.unknown {
			continue
		}
		_, part, _ := strings.Cut(f.check.Name, "/")
		unknown.problems = append(unknown.problems, Problem{Code: "check.unknown", ObjectID: f.check.Name, Link: "/settings/log",
			Object: areaNames[f.check.Area] + ": " + strings.NewReplacer("-", " ", "_", " ").Replace(part), Unknown: up.behind(f.check)})
	}
	restarts := found{check: Check{Name: "core/health-restarts", Module: "core", Codes: []Code{"box.restarting"}}}
	e.starts = slices.DeleteFunc(e.starts, func(t time.Time) bool { return now.Sub(t) >= restartSpan })
	if len(e.starts) >= restartLimit {
		restarts.problems = []Problem{{Code: codeRestarting, Detail: fmt.Sprintf("%d starts within an hour.", len(e.starts))}}
	}
	return []found{unknown, restarts}
}

// parents are the wider failures that exist in this pass.
type parents struct {
	box, internet bool
	modules       map[string]bool // modules that did not start
}

// silences reports whether a wider failure explains the condition. The module that did not start is the one the check is
// about or the one that owns it (its name's first part): the scanner is checked under scan's switch and owned by sensor-active.
func (p parents) silences(e Entry, c Check) bool {
	owner, _, _ := strings.Cut(c.Name, "/")
	return slices.ContainsFunc(e.Parents, func(x Parent) bool {
		return x == ParentBox && p.box || x == ParentInternet && p.internet || x == ParentModule && (p.modules[c.Module] || p.modules[owner])
	})
}

func parentsOf(rows []*episode, results []found) parents {
	p := parents{modules: map[string]bool{}}
	note := func(code Code, object string) {
		switch code {
		case "host.unreachable":
			p.box = true
		case "internet.down":
			p.internet = true
		case "module.start_failed":
			p.modules[object] = true
		}
	}
	for _, f := range results {
		for _, x := range f.problems {
			switch {
			case !x.Unknown:
				note(x.Code, x.ObjectID)
			case slices.ContainsFunc(rows, func(r *episode) bool { return r.check == f.check.Name && r.code == x.Code && r.objectID == x.ObjectID }):
				note(x.Code, x.ObjectID) // what is open and cannot be judged still holds
			}
		}
		if f.unknown { // what is open for a parent that cannot be read still holds
			for _, r := range rows {
				if r.check == f.check.Name {
					note(r.code, r.objectID)
				}
			}
		}
	}
	return p
}

// apply turns what the checks said into changes to the open episodes.
func (e *Engine) apply(ctx context.Context, w *changes, rows []*episode, results []found, now time.Time, quiet, busy bool) error {
	open := map[objectKey]*episode{}
	for _, r := range rows {
		open[objectKey{r.code, r.objectID}] = r
	}
	up := parentsOf(rows, results)
	said := map[string]bool{} // episode ids their check still speaks of
	ran := map[string]found{}
	for _, f := range results {
		ran[f.check.Name] = f
		for _, p := range f.problems {
			key := objectKey{p.Code, clip(p.ObjectID, 200)}
			r := open[key]
			if r != nil && r.check != f.check.Name {
				continue // another check has it
			}
			if r != nil {
				said[r.id] = true
			}
			if p.Unknown {
				continue
			}
			entry, ok := Lookup(p.Code)
			level := p.Level
			if level == "" && ok {
				level = entry.Level()
			}
			if !ok || !slices.Contains(f.check.Codes, p.Code) || !entry.Allows(level) {
				e.cfg.Log.ErrorContext(ctx, "health: a check reported a problem the catalogue does not allow", "check", f.check.Name, "code", string(p.Code), "level", string(p.Level))
				continue
			}
			silenced := quiet || up.silences(entry, f.check)
			if p.Code == codeRestarting {
				silenced = busy // a box that dies again and again after an update must not wait out the quiet time it never survives
			}
			if r == nil {
				if silenced {
					continue
				}
				note := !entry.Alert && !entry.SelfEnds
				if note {
					seen, err := notedSince(ctx, e.cfg.DB.Reader(), p.Code, key.object, now.Add(-30*24*time.Hour))
					if err != nil {
						return err
					}
					if seen {
						continue
					}
				}
				r = newEpisode(p, key.object, f.check.Name, level, now)
				open[key], said[r.id] = r, true
				if entry.Grace == 0 || note { // a note is written when it is first seen: nothing later looks for it pending
					r.opened = now
				}
				if note {
					r.ended, r.reason = now, EndRecovered
				}
				w.insert(r)
				continue
			}
			if r.opened.IsZero() {
				switch {
				case silenced:
					w.drop(r)
				case now.Sub(r.firstSeen) >= entry.Grace:
					r.fill(p)
					r.level, r.opened = level, now
					w.update(r)
				}
				continue
			}
			e.change(w, r, entry, p, level, now)
		}
	}
	return e.endAbsent(ctx, w, rows, said, ran, now, quiet)
}

// change keeps an open episode up to date: a rise in level is told again, other changes are only stored.
func (e *Engine) change(w *changes, r *episode, entry Entry, p Problem, level Level, now time.Time) {
	for _, s := range entry.Levels {
		if s.After > 0 && now.Sub(r.firstSeen) >= s.After && s.Level.Rank() > level.Rank() {
			level = s.Level
		}
	}
	if !r.closed.IsZero() && level.Rank() < r.level.Rank() {
		level = r.level // closed by a person at this level: only a higher one is news
	}
	switch {
	case level.Rank() > r.level.Rank() && !r.closed.IsZero():
		// A person closed the alert of the lower level: what became worse is news, under a new incident.
		w.end(r, EndReplaced, now)
		again := newEpisode(p, r.objectID, r.check, level, now)
		again.firstSeen, again.opened = r.firstSeen, now
		w.insert(again)
	case level != r.level:
		if level.Rank() > r.level.Rank() && r.incident != "" {
			r.send = sendRaise
		}
		r.level = level
		r.fill(p)
		w.update(r)
	case now.Sub(r.updated) >= 10*time.Minute: // a detail that counts must not write on every pass
		before := *r
		r.fill(p)
		if r.object != before.object || r.detail != before.detail || r.link != before.link || r.devices != before.devices {
			w.update(r)
		}
	}
}

// endAbsent ends the episodes whose check no longer speaks of them.
func (e *Engine) endAbsent(ctx context.Context, w *changes, rows []*episode, said map[string]bool, ran map[string]found, now time.Time, quiet bool) error {
	for _, r := range rows {
		f, registered := ran[r.check]
		switch {
		case !registered: // a check this build no longer has
			w.end(r, EndRemoved, now)
			continue
		case f.off != "":
			w.end(r, f.off, now)
			continue
		case f.unknown || said[r.id]:
			delete(e.missed, r.id)
			continue
		}
		if r.opened.IsZero() {
			w.drop(r)
			continue
		}
		entry, ok := Lookup(r.code)
		if !ok {
			w.end(r, EndRemoved, now)
			continue
		}
		// A condition that does not end by itself waits for a person; without an alert nobody can close it, so it ages out.
		if !entry.SelfEnds && r.closed.IsZero() && (r.incident != "" || now.Sub(r.opened) < 30*24*time.Hour) {
			continue
		}
		if quiet { // what runs is still coming up after an update: silence is not yet a recovery
			delete(e.missed, r.id)
			continue
		}
		if e.missed[r.id]++; e.missed[r.id] < endAfter {
			continue
		}
		reason := EndRecovered
		if f.check.Ended != nil {
			got, err := f.check.Ended(ctx, r.code, r.objectID)
			if err != nil || !got.Valid() {
				e.cfg.Log.WarnContext(ctx, "health: a check could not say why a problem ended", "check", r.check, "error", err)
				continue
			}
			reason = got
		}
		w.end(r, reason, now)
		delete(e.missed, r.id)
	}
	return nil
}

// clip cuts s to at most n characters.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
