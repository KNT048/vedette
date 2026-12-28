package ai

// The AI watch over the logs (job log-digest) and the queue it shares with the AI check (logcheck.go). One job works the queue
// (ai_log_run, logruns.go), one run at a time; a pass every five minutes decides whether a look is due. A run reads masked lines
// through Config.Logs, answers by one tool, and code decides what comes of it (logjudge.go): a note, or a finding the rules of the
// logs weigh. It closes, lowers and silences nothing, and nothing it says reaches a phone: the texts of an incident are the box's.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/store"
)

const (
	// A look is made when something new has waited newsSettle (more of the same may follow) and the last look is lookSpacing ago.
	newsSettle  = 15 * time.Minute
	lookSpacing = time.Hour
	// With nothing new there is one look a day, over the diary, between quietFrom and quietUntil o'clock of the box.
	quietFrom, quietUntil = 3, 7
	diaryAfter            = 20 * time.Hour
	// A finding for now that has no second look within confirmWait is told as high.
	confirmWait = 10 * time.Minute
	// A check the box queued that could not run for staleCheck is dropped: the incident has moved on.
	staleCheck = 24 * time.Hour
	// testAgain is how long after a test of a model ended the box queues another for it by itself.
	// passEvery is the pace of the pass, workWait how long the worker sleeps when nothing wakes it.
	passEvery = 5 * time.Minute
	workWait  = 30 * time.Second

	// newsRead is what a look reads to choose from: all that the logs let wait (INV-33 of logs), so that a flood of what came first
	// does not keep the attack that came after it out of the pack.
	newsRead = 2100
	// What a look asks of the logs.
	momentsMost = 30
	dueLines    = 20
	otherLines  = 60
	aboutMost   = 40
	whoMost     = 8
	diaryRows   = 60
	storyRows   = 20
	earlierFor  = 72 * time.Hour
	lookTokens  = 8000 // the most one answer of a run may use, thinking included
)

// logJobs are the two jobs of the AI watch and check.
func (s *Service) logJobs() []jobs.Job {
	return []jobs.Job{
		{Module: "ai", Name: "logs-run", Every: time.Minute, LongLived: "the worker of the queue of the AI watch and check", Run: s.workLogs},
		{Module: "ai", Name: "logs-look", Every: passEvery, Run: s.logPass},
	}
}

// wakeLogs tells the worker that something was queued.
func (s *Service) wakeLogs() {
	select {
	case s.logWake <- struct{}{}:
	default:
	}
}

// workLogs runs what is due until the box stops or the module is switched off.
func (s *Service) workLogs(ctx context.Context) error {
	// no other worker runs: a row left running was cut (a panic of an earlier run; a stop of the box is handled by New)
	if err := s.recoverLogRuns(ctx); err != nil {
		return err
	}
	tick := time.NewTicker(workWait)
	defer tick.Stop()
	for {
		for ctx.Err() == nil {
			ran, err := s.runNextLog(ctx)
			if err != nil {
				s.cfg.Log.WarnContext(ctx, "ai: the queue of the logs", "error", err)
			}
			if !ran || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("ai: the queue of the logs: %w", ctx.Err())
		case <-s.logWake:
		case <-tick.C:
		}
	}
}

// runNextLog runs the next run that is due and may start; false when there is none.
func (s *Service) runNextLog(ctx context.Context) (bool, error) {
	if s.degraded != "" {
		return false, nil
	}
	if err := s.settleLogs(ctx); err != nil {
		return false, err
	}
	dropped := false
	r, ok, err := s.claimLogRun(ctx, func(r logRun) bool {
		may := s.mayStart(ctx, r)
		dropped = dropped || !may && r.Kind == runConfirm
		return may
	})
	if err != nil {
		return false, err
	}
	if !ok {
		if dropped { // a second look that cannot be made: its finding is told now
			return false, s.settleLogs(ctx)
		}
		return false, nil
	}
	if r.Kind == runTest {
		err = s.runModelTest(ctx, r)
	} else {
		err = s.runOverLogs(ctx, r)
	}
	if err != nil {
		if err := s.runFailed(ctx, r, err); err != nil {
			return true, err
		}
	}
	if ctx.Err() != nil {
		return true, nil // the box stops, or the module was switched off: what is owed stays in the rows
	}
	return true, s.settleLogs(ctx)
}

// runOverLogs is a look, a second look, a check or a learn run, by the models that passed their test.
func (s *Service) runOverLogs(ctx context.Context, r logRun) error {
	ctx, err := s.proven(ctx, jobOfRun(r.Kind))
	if err != nil {
		return err
	}
	switch r.Kind {
	case runWatch:
		return s.runLook(ctx, r)
	case runConfirm:
		return s.runSecondLook(ctx, r)
	case runLearn:
		return s.runLearn(ctx, r)
	}
	return s.runCheck(ctx, r)
}

// runFailed settles a run that got no usable answer. One cut because the box stops or the module was switched off waits again and is
// not a try.
func (s *Service) runFailed(ctx context.Context, r logRun, cause error) error {
	code := causeNotSent
	if ctx.Err() == nil {
		code = logRunCause(cause)
		s.cfg.Log.WarnContext(ctx, "ai: a run over the logs failed", "kind", r.Kind, "cause", code, "error", cause)
	}
	wctx, cancel := detached(ctx)
	defer cancel()
	var sent *sentError
	if code != causeNotSent && errors.As(cause, &sent) {
		if err := s.noteModel(wctx, r.ID, sent.to); err != nil {
			return err
		}
	}
	if _, err := s.retryLogRun(wctx, r.ID, code); err != nil {
		return err
	}
	if code != causeReadsLess || r.Kind == runLearn {
		return nil
	}
	return s.queueTests(wctx) // the model is tested again at once: nothing else of it starts before the test says
}

// mayStart says whether a waiting run may run now. One a person asked for that cannot run fails with the reason; one the box queued
// waits, except a second look (its finding is then told as high) and a check or a learn run
// that has waited a day.
func (s *Service) mayStart(ctx context.Context, r logRun) bool {
	if r.Kind == runTest {
		return true
	}
	st, err := s.logStopped(ctx, jobOfRun(r.Kind))
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: could not tell whether the AI may look at the logs", "error", err)
		return false
	}
	if r.AskedBy != "" {
		reason := ""
		switch {
		case st.holds():
			reason = st.Code
		case s.meter.UsedUp():
			reason = stopBudget
		default:
			return true
		}
		s.endWaiting(ctx, r, runFailed, reason)
		return false
	}
	if (r.Kind == runCheck || r.Kind == runLearn) && s.cfg.Clock().Sub(r.Created) > staleCheck {
		s.endWaiting(ctx, r, runDropped, "stale")
		return false
	}
	ok := !st.holds()
	if ok {
		a, err := s.logAllowance(ctx, r.Kind, false)
		if err != nil {
			s.cfg.Log.WarnContext(ctx, "ai: could not read what the month leaves the AI watch", "error", err)
			return false
		}
		ok = a.Why == ""
	}
	if !ok && r.Kind == runConfirm {
		reason := stopBudget
		if st.holds() {
			reason = st.Code
		}
		s.endWaiting(ctx, r, runDropped, reason)
	}
	return ok
}

// endWaiting ends a run that still waits, without running it.
func (s *Service) endWaiting(ctx context.Context, r logRun, state, reason string) {
	err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET state = ?, reason = ?, finished_at = ? WHERE id = ? AND state = 'waiting'`,
			state, reason, FormatTS(s.cfg.Clock()), r.ID)
		return err
	})
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: could not end a waiting run", "error", err)
	}
}

// logPass decides whether a look and a learn run are due, has a model tested that was not, hands on what is still owed and keeps since
// when the watch does not look.
func (s *Service) logPass(ctx context.Context) error {
	if s.degraded != "" {
		return nil
	}
	if err := s.settleLogs(ctx); err != nil {
		return err
	}
	st, err := s.logStopped(ctx, JobLogDigest)
	if err != nil {
		return err
	}
	if err := s.noteStop(ctx, st); err != nil {
		return err
	}
	if err := s.queueTests(ctx); err != nil {
		return err
	}
	s.wakeLogs()
	if st.holds() {
		return nil
	}
	return errors.Join(s.queueLook(ctx), s.queueLearn(ctx))
}

// queueLook queues a look when one is due.
func (s *Service) queueLook(ctx context.Context) error {
	var queued bool
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_log_run WHERE kind = 'watch' AND state IN ('waiting', 'running'))`).Scan(&queued); err != nil {
		return fmt.Errorf("ai: read the looks that wait: %w", err)
	}
	if queued {
		return nil
	}
	a, err := s.logAllowance(ctx, runWatch, false)
	if err != nil || a.Why != "" {
		return err
	}
	now := s.cfg.Clock()
	last, had, err := s.lastRun(ctx, runWatch, "")
	if err != nil || had && ago(now, ranAt(last)) < lookSpacing {
		return err
	}
	news, _, err := s.cfg.Logs.News(ctx, 1)
	if err != nil {
		return fmt.Errorf("ai: read what is new in the logs: %w", err)
	}
	if len(news) > 0 {
		if ago(now, news[0].At) < newsSettle {
			return nil
		}
	} else {
		if h := now.In(s.loc).Hour(); h < quietFrom || h >= quietUntil || had && ago(now, ranAt(last)) < diaryAfter {
			return nil
		}
		diary, err := s.cfg.Logs.Activity(ctx, LogWho{}, now.Add(-24*time.Hour), now, 1)
		if err != nil || len(diary) == 0 {
			return err //nolint:wrapcheck // nil, or the logs' own error for the job's record
		}
	}
	if _, err := s.queueLogRun(ctx, logRun{Kind: runWatch}); err != nil {
		return err
	}
	s.wakeLogs()
	return nil
}

// queueTests asks for the test of the models of the watch and the check, the fallbacks too, that have no result yet: of a job that
// runs or waits only for its test, so nothing is spent on one that is switched off or has no log to read.
func (s *Service) queueTests(ctx context.Context) error {
	for _, job := range []Job{JobLogDigest, JobLogInvestigate} {
		st, err := s.logStopped(ctx, job)
		if err != nil {
			return err
		}
		if st.holds() && st.Code != stopUntested && st.Code != stopNotGoodEnough && st.Code != stopTooSlow && st.Code != stopReadsLess {
			continue
		}
		cands, _ := s.router.Candidates(job)
		for _, p := range cands {
			if err := s.ensureModelTest(ctx, p.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// lastRun is the newest run of a kind, of one subject or of any (""), by the order the rows were written: the clock may have been set
// back between them.
func (s *Service) lastRun(ctx context.Context, kind, subject string) (logRun, bool, error) {
	return getLogRun(ctx, s.cfg.DB.Reader(), `kind = ? AND (? = '' OR subject = ?) ORDER BY rowid DESC LIMIT 1`, kind, subject, subject)
}

// ranAt is when a run ran: when it ended or was last tried; when it was queued only for one that neither did. A look that waited for
// days is a look of the day it ran.
func ranAt(r logRun) time.Time {
	if r.Finished.IsZero() {
		return r.Created
	}
	return r.Finished
}

// runsSince are the runs of a kind that ran, or were queued and have not yet, since a time, in the order they were written.
func (s *Service) runsSince(ctx context.Context, kind string, since time.Time) ([]logRun, error) {
	from := ""
	if !since.IsZero() {
		from = FormatTS(since)
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE kind = ? AND coalesce(finished_at, created_at) >= ? ORDER BY rowid`, kind, from)
	if err != nil {
		return nil, fmt.Errorf("ai: read the runs of the logs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []logRun
	for rows.Next() {
		r, err := scanLogRun(rows)
		if err != nil {
			return nil, fmt.Errorf("ai: read the runs of the logs: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ai: read the runs of the logs: %w", err)
	}
	return out, nil
}

// owed are the finished runs of a kind that still have something to hand on, however old: what was found is never left because it
// waited.
func (s *Service) owed(ctx context.Context, kind string) ([]logRun, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE kind = ? AND state = 'done' AND json_extract(result, '$.todo') <> '' ORDER BY rowid`, kind)
	if err != nil {
		return nil, fmt.Errorf("ai: read what the runs of the logs still owe: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []logRun
	for rows.Next() {
		r, err := scanLogRun(rows)
		if err != nil {
			return nil, fmt.Errorf("ai: read what the runs of the logs still owe: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ai: read what the runs of the logs still owe: %w", err)
	}
	return out, nil
}

// kept reads what a run stored.
func kept[T any](r logRun) T {
	var v T
	_ = json.Unmarshal(r.Result, &v) // a row an older or newer build wrote reads as far as it fits
	return v
}

// finishWith ends a run in the transaction of its activity row, with what it keeps and which model answered.
func (s *Service) finishWith(ctx context.Context, tx *sql.Tx, r logRun, result any, jr JobResult) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("ai: encode a run of the logs: %w", err)
	}
	r.State, r.Reason, r.Result, r.Profile, r.Model, r.Tokens = runDone, "", raw, jr.ProfileID, jr.Model, jr.Charged
	return s.finishLogRun(ctx, tx, r)
}

func (s *Service) saveResult(ctx context.Context, id string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("ai: encode a run of the logs: %w", err)
	}
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped below, or the store's own error
		if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET result = ? WHERE id = ?`, string(raw), id); err != nil {
			return fmt.Errorf("ai: save a run of the logs: %w", err)
		}
		return nil
	})
}

// settleLogs does what is still owed for the findings of looks and checks: queues a second look, decides one that did not come in
// time, and hands findings to the rules of the logs, and the labels of learn runs to the logs. All of it is read from the rows, so a restart loses none of it.
func (s *Service) settleLogs(ctx context.Context) error {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	looks, err := s.owed(ctx, runWatch)
	if err != nil {
		return err
	}
	for _, r := range looks {
		res := kept[lookResult](r)
		if res.Todo == todoConfirm {
			level, err := s.secondLook(ctx, r)
			if err != nil {
				return err
			}
			if level == "" {
				continue
			}
			res.Level, res.Todo = level, todoTell
			if err := s.saveResult(ctx, r.ID, res); err != nil {
				return err
			}
		}
		if err := s.handOn(ctx, r.ID, res); err != nil {
			return err
		}
	}
	return errors.Join(s.handMore(ctx), s.handLearnt(ctx))
}

// secondLook is the level of a look's finding for now as its second look decides it; "" while that is still to come.
func (s *Service) secondLook(ctx context.Context, look logRun) (string, error) {
	c, had, err := s.lastRun(ctx, runConfirm, look.ID)
	if err != nil {
		return "", err
	}
	late := ago(s.cfg.Clock(), look.Finished) >= confirmWait
	switch {
	case !had && !late:
		if _, err := s.queueLogRun(ctx, logRun{Kind: runConfirm, Subject: look.ID, Urgent: true}); err != nil {
			return "", err
		}
		s.wakeLogs()
		return "", nil
	case had && c.State == runDone:
		return confirmedLevel(kept[checkResult](c)), nil
	case had && c.State == runRunning:
		return "", nil
	case had && c.State == runWaiting:
		if !late {
			return "", nil
		}
		s.endWaiting(ctx, c, runDropped, causeTimeout)
	}
	return "high", nil
}

// handOn hands a look's finding to the rules of the logs, which read from its lines whom it is about and what was done about the same
// before. Logs that cannot take it now are asked again by the next pass.
func (s *Service) handOn(ctx context.Context, run string, res lookResult) error {
	if s.cfg.Logs == nil || s.logsModuleOff() || res.Todo != todoTell { // owed until the module is on again
		return nil
	}
	told, err := s.cfg.Logs.Notice(ctx, LogFinding{Run: run, What: res.What, Level: res.Level, Refs: refIDs(res.Lines)})
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: the logs could not take a finding; it is handed to them again", "error", err)
		return nil
	}
	res.Todo, res.Outcome, res.Story, res.Who = "", told.Outcome, told.Story, told.Who
	return s.saveResult(ctx, run, res)
}

func (s *Service) logsModuleOff() bool { return s.cfg.Modules != nil && !s.cfg.Modules.Enabled("logs") }

// lookInput reads what a look is given.
func (s *Service) lookInput(ctx context.Context) (watchInput, []string, error) {
	box, now := s.cfg.Logs, s.cfg.Clock()
	in := watchInput{now: now}
	fail := func(err error) (watchInput, []string, error) {
		return watchInput{}, nil, fmt.Errorf("ai: read the logs for a look: %w", err)
	}
	items, waiting, err := box.News(ctx, newsRead)
	if err != nil {
		return fail(err)
	}
	in.news, in.waiting = orderNews(items), waiting
	var who LogWho
	var sources []string
	var moments []LogMoment
	for i, n := range in.news {
		if !slices.Contains(sources, n.Source) {
			sources = append(sources, n.Source)
		}
		if i < momentsMost {
			moments = append(moments, LogMoment{SourceID: n.SourceID, Who: n.Who, At: n.At})
		}
		who = who.with(n.Who)
	}
	devices, err := s.devicesHere(ctx)
	if err != nil {
		return fail(err)
	}
	who = devices.outsiders(who)
	if len(moments) > 0 {
		p, err := box.Around(ctx, moments[:1], dueLines)
		if err != nil {
			return fail(err)
		}
		in.due = p.Lines
	}
	if len(moments) > 1 {
		p, err := box.Around(ctx, moments[1:], otherLines)
		if err != nil {
			return fail(err)
		}
		in.around = p.Lines
	}
	if len(who.Addresses)+len(who.Accounts) > 0 {
		p, err := box.About(ctx, who, now.Add(-24*time.Hour), now, aboutMost)
		if err != nil {
			return fail(err)
		}
		in.about = p.Lines
	}
	if in.diary, err = box.Activity(ctx, LogWho{}, now.Add(-24*time.Hour), now, diaryRows); err != nil {
		return fail(err)
	}
	if in.stories, err = box.Stories(ctx, now.Add(-earlierFor), storyRows); err != nil {
		return fail(err)
	}
	if in.others, err = box.Others(ctx, now.Add(-earlierFor), storyRows); err != nil {
		return fail(err)
	}
	if in.earlier, err = s.earlierFacts(ctx); err != nil {
		return fail(err)
	}
	in.devices = s.masked(ctx, devices.named(who, sources))
	return in, sources, nil
}

// with adds the addresses and accounts of o that are not there yet, up to whoMost of each.
func (w LogWho) with(o LogWho) LogWho {
	for _, a := range o.Addresses {
		if len(w.Addresses) < whoMost && !slices.Contains(w.Addresses, a) {
			w.Addresses = append(w.Addresses, a)
		}
	}
	for _, a := range o.Accounts {
		if len(w.Accounts) < whoMost && !slices.Contains(w.Accounts, a) {
			w.Accounts = append(w.Accounts, a)
		}
	}
	return w
}

// noticedPhrase are the words of what the AI may say it noticed.
var noticedPhrase = map[string]string{NoticedBreakIn: "a break-in", NoticedTakeover: "an account taken over", NoticedDataLeaving: "data leaving the network",
	NoticedMalware: "malware", NoticedLoggingOff: "logging being switched off", NoticedChange: "a change nobody confirmed", NoticedPolicy: "something against a rule",
	NoticedFault: "a fault", NoticedNothing: "nothing"}

var outcomeFact = map[string]string{NoticeTold: "it is part of an incident", NoticeKnown: "it was already known", NoticeResolved: "a person had resolved the same",
	NoticeExpected: "a person had said it is expected", NoticeLimit: "no incident was opened for it", NoticeNoLine: "no incident was opened for it"}

// earlierFacts are what the looks of the last three days raised, as facts the box writes: when, which kind, about whom and what came
// of it, with the first lines it rested on while they are kept. Never a sentence of the model, so nothing it was talked into saying
// comes back to it.
func (s *Service) earlierFacts(ctx context.Context) ([]earlierLook, error) {
	runs, err := s.runsSince(ctx, runWatch, s.cfg.Clock().Add(-earlierFor))
	if err != nil {
		return nil, err
	}
	when := newLogSeen(JobLogDigest, s.loc, s.cfg.Clock) // the times as the pack writes them
	var out []earlierLook
	var refs []string
	var of [][]string // the refs of each
	for _, r := range slices.Backward(runs) {
		res := kept[lookResult](r)
		if r.State != runDone || res.Call == "" || res.Call == "no" {
			continue
		}
		fact := when.minute(r.Finished) + ": a look raised " + noticedPhrase[res.What]
		if res.Who != "" {
			fact += " about " + res.Who
		}
		if o := outcomeFact[res.Outcome]; o != "" {
			fact += "; " + o
		}
		mine := refIDs(res.Lines[:min(len(res.Lines), earlierLines)])
		if len(refs)+len(mine) > earlierRefs {
			mine = nil
		}
		refs, of = append(refs, mine...), append(of, mine)
		out = append(out, earlierLook{fact: fact})
	}
	if len(refs) == 0 {
		return out, nil
	}
	p, err := s.cfg.Logs.Stored(ctx, refs)
	if err != nil {
		return nil, fmt.Errorf("ai: read the lines of earlier looks: %w", err)
	}
	for i := range out {
		for _, l := range p.Lines {
			if slices.Contains(of[i], l.Ref) {
				out[i].lines = append(out[i].lines, l)
			}
		}
	}
	return out, nil
}

// earlierRefs is how many lines of earlier looks are read for a pack: more would not fit it.
const earlierRefs = 40

// devicesHere is what the box knows of the devices here, for a pack: which addresses are its own infrastructure, and which devices
// have a flaw that attackers use.
type devicesHere struct {
	assets  []AssetRow
	flaws   map[string][]string // by asset id
	infra   map[netip.Addr]bool
	ordered []string // asset ids with a flaw, in the order found
}

func (s *Service) devicesHere(ctx context.Context) (devicesHere, error) {
	d := devicesHere{flaws: map[string][]string{}, infra: map[netip.Addr]bool{}}
	if s.cfg.BoxAddrs != nil {
		addrs, _ := s.cfg.BoxAddrs()
		for _, a := range addrs {
			d.infra[a.Unmap()] = true
		}
	}
	if s.cfg.Data == nil {
		return d, nil
	}
	var err error
	if d.assets, err = s.cfg.Data.Assets(ctx); err != nil {
		return d, fmt.Errorf("ai: read the devices: %w", err)
	}
	for _, a := range d.assets {
		switch a.Kind { // they carry everybody's traffic: their lines say nothing about the one asked for
		case "firewall", "router", "switch", "gateway":
			if ip, err := netip.ParseAddr(a.IP); err == nil {
				d.infra[ip.Unmap()] = true
			}
		}
	}
	findings, err := s.cfg.Data.Findings(ctx)
	if err != nil {
		return d, fmt.Errorf("ai: read the findings: %w", err)
	}
	for _, f := range findings {
		if (f.Status == "confirmed" || f.Status == "suspected") && (f.Urgency == "under_attack" || f.Urgency == "exploited") {
			if d.flaws[f.AssetID] == nil {
				d.ordered = append(d.ordered, f.AssetID)
			}
			if len(d.flaws[f.AssetID]) < 3 {
				d.flaws[f.AssetID] = append(d.flaws[f.AssetID], f.CVE)
			}
		}
	}
	return d, nil
}

// outsiders is who without the box and the infrastructure.
func (d devicesHere) outsiders(w LogWho) LogWho {
	w.Addresses = slices.DeleteFunc(slices.Clone(w.Addresses), func(a netip.Addr) bool { return d.infra[a.Unmap()] })
	return w
}

func (d devicesHere) row(a AssetRow) string {
	out := a.Name + " at " + a.IP + " (" + strings.Join(strings.Fields(a.Kind+" "+a.Vendor+" "+a.Model+" "+a.OS), " ") + ")"
	if f := d.flaws[a.ID]; len(f) > 0 {
		out += ", with a flaw attackers use: " + strings.Join(f, ", ")
	}
	return out
}

// named are the devices at the addresses of who or with the name of a source.
func (d devicesHere) named(who LogWho, sources []string) []string {
	var out []string
	for _, a := range d.assets {
		ip, err := netip.ParseAddr(a.IP)
		if err == nil && slices.Contains(who.Addresses, ip.Unmap()) || slices.ContainsFunc(sources, func(n string) bool { return strings.EqualFold(n, a.Name) }) {
			out = append(out, d.row(a))
		}
	}
	return out
}

// attacked are the devices with a flaw that attackers use.
func (d devicesHere) attacked() []string {
	var out []string
	for _, id := range d.ordered {
		if i := slices.IndexFunc(d.assets, func(a AssetRow) bool { return a.ID == id }); i >= 0 {
			out = append(out, d.row(d.assets[i]))
		}
	}
	return out
}

// masked passes rows of the box's own records through the personal-data hook one by one, so they can go in a block of log lines: a
// row it stops is left out, never the run.
func (s *Service) masked(ctx context.Context, rows []string) []string {
	ctx, cancel := context.WithTimeout(ctx, s.hookTimeout())
	defer cancel()
	hooks := s.harness.Load().runner
	var out []string
	for _, row := range rows {
		r, err := hooks.RunPersonalData(ctx, cleanText(row))
		if err == nil && r.Outcome != OutcomeBlocked && r.Outcome != OutcomeHeld {
			out = append(out, r.Text)
		}
	}
	return out
}

// logSession is the tool session of a run over the logs: the lines it numbers, in its pack and in its lookups, are one list.
func (s *Service) logSession(ctx context.Context, job Job) (*toolSession, *logSeen) {
	seen := newLogSeen(job, s.loc, s.cfg.Clock)
	ts := s.newToolSession(ctx, job)
	ts.addLogTools(s.cfg.Logs, seen)
	return ts, seen
}

func actorOf(r logRun) string {
	if r.AskedBy != "" {
		return r.AskedBy
	}
	return "system"
}

const noToolsUnchecked = "Whatever was not sent to it: this model takes no tools, so it could not look further."

// runLook is one look at what is new.
func (s *Service) runLook(ctx context.Context, r logRun) error {
	ts, seen := s.logSession(ctx, JobLogDigest)
	in, sources, err := s.lookInput(ctx)
	if err != nil {
		return err
	}
	in.asked = r.AskedBy != ""
	text, news := watchPack(seen, in)
	var res lookResult
	_, err = s.RunJob(ctx, JobSpec{Job: JobLogDigest, Actor: actorOf(r), LogRun: true, tools: ts, Task: logWatchTask,
		Question: logWatchQuestion, Data: []DataBlock{Untrusted(SourceLogLines, "what is new in the logs", text)},
		Answer: logWatchAnswer, MaxTokens: logWatchMaxTokens, Summary: "Looked at what is new in the logs",
		Check: func(text string) error { _, err := parseWatchAnswer(text); return err },
		Store: func(ctx context.Context, tx *sql.Tx, jr JobResult) error {
			a, err := parseWatchAnswer(jr.Text)
			if err != nil {
				return err
			}
			res = judgeWatch(a, seen)
			res.News, res.Read, res.Sources = news, len(news), sources
			if jr.NoTools {
				res.NotChecked = append(res.NotChecked, noToolsUnchecked)
			}
			return s.finishWith(ctx, tx, r, res, jr)
		}})
	if err != nil {
		return err
	}
	return s.readNews(ctx, r, res)
}

// readNews marks what a finished look had in its pack. A look that raised something on lines that could not be checked leaves its
// news waiting once more; the next one that does so does not.
func (s *Service) readNews(ctx context.Context, r logRun, res lookResult) error {
	if len(res.News) == 0 {
		return nil
	}
	if res.Unchecked {
		before, had, err := getLogRun(ctx, s.cfg.DB.Reader(), `kind = 'watch' AND state = 'done' AND id <> ? ORDER BY rowid DESC LIMIT 1`, r.ID)
		if err != nil {
			return err
		}
		if !had || !kept[lookResult](before).Unchecked {
			return nil
		}
	}
	wctx, cancel := context.WithTimeout(store.Detach(ctx), writeTimeout)
	defer cancel()
	if err := s.cfg.Logs.NewsRead(wctx, res.News, r.ID); err != nil { // the news waits and is looked at again: told before is said once
		s.cfg.Log.WarnContext(ctx, "ai: could not mark the news of a look as read", "error", err)
	}
	return nil
}
