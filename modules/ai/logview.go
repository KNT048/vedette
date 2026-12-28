package ai

// What the API says of the AI watch and check (LogWatch and LogCheck of contract.ts), and what a person asks of them. Every sentence
// that is not marked as the model's is written here.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/knt048/vedette/core/apierr"
)

type logStoppedView struct {
	Code  string  `json:"code"`
	Since *string `json:"since"`
	Text  string  `json:"text"`
}

type logRefView struct {
	Ref    string `json:"ref"`
	At     string `json:"at"`
	Source string `json:"source"`
}

func refViews(in []logRef) []logRefView {
	out := make([]logRefView, len(in))
	for i, r := range in {
		out[i] = logRefView{Ref: r.Ref, At: r.At, Source: r.Source}
	}
	return out
}

type logNoteView struct {
	ID              string       `json:"id"`
	At              string       `json:"at"`
	State           string       `json:"state"`
	By              *string      `json:"by"`
	Read            int          `json:"read"`
	Sources         []string     `json:"sources"`
	Call            *string      `json:"call"`
	What            *string      `json:"what"`
	Says            string       `json:"says"`
	Innocent        string       `json:"innocent"`
	NotChecked      []string     `json:"not_checked"`
	Lines           []logRefView `json:"lines"`
	Who             *string      `json:"who"`
	Outcome         *string      `json:"outcome"`
	OutcomeText     string       `json:"outcome_text"`
	Story           *string      `json:"story"`
	TriedToInstruct bool         `json:"tried_to_instruct"`
	Withheld        int          `json:"withheld"`
	Reason          string       `json:"reason"`
	Model           string       `json:"model"`
	Tokens          int          `json:"tokens"`
}

type lastLookView struct {
	At     string `json:"at"`
	Read   int    `json:"read"`
	Called bool   `json:"called"`
}

// logRetryView is a look that got no answer and waits for another try.
type logRetryView struct {
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// LogWatchView is the answer of GET /ai/logs/watch.
type LogWatchView struct {
	On           bool            `json:"on"`
	Stopped      *logStoppedView `json:"stopped"`
	Busy         bool            `json:"busy"`
	Retry        *logRetryView   `json:"retry"`
	HeldBack     int             `json:"held_back"`
	Last         *lastLookView   `json:"last"`
	Waiting      int             `json:"waiting"`
	NextAt       *string         `json:"next_at"`
	LooksToday   int             `json:"looks_today"`
	LooksADay    int             `json:"looks_a_day"`
	TokensAMonth int             `json:"tokens_a_month"`
	Model        *string         `json:"model"`
	Notes        []logNoteView   `json:"notes"`
	Total        int             `json:"total"`
}

type logPointView struct {
	Text  string       `json:"text"`
	Lines []logRefView `json:"lines"`
}

type logResultView struct {
	At           string         `json:"at"`
	Verdict      *string        `json:"verdict"`
	FoundNothing bool           `json:"found_nothing"`
	Text         string         `json:"text"`
	Points       []logPointView `json:"points"`
	NotChecked   []string       `json:"not_checked"`
	After        int            `json:"after"`
	Model        string         `json:"model"`
	Tokens       int            `json:"tokens"`
}

type logNoticedView struct {
	Key   string       `json:"key"`
	Says  string       `json:"says"`
	Lines []logRefView `json:"lines"`
	At    string       `json:"at"`
}

// LogCheckView is the answer of GET /ai/logs/checks/{story}.
type LogCheckView struct {
	State   string           `json:"state"`
	Stopped *logStoppedView  `json:"stopped"`
	DueAt   *string          `json:"due_at"`
	Result  *logResultView   `json:"result"`
	Reason  string           `json:"reason"`
	Noticed []logNoticedView `json:"noticed"`
}

func orNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Service) stoppedView(ctx context.Context, job Job) (*logStoppedView, *logStop, error) {
	st, err := s.logStopped(ctx, job)
	if err != nil || st == nil {
		return nil, nil, err
	}
	noted, err := s.stopNoted(ctx)
	if err != nil {
		return nil, nil, err
	}
	v := &logStoppedView{Code: st.Code, Text: st.Text}
	if noted.Code == st.Code {
		v.Since = orNull(noted.Since)
	}
	return v, st, nil
}

// noteText says what came of a finished look, in a sentence of the box.
func noteText(res lookResult) string {
	switch {
	case res.Call == "":
		return ""
	case res.Call == "no":
		return "It called nobody. That does not prove that nothing happened."
	case !noticedIncident(res.What):
		return "A note only: this kind of thing never becomes an incident. Look at it if it matters to you."
	case res.Unchecked:
		return "The AI raised this, but its lines could not be checked."
	case res.Todo == todoConfirm:
		return "It is looked at a second time before anybody is told."
	case res.Todo == todoTell:
		return "It is not told yet: the logs could not take it. Vedette tries again."
	}
	switch res.Outcome {
	case NoticeTold:
		if res.Call == "now" && res.Level == "medium" {
			return "Part of an incident. A second look could not tell whether it is an attack, so it stands as medium."
		}
		return "Part of an incident."
	case NoticeKnown:
		return "Nothing new was told: the same was noticed in the last three days, or its incident is still open."
	case NoticeResolved:
		return "Nothing new was told: a person resolved the same in the last 7 days."
	case NoticeExpected:
		return "Nothing new was told: a person said this is expected."
	case NoticeLimit:
		return "Nothing new was told: enough incidents were opened on what the AI noticed today. Look at this note yourself."
	case NoticeNoLine:
		return "Nothing was told: the lines it rests on are not kept any more. Look at the logs."
	}
	return ""
}

func noteView(r logRun) logNoteView {
	res := kept[lookResult](r)
	at := r.Finished
	if at.IsZero() {
		at = r.Created
	}
	v := logNoteView{ID: r.ID, At: FormatTS(at), State: r.State, By: orNull(r.AskedBy), Read: res.Read, Sources: res.Sources, Call: orNull(res.Call),
		What: orNull(res.What), Says: res.Says, Innocent: res.Innocent, NotChecked: res.NotChecked, Lines: refViews(res.Lines), Who: orNull(res.Who),
		Outcome: orNull(res.Outcome), OutcomeText: noteText(res), Story: orNull(res.Story), TriedToInstruct: res.Instruct, Withheld: res.Withheld,
		Model: r.Model, Tokens: r.Tokens}
	if r.State == runFailed {
		v.Reason = runReasonText(r.Reason, JobLogDigest)
	}
	return v
}

// notePages is how many notes a page holds when the request does not say.
const notePage = 20

// LogWatch is GET /ai/logs/watch.
func (s *Service) LogWatch(ctx context.Context, offset, limit int) (LogWatchView, error) {
	var v LogWatchView
	if limit <= 0 {
		limit = notePage
	}
	stopped, st, err := s.stoppedView(ctx, JobLogDigest)
	if err != nil {
		return v, err
	}
	v.On, v.Stopped = !s.snap.Load().cfg.LogsAIOff, stopped
	q := s.cfg.DB.Reader()
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_log_run WHERE kind = 'watch' AND `+runsNow+`),
		(SELECT count(*) FROM ai_log_run WHERE kind = 'watch' AND state IN ('done', 'failed'))`).Scan(&v.Busy, &v.Total); err != nil {
		return v, fmt.Errorf("ai: count the looks: %w", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT `+logRunCols+` FROM ai_log_run WHERE kind = 'watch' AND state IN ('done', 'failed') ORDER BY rowid DESC LIMIT ? OFFSET ?`, limit, max(offset, 0))
	if err != nil {
		return v, fmt.Errorf("ai: read the looks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		r, err := scanLogRun(rows)
		if err != nil {
			return v, fmt.Errorf("ai: read the looks: %w", err)
		}
		v.Notes = append(v.Notes, noteView(r))
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return v, fmt.Errorf("ai: read the looks: %w", err)
	}
	waits, has, err := getLogRun(ctx, q, `kind = 'watch' AND state = 'waiting' AND `+triedInVain+` ORDER BY rowid DESC LIMIT 1`)
	if err != nil {
		return v, err
	}
	if has {
		v.Retry = &logRetryView{Reason: retryReasonText(waits.Reason), At: FormatTS(waits.DueAt)}
	}
	if v.HeldBack, err = s.heldBack(ctx); err != nil {
		return v, err
	}
	done, had, err := getLogRun(ctx, q, `kind = 'watch' AND state = 'done' ORDER BY rowid DESC LIMIT 1`)
	if err != nil {
		return v, err
	}
	if had {
		res := kept[lookResult](done)
		v.Last = &lastLookView{At: FormatTS(done.Finished), Read: res.Read, Called: res.Call == "now" || res.Call == "today"}
	}
	if cands, _ := s.router.Candidates(JobLogDigest); len(cands) > 0 {
		v.Model = &cands[0].Model
	}
	a, err := s.logAllowance(ctx, runWatch, false)
	if err != nil {
		return v, err
	}
	v.LooksToday, v.LooksADay, v.TokensAMonth = a.LooksToday, a.LooksADay, a.TokensAMonth
	if s.cfg.Logs == nil || st != nil && st.Code == stopLogsOff {
		return v, nil
	}
	news, waiting, err := s.cfg.Logs.News(ctx, 1)
	if err != nil {
		return v, fmt.Errorf("ai: read what is new in the logs: %w", err)
	}
	v.Waiting = waiting
	var next time.Time
	switch {
	case st.holds() || v.Retry != nil: // the look that waits says when it is tried
	case a.Why != "":
		next = a.Next
	case len(news) > 0:
		next = news[0].At.Add(newsSettle)
		if last, had, err := s.lastRun(ctx, runWatch, ""); err != nil {
			return v, err
		} else if had && ranAt(last).Add(lookSpacing).After(next) {
			next = ranAt(last).Add(lookSpacing)
		}
		if now := s.cfg.Clock(); next.Before(now) {
			next = now
		}
	}
	if !next.IsZero() {
		v.NextAt = orNull(FormatTS(next))
	}
	return v, nil
}

// refusePerson is why a person cannot start a run now: what holds every run, the month used up, or too many asked in the last hour.
func (s *Service) refusePerson(ctx context.Context, kind string) error {
	st, err := s.logStopped(ctx, jobOfRun(kind))
	if err != nil {
		return err
	}
	stopped := func(code, text string) error {
		return apierr.New(http.StatusConflict, "log_ai_stopped", text).With("why", code)
	}
	if st.holds() {
		return stopped(st.Code, st.Text)
	}
	a, err := s.logAllowance(ctx, kind, true)
	if err != nil {
		return err
	}
	switch a.Why {
	case whyBudget:
		return stopped(stopBudget, capitalize(s.budgetStop()))
	case whyAsked:
		wait := max(int(math.Ceil(a.Next.Sub(s.cfg.Clock()).Seconds())), 1)
		return apierr.New(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("People may start %d looks and checks an hour. Try again later.", personRunsAnHour)).With("retry_after", wait)
	}
	return nil
}

func errBusy() error {
	return apierr.New(http.StatusConflict, "busy", "It is running already. Its result shows here when it is done.")
}

// A run a person asked for is running from the press to its first try; one that got no answer only waits, and may be pressed again.
// triedInVain is a waiting run that says why it waits.
const (
	runsNow     = `(state = 'running' OR state = 'waiting' AND asked_by <> '' AND tries = 0 AND reason IN ('', 'restart'))`
	triedInVain = `(tries > 0 OR asked_by <> '' AND reason = 'not_sent')`
)

// heldBack is how many serious findings of today opened no incident, because enough were opened.
func (s *Service) heldBack(ctx context.Context) (int, error) {
	y, m, d := s.cfg.Clock().In(s.loc).Date()
	var n int
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM ai_log_run WHERE kind = 'watch' AND state = 'done' AND finished_at >= ?
		AND json_extract(result, '$.outcome') = ? AND json_extract(result, '$.level') = 'high'`,
		FormatTS(time.Date(y, m, d, 0, 0, 0, 0, s.loc).UTC()), NoticeLimit).Scan(&n); err != nil {
		return 0, fmt.Errorf("ai: count what opened no incident: %w", err)
	}
	return n, nil
}

// busy says a run of this kind and subject runs, or is about to because a person asked for it.
func (s *Service) busy(ctx context.Context, kind, subject string) (bool, error) {
	var yes bool
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_log_run WHERE kind = ? AND subject = ? AND `+runsNow+`)`,
		kind, subject).Scan(&yes); err != nil {
		return false, fmt.Errorf("ai: read the runs of the logs: %w", err)
	}
	return yes, nil
}

// ask queues a run a person asked for.
func (s *Service) ask(ctx context.Context, who string, r logRun) error {
	if yes, err := s.busy(ctx, r.Kind, r.Subject); err != nil || yes {
		if err != nil {
			return err
		}
		return errBusy()
	}
	if err := s.refusePerson(ctx, r.Kind); err != nil {
		return err
	}
	r.AskedBy = who
	if _, err := s.queueLogRun(ctx, r); err != nil {
		return err
	}
	s.wakeLogs()
	return nil
}

// LookNow is POST /ai/logs/watch: a look at the last 24 hours, now.
func (s *Service) LookNow(ctx context.Context, who string) (LogWatchView, error) {
	if err := s.ask(ctx, who, logRun{Kind: runWatch}); err != nil {
		return LogWatchView{}, err
	}
	return s.LogWatch(ctx, 0, 0)
}

// CheckNow is POST /ai/logs/checks/{story}.
func (s *Service) CheckNow(ctx context.Context, who, story string) (LogCheckView, error) {
	if err := s.refusePerson(ctx, runCheck); err != nil { // logs that are off are said before a story is looked for in them
		return LogCheckView{}, err
	}
	v, found, err := s.cfg.Logs.Story(ctx, story)
	if err != nil {
		return LogCheckView{}, fmt.Errorf("ai: read the story to check: %w", err)
	}
	if !found {
		return LogCheckView{}, apierr.New(http.StatusNotFound, "not_found", "The logs no longer hold what this incident was made from, so it cannot be checked.")
	}
	if err := s.ask(ctx, who, logRun{Kind: runCheck, Subject: story, StoryRev: v.Rev, Steps: len(v.Steps) + v.MoreSteps, Urgent: v.Level == "critical"}); err != nil {
		return LogCheckView{}, err
	}
	return s.LogCheck(ctx, story)
}

// LogCheck is GET /ai/logs/checks/{story}: the state of its newest check, the result of the newest that finished, and what the watch
// noticed at its steps.
func (s *Service) LogCheck(ctx context.Context, story string) (LogCheckView, error) {
	v := LogCheckView{State: "none"}
	stopped, st, err := s.stoppedView(ctx, JobLogInvestigate)
	if err != nil {
		return v, err
	}
	v.Stopped = stopped
	q := s.cfg.DB.Reader()
	newest, had, err := getLogRun(ctx, q, `kind = 'check' AND subject = ? AND state <> 'dropped' ORDER BY rowid DESC LIMIT 1`, story)
	if err != nil {
		return v, err
	}
	if had {
		v.State = newest.State
		switch newest.State {
		case runWaiting:
			v.DueAt = orNull(FormatTS(newest.DueAt))
			if newest.Tries > 0 || newest.AskedBy != "" && newest.Reason == causeNotSent {
				v.Reason = retryReasonText(newest.Reason)
			}
		case runFailed:
			v.Reason = runReasonText(newest.Reason, JobLogInvestigate)
		}
	}
	var held LogStory
	if s.cfg.Logs != nil && (st == nil || st.Code != stopLogsOff) {
		if held, _, err = s.cfg.Logs.Story(ctx, story); err != nil {
			return v, fmt.Errorf("ai: read the story of a check: %w", err)
		}
	}
	done, had, err := getLogRun(ctx, q, `kind = 'check' AND subject = ? AND state = 'done' ORDER BY rowid DESC LIMIT 1`, story)
	if err != nil {
		return v, err
	}
	if had {
		res := kept[checkResult](done)
		points := make([]logPointView, len(res.Points))
		for i, p := range res.Points {
			points[i] = logPointView{Text: p.Text, Lines: refViews(p.Lines)}
		}
		after := 0
		if held.ID != "" {
			after = max(len(held.Steps)+held.MoreSteps-done.Steps, 0)
		}
		v.Result = &logResultView{At: FormatTS(done.Finished), Verdict: orNull(res.Verdict), FoundNothing: res.FoundNothing, Text: res.Text, Points: points,
			NotChecked: res.NotChecked, After: after, Model: done.Model, Tokens: done.Tokens}
	}
	v.Noticed, err = s.noticedAt(ctx, story, held)
	return v, err
}

// noticedAt is what the watch thought at the steps of a story it noticed itself.
func (s *Service) noticedAt(ctx context.Context, story string, held LogStory) ([]logNoticedView, error) {
	looks, err := s.runsSince(ctx, runWatch, time.Time{})
	if err != nil {
		return nil, err
	}
	var out []logNoticedView
	for _, r := range looks {
		res := kept[lookResult](r)
		if r.State != runDone || res.Story != story || res.Outcome != NoticeTold {
			continue
		}
		n := logNoticedView{Says: res.Says, Lines: refViews(res.Lines), At: FormatTS(r.Finished)}
		ids := refIDs(res.Lines)
		if i := slices.IndexFunc(held.Steps, func(x LogStep) bool { return slices.Contains(ids, x.Ref) }); i >= 0 {
			n.Key = held.Steps[i].Key
		}
		out = append(out, n)
	}
	return out, nil
}

// logsNoticeSetting is ai_setting key `logs_notice`: the page says once, on a box that had a model before the AI could read log
// lines, that it does now.
const logsNoticeSetting = "logs_notice"

type logsNotice struct {
	Open bool `json:"open"`
}

// logsNoticeOpen says to show the notice now: it is still open, and the watch can read log lines (a model still to be tested, a
// pause, a used-up budget or a model that does not answer just now do not count against it). Otherwise the notice stays for later.
func (s *Service) logsNoticeOpen(ctx context.Context) bool {
	var raw string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT value FROM ai_setting WHERE key = ?`, logsNoticeSetting).Scan(&raw)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.cfg.Log.WarnContext(ctx, "ai: could not read whether the notice on log lines is open", "error", err)
		}
		return false
	}
	if raw != `{"open":true}` {
		return false
	}
	st, err := s.logStopped(ctx, JobLogDigest)
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "ai: could not tell whether the logs are watched", "error", err)
		return false
	}
	return st == nil || slices.Contains([]string{stopUntested, stopPaused, stopBudget, stopModelFailing}, st.Code)
}

// CloseLogsNotice is POST /ai/logs/notice: the notice is closed, and with turnOff the AI reads no log line.
func (s *Service) CloseLogsNotice(ctx context.Context, who string, turnOff bool) (ConfigView, error) {
	if turnOff {
		cfg := s.snap.Load().cfg
		cfg.LogsAIOff = true
		if _, err := s.SetConfig(ctx, who, cfg); err != nil {
			return ConfigView{}, err
		}
	}
	now := s.cfg.Clock()
	if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { return upsertSetting(ctx, tx, logsNoticeSetting, logsNotice{}, now, who) }); err != nil {
		return ConfigView{}, fmt.Errorf("ai: close the notice on log lines: %w", err)
	}
	return s.Config(ctx), nil
}
