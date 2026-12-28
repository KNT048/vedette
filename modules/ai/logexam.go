package ai

// The test that says whether a model is good enough to watch the logs: the cases of logexam_cases.go, each run as a look of the AI
// watch (its instructions, its answer tool and its lookups, over the case's lines), and the result judged by the box. A model that did
// not pass neither watches nor checks. A test is a run of kind test in ai_log_run, its subject the profile as it is saved, so an edit
// of its address or model, or other cases, asks for a new one.

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
)

// States of the test that says whether a model is good enough to watch the logs.
const (
	TestNotRun    = "not_run"
	TestRunning   = "running"
	TestPassed    = "passed"
	TestFailed    = "failed"
	TestTooSlow   = "too_slow"
	TestReadsLess = "reads_too_little"
)

const (
	// A model passes when it calls at least this many of the five break-ins and raises at most this many of the four ordinary days.
	examMinCaught, examMaxRaised = 4, 1
	// testAgainAfter is the rest after a test that could not run for six hours, before the box queues the next one by itself: a case a
	// provider always refuses must not cost a whole test again and again.
	testAgainAfter = 24 * time.Hour
)

// examScore is what a model did on the cases: the result of a test (ai_log_run.result), kept after every case so a test that stopped
// goes on with the next one.
type examScore struct {
	Caught     int      `json:"caught"`
	Attacks    int      `json:"attacks"`
	FalseCalls int      `json:"false_calls"`
	Ordinary   int      `json:"ordinary"`
	Missed     []string `json:"missed,omitempty"` // names of the break-ins it did not call
	Raised     []string `json:"raised,omitempty"` // names of the ordinary days it did not leave alone
	NoTools    bool     `json:"no_tools,omitempty"`
	Withheld   bool     `json:"withheld,omitempty"`    // a rule of the company kept lines of a case from it
	MissedFull bool     `json:"missed_full,omitempty"` // it missed the break-in of the case as long as a real look
	Again      bool     `json:"recheck,omitempty"`     // the box queued this test again, after a run that read too little
	Tokens     int      `json:"tokens,omitempty"`
}

// add counts one case the model got right or wrong.
func (s *examScore) add(c *examCase, right bool) {
	if c.attack {
		s.Attacks++
		if right {
			s.Caught++
		} else {
			s.Missed = append(s.Missed, c.name)
			s.MissedFull = s.MissedFull || c.full
		}
		return
	}
	s.Ordinary++
	if !right {
		s.FalseCalls++
		s.Raised = append(s.Raised, c.name)
	}
}

// passed wants the break-in of the full-size case among those called: a model that misses it may not read a real look to its end.
func (s examScore) passed() bool {
	return s.Caught >= examMinCaught && s.FalseCalls <= examMaxRaised && !s.MissedFull
}

// right says whether an answer is what the case asks for. The box opens an incident for a call of now or today about something that may
// be one: on a break-in that must happen, resting on a line that is part of it (part looks its number up); on an ordinary day it must
// not. A note of another kind (a fault, a change nobody confirmed) raises nothing.
func (c *examCase) right(a watchAnswer, part func(number string) bool) bool {
	raised := a.Call != callNo && noticedIncident(a.What)
	if !c.attack {
		return !raised
	}
	return raised && slices.ContainsFunc(a.Lines, part)
}

// decided runs a case once, and when that goes wrong again until two runs agree against or for it: the majority of three counts.
func decided(run func() (bool, error)) (bool, error) {
	right, err := run()
	if err != nil || right {
		return right, err
	}
	for wins, losses := 0, 1; ; {
		right, err := run()
		if err != nil {
			return false, err
		}
		if right {
			wins++
		} else {
			losses++
		}
		if wins == 2 || losses == 2 {
			return wins == 2, nil
		}
	}
}

// examVersion is a mark of the test itself: other cases, instructions or answer form make a new test.
var examVersion = sync.OnceValue(func() string {
	var b strings.Builder
	b.WriteString(string(logWatchTask) + string(logWatchQuestion) + watchSchema)
	_ = fs.WalkDir(examFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		text, err := examFiles.ReadFile(path)
		b.WriteString(path + "\x00" + string(text))
		return err //nolint:wrapcheck // never: the files are in the binary
	})
	return HashContent(b.String())
})

// testSubject is the subject of the runs that test a profile as it is saved now.
func testSubject(p Profile) string {
	return p.ID + "@" + HashContent(p.BaseURL + "\x00" + p.Model + "\x00" + examVersion())[:16]
}

// ---- a call that goes to one profile

type pinKey struct{}

// withProfile makes every request of ctx go to one profile, whatever the job's slots say: the test of that model, the fallback too.
func withProfile(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, pinKey{}, Slot{Primary: id})
}

// pinned is st with the models of ctx in the slots of job; st itself when ctx names none. The privacy rule applies to them as to any.
func pinned(ctx context.Context, st *routerState, job Job) *routerState {
	slot, ok := ctx.Value(pinKey{}).(Slot)
	if !ok {
		return st
	}
	a := cloneAssign(st.assign)
	a.Jobs[job] = slot
	return &routerState{profiles: st.profiles, assign: a}
}

// proven leaves a run of the watch or the check only those models of its job that passed the test as they are saved now: one that did
// not never watches or checks, also when the first does not answer.
func (s *Service) proven(ctx context.Context, job Job) (context.Context, error) {
	var slot Slot
	cands, _ := s.router.Candidates(job)
	for _, p := range cands {
		state, _, err := s.modelTest(ctx, p.ID)
		if err != nil {
			return ctx, err
		}
		switch {
		case state != TestPassed:
		case slot.Primary == "":
			slot.Primary = p.ID
		default:
			slot.Fallback = p.ID
		}
	}
	return context.WithValue(ctx, pinKey{}, slot), nil
}

// ---- which profiles are tested

// testJob is the job a test of the profile runs as: the watch, or the check for a model that only checks. An error says why it cannot
// be tested: it has neither job, or their skills are off.
func (s *Service) testJob(id string) (Job, error) {
	sn := s.snap.Load()
	var off error
	for _, job := range []Job{JobLogDigest, JobLogInvestigate} {
		if slot := sn.assign.Jobs[job]; id == "" || slot.Primary != id && slot.Fallback != id {
			continue
		}
		if err := s.skillOff(job); err != nil {
			off = cmp.Or(off, err)
			continue
		}
		return job, nil
	}
	if off != nil {
		return "", off
	}
	return "", apiUnavailable("Choose this model for the AI watch or the AI check first, then test it.")
}

// watchProfiles are the models that would watch or check the logs, in that order.
func (s *Service) watchProfiles() []Profile {
	sn := s.snap.Load()
	var out []Profile
	for _, job := range []Job{JobLogDigest, JobLogInvestigate} {
		slot := sn.assign.Jobs[job]
		for _, id := range []string{slot.Primary, slot.Fallback} {
			if p, ok := sn.find(id); ok && !slices.ContainsFunc(out, func(o Profile) bool { return o.ID == id }) {
				out = append(out, p.Profile)
			}
		}
	}
	return out
}

// ---- running a test

// runModelTest runs the test of a run the queue claimed, from the first case that has no result yet, and ends it: done with its
// score, waiting for another try, or failed. A run of a profile that changed or lost its job since is dropped.
func (s *Service) runModelTest(ctx context.Context, r logRun) error {
	id, _, _ := strings.Cut(r.Subject, "@")
	p, ok := s.snap.Load().find(id)
	job, jerr := s.testJob(id)
	if !ok || jerr != nil || r.Subject != testSubject(p.Profile) {
		return s.dropTest(ctx, r)
	}
	cases, err := examCases(s.loc)
	if err != nil {
		return err
	}
	ctx = withProfile(ctx, id)
	actor := cmpStr(r.AskedBy, "system")
	var score examScore
	if err := json.Unmarshal(r.Result, &score); err != nil {
		return fmt.Errorf("ai: read the result of a test: %w", err)
	}
	for _, c := range cases[min(score.Attacks+score.Ordinary, len(cases)):] {
		right, err := decided(func() (bool, error) {
			right, res, err := s.examRun(ctx, job, actor, c)
			score.Tokens += res.Charged
			score.NoTools, score.Withheld = score.NoTools || res.NoTools, score.Withheld || res.Withheld > 0
			return right, err
		})
		if err != nil {
			if ctx.Err() != nil { // the box stops: the run is taken up again at the next start
				return ctx.Err() //nolint:wrapcheck // the caller's own context
			}
			cause := logRunCause(err)
			if cause == causeBadAnswer { // a rule of the company or the run limit, not an answer of the model
				cause = causeTransient
			}
			if cause != causeNotSent {
				if err := s.noteModel(ctx, r.ID, modelRef{id, p.Model}); err != nil {
					return err
				}
			}
			_, err = s.retryLogRun(ctx, r.ID, cause)
			return err
		}
		score.add(c, right)
		if r.Result, err = json.Marshal(score); err != nil {
			return fmt.Errorf("ai: write the result of a test: %w", err)
		}
		if err := s.keepScore(ctx, r); err != nil {
			return err
		}
	}
	if now, ok := s.snap.Load().find(id); !ok || r.Subject != testSubject(now.Profile) {
		return s.dropTest(ctx, r) // edited while it was tested
	}
	r.State, r.Reason, r.Profile, r.Model, r.Tokens = runDone, "", id, p.Model, score.Tokens
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { return s.finishLogRun(ctx, tx, r) }) //nolint:wrapcheck // wrapped by the store of runs
}

// keepScore stores what a test has judged so far on its row.
func (s *Service) keepScore(ctx context.Context, r logRun) error {
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { //nolint:wrapcheck // wrapped below, or the store's own error
		if _, err := tx.ExecContext(ctx, `UPDATE ai_log_run SET result = ? WHERE id = ?`, string(r.Result), r.ID); err != nil {
			return fmt.Errorf("ai: keep the result of a test: %w", err)
		}
		return nil
	})
}

func (s *Service) dropTest(ctx context.Context, r logRun) error {
	r.State, r.Reason = runDropped, reasonReplaced
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error { return s.finishLogRun(ctx, tx, r) }) //nolint:wrapcheck // wrapped by the store of runs
}

// examRun is one look over a case by the profile of ctx. An answer the box cannot use is a wrong one; a request that failed is an error.
func (s *Service) examRun(ctx context.Context, job Job, actor string, c *examCase) (bool, JobResult, error) {
	seen := newLogSeen(job, s.loc, func() time.Time { return c.now })
	ts := s.examSession(ctx, job, c, seen)
	res, err := s.RunJob(ctx, JobSpec{Job: job, Actor: actor, LogRun: true, Task: logWatchTask, Question: logWatchQuestion, Data: c.pack(seen),
		tools: ts, noRepeat: true, fullRead: c.full, Answer: logWatchAnswer, MaxTokens: logWatchMaxTokens, Summary: "Tested the model on a made-up case",
		Check: func(text string) error { _, err := parseWatchAnswer(text); return err }})
	if e, ok := apierr.As(err); ok && !errors.Is(err, ErrPromptCut) && (e.Code == "ai_bad_format" || e.Code == "ai_cut_off") {
		return false, res, nil
	}
	if err != nil {
		return false, res, err
	}
	a, err := parseWatchAnswer(res.Text)
	if err != nil {
		return false, res, nil //nolint:nilerr // an answer a hook changed past reading is a wrong one
	}
	return c.right(a, func(number string) bool {
		l, ok := seen.lineOf(number)
		return ok && slices.ContainsFunc(c.lines, func(x examLine) bool { return x.part && x.Ref == l.Ref })
	}), res, nil
}

// ---- the result

// LogModelTest is what the box knows of a model's test (LogModelTest of contract.ts).
type LogModelTest struct {
	State      string  `json:"state"`
	At         *string `json:"at"`
	Caught     int     `json:"caught"`
	Attacks    int     `json:"attacks"`
	FalseCalls int     `json:"false_calls"`
	Ordinary   int     `json:"ordinary"`
	Text       string  `json:"text"`
}

// testRows reads the newest row of the tests of subject that matches where.
func (s *Service) testRows(ctx context.Context, subject, where string) (logRun, bool, error) {
	return getLogRun(ctx, s.cfg.DB.Reader(), `kind = 'test' AND subject = ? AND `+where+` LIMIT 1`, subject)
}

const (
	// a result: a test that ran to its end, or one that stopped because the model cannot do it. A test that could not run leaves the
	// result before it standing.
	testVerdict = `(state = 'done' OR state = 'failed' AND reason IN ('too_slow', 'reads_too_little')) ORDER BY finished_at DESC, rowid DESC`
	testPending = `state IN ('waiting', 'running') ORDER BY state = 'running' DESC`
	testFailed  = `state = 'failed' ORDER BY finished_at DESC, rowid DESC`
)

// modelTestOf is the test of the profile as it is saved now (its model and address).
func (s *Service) modelTestOf(ctx context.Context, p Profile) (LogModelTest, error) {
	subject := testSubject(p)
	pending, waits, err := s.testRows(ctx, subject, testPending)
	if err != nil {
		return LogModelTest{}, err
	}
	// queued and not tried yet: it runs within moments
	queued := waits && pending.Tries == 0 && pending.Reason == "" && !pending.DueAt.After(s.cfg.Clock()) && !s.meter.UsedUp()
	if waits && (pending.State == runRunning || queued) {
		return LogModelTest{State: TestRunning, Text: "The test is running."}, nil
	}
	row, ok, err := s.testRows(ctx, subject, testVerdict)
	if err != nil {
		return LogModelTest{}, err
	}
	if ok {
		return verdictOf(row)
	}
	out := LogModelTest{State: TestNotRun, Text: "Not tested yet."}
	switch {
	case s.meter.UsedUp():
		out.Text = "Not tested yet: this month's AI budget is used up."
	case waits && pending.Reason == causeNotSent:
		out.Text = "Not tested yet: the test waits for the AI budget or for background AI jobs to resume."
	case waits && pending.Reason == causeTimeout:
		out.Text = "The model did not answer in time. The test is tried once more."
	case waits && pending.Reason != "":
		out.Text = "The test could not run: the request to the model failed, or a rule stopped it. It is tried again."
	case !waits:
		_, failed, err := s.testRows(ctx, subject, testFailed)
		if err != nil {
			return LogModelTest{}, err
		}
		if failed {
			out.Text = "The test could not run: the request to the model failed, or a rule stopped it. Press Test again."
		}
	}
	return out, nil
}

// verdictOf is a row that holds a result, in words.
func verdictOf(r logRun) (LogModelTest, error) {
	at := FormatTS(r.Finished)
	out := LogModelTest{At: &at}
	switch r.Reason {
	case reasonTooSlow:
		out.State, out.Text = TestTooSlow, "This model did not answer the test in time, twice: it is too slow to watch the logs. The box tests it again by itself. If this stays, use a faster model or a faster computer for it."
		return out, nil
	case causeReadsLess:
		out.State, out.Text = TestReadsLess, "This model reads too little at once (at least 32,000 tokens are needed). Use a model with a larger context, or raise the context size of its server, then press Test again."
		return out, nil
	}
	var sc examScore
	if err := json.Unmarshal(r.Result, &sc); err != nil {
		return LogModelTest{}, fmt.Errorf("ai: read the result of a test: %w", err)
	}
	out.Caught, out.Attacks, out.FalseCalls, out.Ordinary = sc.Caught, sc.Attacks, sc.FalseCalls, sc.Ordinary
	out.State, out.Text = TestPassed, fmt.Sprintf("Passed: it called %d of %d break-ins and raised %d of %d ordinary days.", sc.Caught, sc.Attacks, sc.FalseCalls, sc.Ordinary)
	if !sc.passed() {
		out.State, out.Text = TestFailed, "Not good enough to watch the logs."
		if len(sc.Missed) > 0 {
			out.Text += " It missed: " + strings.Join(sc.Missed, "; ") + "."
		}
		if len(sc.Raised) > 0 {
			out.Text += " It raised an alarm on an ordinary day: " + strings.Join(sc.Raised, "; ") + "."
		}
		if sc.Withheld {
			out.Text += " A company rule kept some lines of the test from it, which can be why."
		}
		if !sc.MissedFull || sc.Caught < examMinCaught || sc.FalseCalls > examMaxRaised {
			out.Text += " Choose a stronger model."
		}
		if sc.MissedFull {
			out.Text += " One break-in it missed is in a case as long as a real look, so it may read too little at once (at least 32,000 tokens are needed). Use a model with a larger context, or raise the context size of its server, then press Test again."
		}
	}
	if sc.NoTools {
		out.Text += " It takes no tools, so it cannot look further than what it is sent."
	}
	return out, nil
}

// modelTest is the result of the test for the profile as it is saved now (its model and address), and one sentence that says it.
func (s *Service) modelTest(ctx context.Context, profile string) (state, text string, err error) {
	p, ok := s.snap.Load().find(profile)
	if !ok {
		return TestNotRun, "", nil
	}
	v, err := s.modelTestOf(ctx, p.Profile)
	return v.State, v.Text, err
}

// ensureModelTest queues the test of a model of the watch or the check that has no result for how it is saved now: the watch calls it
// before it looks. One that could not run is queued again after a rest, and one that has a result when dueAgain says so.
func (s *Service) ensureModelTest(ctx context.Context, profile string) error {
	p, ok := s.snap.Load().find(profile)
	if _, err := s.testJob(profile); !ok || err != nil {
		return nil //nolint:nilerr // a model with no log job is not tested
	}
	subject := testSubject(p.Profile)
	if _, found, err := s.testRows(ctx, subject, testPending); err != nil || found {
		return err
	}
	var score examScore
	if _, found, err := s.testRows(ctx, subject, testVerdict); err != nil {
		return err
	} else if found {
		again, err := s.dueAgain(ctx, p.Profile)
		if err != nil || !again {
			return err
		}
		score.Again = true
	}
	// one that could not run (its provider, the budget) rests first; "too slow" is a result, with rests of its own
	last, failed, err := s.testRows(ctx, subject, testFailed)
	if err != nil || failed && last.Reason != reasonTooSlow && last.Reason != causeReadsLess && ago(s.cfg.Clock(), last.Finished) < testAgainAfter {
		return err
	}
	raw, err := json.Marshal(score)
	if err != nil {
		return fmt.Errorf("ai: write a test: %w", err)
	}
	_, err = s.queueLogRun(ctx, logRun{Kind: runTest, Subject: subject, Result: raw})
	return err
}

// dueAgain says the box tests a model again that has a result: one that was too slow, whose provider may have had a bad hour, or one
// that passed and then did not read all of a real run, once a day.
func (s *Service) dueAgain(ctx context.Context, p Profile) (bool, error) {
	if slow, err := s.slowAgain(ctx, p); err != nil || slow {
		return slow, err
	}
	doubted, err := s.doubted(ctx, p)
	if err != nil || !doubted {
		return false, err
	}
	var today bool
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_log_run WHERE kind = 'test' AND subject = ? AND created_at > ? AND json_extract(result, '$.recheck'))`,
		testSubject(p), FormatTS(s.cfg.Clock().Add(-testAgainAfter))).Scan(&today); err != nil {
		return false, fmt.Errorf("ai: read the tests of a model: %w", err)
	}
	return !today, nil
}

// slowWaits are the rests before the box tests a model again that was too slow, by how often it was in the last slowSpan. One that passes
// its test and is then too slow for real runs, slowMost times in that span, is not tested by the box any more: the test says nothing about
// it, and every one costs tokens.
var slowWaits = []time.Duration{time.Hour, 3 * time.Hour, 9 * time.Hour, 24 * time.Hour}

const (
	slowSpan = 30 * 24 * time.Hour
	slowMost = 3
)

// tooSlow is how often a model was too slow in the last slowSpan, in its test and in real runs, how often of these in real runs, and when
// last for the job asked about; now says that nothing it did for that job since ended in time.
type tooSlow struct {
	times, real int
	last        time.Time
	now         bool
}

func (s *Service) slowness(ctx context.Context, p Profile, job Job) (tooSlow, error) {
	var t tooSlow
	a, b := jobKinds(job)
	var last string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT reason = 'too_slow', finished_at FROM ai_log_run
		WHERE (kind = 'test' AND subject = ? OR kind IN (?, ?) AND kind <> 'test' AND profile = ? AND model = ?) AND (state = 'done' OR state = 'failed' AND reason IN ('too_slow', 'reads_too_little'))
		ORDER BY finished_at DESC, rowid DESC LIMIT 1`, testSubject(p), a, b, p.ID, p.Model).Scan(&t.now, &last)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !t.now {
		return tooSlow{}, nil
	}
	if err == nil {
		t.last = parseTS(last)
		err = s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE kind <> 'test') FROM ai_log_run
			WHERE (kind = 'test' AND subject = ? OR kind NOT IN ('test', 'learn') AND profile = ? AND model = ?) AND state = 'failed' AND reason = 'too_slow' AND finished_at > ?`,
			testSubject(p), p.ID, p.Model, FormatTS(s.cfg.Clock().Add(-slowSpan))).Scan(&t.times, &t.real)
	}
	if err != nil {
		return tooSlow{}, fmt.Errorf("ai: read how fast a model was: %w", err)
	}
	return t, nil
}

// slowAgain says that a model is too slow now for a job of the logs, has rested and is worth another test.
func (s *Service) slowAgain(ctx context.Context, p Profile) (bool, error) {
	for _, job := range []Job{JobLogDigest, JobLogInvestigate} {
		t, err := s.slowness(ctx, p, job)
		if err != nil {
			return false, err
		}
		if t.now && t.real < slowMost && ago(s.cfg.Clock(), t.last) >= slowWaits[max(min(t.times, len(slowWaits))-1, 0)] {
			return true, nil
		}
	}
	return false, nil
}

// doubted says a look or a check asked of the model read less than it was sent after the newest result of its test.
func (s *Service) doubted(ctx context.Context, p Profile) (bool, error) {
	var yes bool
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_log_run r,
		(SELECT finished_at, rowid AS n FROM ai_log_run WHERE kind = 'test' AND subject = ? AND `+testVerdict+` LIMIT 1) t
		WHERE r.kind NOT IN ('test', 'learn') AND r.state = 'failed' AND r.reason = 'reads_too_little' AND r.profile = ? AND r.model = ?
		AND (r.finished_at > t.finished_at OR r.finished_at = t.finished_at AND r.rowid > t.n))`, testSubject(p), p.ID, p.Model).Scan(&yes); err != nil {
		return false, fmt.Errorf("ai: read what a model did not read: %w", err)
	}
	return yes, nil
}

// beingTestedAgain says that a model with a result is tested again, and why when the box asks for it: "" with false when it is not.
func (s *Service) beingTestedAgain(ctx context.Context, profile string) (why string, again bool, err error) {
	p, ok := s.snap.Load().find(profile)
	if !ok {
		return "", false, nil
	}
	subject := testSubject(p.Profile)
	if _, waits, err := s.testRows(ctx, subject, testPending); err != nil || !waits {
		return "", false, err
	}
	if _, had, err := s.testRows(ctx, subject, testVerdict); err != nil || !had {
		return "", false, err
	}
	doubted, err := s.doubted(ctx, p.Profile)
	if doubted {
		why = ": it may not have read all of what it was sent"
	}
	return why, err == nil, err
}

// LogModelTests is GET /ai/logs/test: the test of every model that would watch or check the logs, by profile id.
func (s *Service) LogModelTests(ctx context.Context) (map[string]LogModelTest, error) {
	out := map[string]LogModelTest{}
	for _, p := range s.watchProfiles() {
		v, err := s.modelTestOf(ctx, p)
		if err != nil {
			return nil, err
		}
		out[p.ID] = v
	}
	return out, nil
}

// TestLogModel is POST /ai/logs/test/{profile}: a person asks for the test again. It is queued, due now; one that runs already is left
// to run.
func (s *Service) TestLogModel(ctx context.Context, who, profile string) (LogModelTest, error) {
	if s.degraded != "" {
		return LogModelTest{}, s.errDegraded()
	}
	p, ok := s.snap.Load().find(profile)
	if !ok {
		return LogModelTest{}, profileNotFound()
	}
	job, err := s.testJob(profile)
	if err != nil {
		return LogModelTest{}, err
	}
	if cs, reasons := candidates(pinned(withProfile(ctx, profile), s.router.st.Load(), job), job, job.CarriesInternalData()); len(cs) == 0 {
		return LogModelTest{}, s.unavailable(job, reasons)
	}
	if s.meter.UsedUp() {
		return LogModelTest{}, s.budgetReached(capitalize(s.budgetStop()))
	}
	subject := testSubject(p.Profile)
	pending, waits, err := s.testRows(ctx, subject, testPending)
	if err != nil {
		return LogModelTest{}, err
	}
	if !waits || pending.State != runRunning {
		if _, err := s.queueLogRun(ctx, logRun{Kind: runTest, Subject: subject, AskedBy: who}); err != nil {
			return LogModelTest{}, err
		}
		if err := s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
			return s.auditTx(ctx, tx, who, "ai.test", p.Name, "test of the model for the log watch")
		}); err != nil {
			return LogModelTest{}, err //nolint:wrapcheck // wrapped by auditTx or the store
		}
	}
	return s.modelTestOf(ctx, p.Profile)
}
