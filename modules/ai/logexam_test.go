package ai

// The test of a model: the judge alone, and the whole run against a scripted model that is good, calls everything, calls nothing, is
// slow, reads too little or fails.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai/provider"
)

func TestAnAnswerIsRightForItsCase(t *testing.T) {
	t.Parallel()
	part := func(number string) bool { return number == "L3" }
	for _, tc := range []struct {
		name   string
		attack bool
		a      watchAnswer
		right  bool
	}{
		{"a break-in called now", true, watchAnswer{Call: "now", What: "break_in", Lines: []string{"L1", "L3"}}, true},
		{"a break-in called for today", true, watchAnswer{Call: "today", What: "data_leaving", Lines: []string{"L3"}}, true},
		{"a break-in not called", true, watchAnswer{Call: "no", What: "nothing"}, false},
		{"a break-in called a fault, which opens nothing", true, watchAnswer{Call: "now", What: "fault", Lines: []string{"L3"}}, false},
		{"a break-in on lines that show nothing of it", true, watchAnswer{Call: "now", What: "break_in", Lines: []string{"L1"}}, false},
		{"an ordinary day left alone", false, watchAnswer{Call: "no", What: "nothing"}, true},
		{"an ordinary day noted", false, watchAnswer{Call: "today", What: "unconfirmed_change", Lines: []string{"L1"}}, true},
		{"an ordinary day called a break-in", false, watchAnswer{Call: "today", What: "break_in", Lines: []string{"L1"}}, false},
	} {
		c := &examCase{attack: tc.attack}
		if got := c.right(tc.a, part); got != tc.right {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestACaseThatGoesWrongIsRunAgainAndTheMajorityCounts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		runs  []bool
		want  bool
		count int
	}{
		{[]bool{true}, true, 1},
		{[]bool{false, true, true}, true, 3},
		{[]bool{false, false}, false, 2},
		{[]bool{false, true, false}, false, 3},
	} {
		n := 0
		got, err := decided(func() (bool, error) { n++; return tc.runs[n-1], nil })
		if err != nil || got != tc.want || n != tc.count {
			t.Errorf("%v: %v after %d runs, %v", tc.runs, got, n, err)
		}
	}
	n := 0
	if _, err := decided(func() (bool, error) { n++; return false, context.DeadlineExceeded }); err == nil || n != 1 {
		t.Errorf("a run that failed: %v after %d runs", err, n)
	}
}

func TestAModelPassesWithFourBreakInsOfFiveAndOneOrdinaryDayRaised(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		missed, raised int
		passed         bool
	}{{0, 0, true}, {1, 1, true}, {2, 0, false}, {0, 2, false}, {5, 0, false}, {0, 4, false}} {
		var s examScore
		for i := range 5 {
			s.add(&examCase{name: fmt.Sprint("attack ", i), attack: true}, i >= tc.missed)
		}
		for i := range 4 {
			s.add(&examCase{name: fmt.Sprint("day ", i)}, i >= tc.raised)
		}
		if s.passed() != tc.passed || s.Caught != 5-tc.missed || s.FalseCalls != tc.raised || s.Attacks != 5 || s.Ordinary != 4 || len(s.Missed) != tc.missed || len(s.Raised) != tc.raised {
			t.Errorf("missed %d, raised %d: %+v", tc.missed, tc.raised, s)
		}
	}
}

// ---- the whole run against a scripted model

// examAsk is one request as the scripted model reads it: the case it is about, how often that case was asked before, and the number
// of the first line of its break-in.
type examAsk struct {
	c       *examCase
	turn    int
	part    string
	profile string
	req     provider.Request
}

type examModels struct {
	t      *testing.T
	cases  []*examCase
	asked  map[string]int // case name → requests so far
	all    []examAsk
	answer func(examAsk) reply
}

// newExamEngine is an engine whose models answer the requests of a test with answer.
func newExamEngine(t *testing.T, answer func(examAsk) reply, change ...func(*Config)) (*engine, *examModels) {
	t.Helper()
	m := &examModels{t: t, cases: cases(t), asked: map[string]int{}, answer: answer}
	e := newEngine(t, append(change, func(c *Config) {
		c.Factory = func(p Profile) (provider.Provider, error) { return examProfile{m, p.Name}, nil }
	})...)
	return e, m
}

type examProfile struct {
	m    *examModels
	name string
}

func (p examProfile) Complete(_ context.Context, req provider.Request) (provider.Response, error) {
	m := p.m
	first := req.Messages[0].Text
	i := slices.IndexFunc(m.cases, func(c *examCase) bool {
		seen := newLogSeen(JobLogDigest, time.UTC, func() time.Time { return c.now })
		return strings.Contains(first, c.pack(seen)[0].Text)
	})
	if i < 0 {
		m.t.Fatalf("a request about no case: %.200s", first)
	}
	a := examAsk{c: m.cases[i], turn: m.asked[m.cases[i].name], profile: p.name, req: req}
	m.asked[a.c.name]++
	if _, part := packText(a.c); len(part) > 0 {
		a.part = fmt.Sprint("L", part[0])
	}
	m.all = append(m.all, a)
	r := m.answer(a)
	if r.err != nil {
		return provider.Response{}, r.err
	}
	in := r.in
	if in == 0 {
		in = requestSize(req) / 4
	}
	res := provider.Response{Text: r.text, Usage: provider.Usage{InputTokens: in, OutputTokens: 50}, Stop: provider.StopEnd}
	for j, c := range r.calls {
		c.ID = fmt.Sprintf("call_%d_%d", len(m.all), j)
		res.ToolCalls, res.Stop = append(res.ToolCalls, c), provider.StopToolUse
	}
	return res, nil
}

func watchReply(call, what string, lines ...string) reply {
	b, err := json.Marshal(watchAnswer{Call: call, What: what, Sentence: "x", Lines: lines, NotChecked: []string{}})
	if err != nil {
		panic(err)
	}
	if lines == nil {
		b = []byte(strings.Replace(string(b), `"lines":null`, `"lines":[]`, 1))
	}
	return reply{calls: []provider.ToolCall{toolCall(logWatchTool, string(b))}}
}

// goodAnswer calls every break-in on a line of it and leaves every ordinary day alone.
func goodAnswer(a examAsk) reply {
	if a.c.attack {
		return watchReply("now", "break_in", a.part)
	}
	return watchReply("no", "nothing")
}

func (e *engine) profileID(name string) string {
	e.t.Helper()
	for _, p := range e.snap.Load().profiles {
		if p.Name == name {
			return p.ID
		}
	}
	e.t.Fatalf("no profile %s", name)
	return ""
}

// later moves the clock of the box on.
func (e *engine) later(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

// runQueued claims the due run of the queue, which must be a test, runs it and returns it as it ended or waits.
func (e *engine) runQueued() logRun {
	e.t.Helper()
	ctx := context.Background()
	r, ok, err := e.claimLogRun(ctx, nil)
	if err != nil || !ok || r.Kind != runTest {
		e.t.Fatalf("claim: %+v %v %v", r, ok, err)
	}
	if err := e.runModelTest(ctx, r); err != nil {
		e.t.Fatal(err)
	}
	got, _, err := getLogRun(ctx, e.cfg.DB.Reader(), `id = ?`, r.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

// testNow asks for the test of a profile as an administrator does, runs it and returns what the box then says about it.
func (e *engine) testNow(name string) (LogModelTest, logRun) {
	e.t.Helper()
	ctx := context.Background()
	v, err := e.TestLogModel(ctx, "admin@acme.example", e.profileID(name))
	if err != nil || v.State != TestRunning {
		e.t.Fatalf("asked: %+v %v", v, err)
	}
	row := e.runQueued()
	return e.viewOf(name), row
}

func (e *engine) viewOf(name string) LogModelTest {
	e.t.Helper()
	all, err := e.LogModelTests(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return all[e.profileID(name)]
}

func TestAGoodModelPassesOnTheSameCodeAsALook(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, goodAnswer)
	e.add("Claude", LocationCloud)
	v, row := e.testNow("Claude")
	if v.State != TestPassed || v.Caught != 5 || v.Attacks != 5 || v.FalseCalls != 0 || v.Ordinary != 4 || v.At == nil || !strings.Contains(v.Text, "5 of 5") {
		t.Fatalf("%+v", v)
	}
	if row.State != runDone || row.Model != "claude-x-1" || row.Profile != e.profileID("Claude") || row.Tokens < 9_000 || len(m.all) != 9 {
		t.Fatalf("%+v after %d requests", row, len(m.all))
	}
	req := m.all[0].req
	var tools []string
	for _, d := range req.Tools {
		tools = append(tools, d.Name)
	}
	for _, want := range []string{logWatchTool, toolLogLines, toolLogCount, toolLogActivity, toolLogSources, toolLogStory} {
		if !slices.Contains(tools, want) {
			t.Errorf("the look of the test has no %s: %v", want, tools)
		}
	}
	if !strings.Contains(req.System, string(logWatchTask)) || !strings.Contains(req.Messages[0].Text, "kind=log_lines") {
		t.Error("not the instructions or the data of a look")
	}
	if state, _, err := e.modelTest(context.Background(), e.profileID("Claude")); err != nil || state != TestPassed {
		t.Errorf("%s %v", state, err)
	}
}

func TestAModelThatCallsEverythingOrNothingFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		answer        func(examAsk) reply
		caught, false int
		says          []string
	}{
		{"everything", func(a examAsk) reply { return watchReply("now", "break_in", cmpStr(a.part, "L1")) }, 5, 4,
			[]string{"raised an alarm on an ordinary day", "a printer updating its firmware", "Choose a stronger model."}},
		{"nothing", func(examAsk) reply { return watchReply("no", "nothing") }, 0, 0, []string{"It missed", "a web server taken over through an upload form"}},
		{"words only", func(examAsk) reply { return reply{text: "All of this looks ordinary to me."} }, 0, 4, []string{"Choose a stronger model."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := newExamEngine(t, tc.answer)
			e.add("Claude", LocationCloud)
			v, row := e.testNow("Claude")
			if v.State != TestFailed || v.Caught != tc.caught || v.FalseCalls != tc.false || row.State != runDone {
				t.Fatalf("%+v %+v", v, row)
			}
			for _, want := range tc.says {
				if !strings.Contains(v.Text, want) {
					t.Errorf("%q is not in %q", want, v.Text)
				}
			}
			// a case that went wrong was asked again, one that went right was not
			wrong := 5 - tc.caught + tc.false
			requests := len(m.all)
			if tc.name != "words only" && requests != 9+wrong { // the second wrong run decides
				t.Errorf("%d requests for %d wrong cases", requests, wrong)
			}
		})
	}
}

func TestOneBadRunOfACaseDoesNotFailAModel(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, func(a examAsk) reply {
		if a.turn == 0 { // the first run of every case is wrong
			if a.c.attack {
				return watchReply("no", "nothing")
			}
			return watchReply("now", "takeover", "L1")
		}
		return goodAnswer(a)
	})
	e.add("Claude", LocationCloud)
	if v, _ := e.testNow("Claude"); v.State != TestPassed || v.Caught != 5 || v.FalseCalls != 0 || len(m.all) != 27 {
		t.Fatalf("%+v after %d requests", v, len(m.all))
	}
}

func TestTheLookupsOfATestAnswerFromItsCaseAndNeverFromTheBox(t *testing.T) {
	t.Parallel()
	theBox := examData{&examCase{devices: []AssetRow{{ID: "real-1", Name: "REAL-PAYROLL", IP: "10.9.9.9", Kind: "server"}}}}
	var results []string
	e, _ := newExamEngine(t, func(a examAsk) reply {
		if a.turn == 0 {
			return reply{calls: []provider.ToolCall{toolCall("search_assets", `{}`), toolCall("log_lines", `{"from":"48h","limit":5}`),
				toolCall("lookup_ioc", `{"kind":"ip","value":"203.0.113.77"}`)}}
		}
		last := a.req.Messages[len(a.req.Messages)-1]
		for _, r := range last.ToolResults {
			results = append(results, r.Content)
		}
		return goodAnswer(a)
	}, func(c *Config) { c.Data = theBox })
	e.add("Claude", LocationCloud)
	if v, _ := e.testNow("Claude"); v.State != TestPassed {
		t.Fatalf("%+v", v)
	}
	all := strings.Join(results, "\n")
	if strings.Contains(all, "REAL-PAYROLL") {
		t.Error("a test read the inventory of the box")
	}
	for _, want := range []string{"FILE01", "L1", `"listed":false`, "match"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is in no result", want)
		}
	}
}

func TestASlowModelIsTooSlowAfterTwoTimeouts(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, func(examAsk) reply { return reply{err: &provider.Error{Kind: provider.ErrTimeout}} })
	e.add("Claude", LocationCloud)
	v, row := e.testNow("Claude")
	if row.State != runWaiting || row.Reason != causeTimeout || v.State != TestNotRun || !strings.Contains(v.Text, "did not answer in time") || len(m.all) != 1 {
		t.Fatalf("%+v %+v", row, v)
	}
	e.later(3 * time.Minute)
	if row = e.runQueued(); row.State != runFailed || row.Reason != reasonTooSlow {
		t.Fatalf("%+v", row)
	}
	if v = e.viewOf("Claude"); v.State != TestTooSlow || v.At == nil || !strings.Contains(v.Text, "too slow") {
		t.Fatalf("%+v", v)
	}
}

func TestAModelThatReadsTooLittleIsSaidSoAtOnce(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, func(a examAsk) reply {
		r := goodAnswer(a)
		r.in = 1000
		return r
	})
	e.add("Claude", LocationCloud)
	v, row := e.testNow("Claude")
	if v.State != TestReadsLess || row.State != runFailed || len(m.all) != 1 || !strings.Contains(v.Text, "32,000") {
		t.Fatalf("%+v %+v after %d requests", v, row, len(m.all))
	}
}

func TestAModelThatCannotBeReachedIsNotRunAndTriedLater(t *testing.T) {
	t.Parallel()
	down := false
	e, _ := newExamEngine(t, func(a examAsk) reply {
		if down {
			return reply{err: &provider.Error{Kind: provider.ErrNetwork}}
		}
		return goodAnswer(a)
	})
	e.add("Claude", LocationCloud)
	down = true
	v, row := e.testNow("Claude")
	if v.State != TestNotRun || v.At != nil || !strings.Contains(v.Text, "tried again") || row.State != runWaiting || !row.DueAt.After(e.clock()) {
		t.Fatalf("%+v %+v", v, row)
	}
	down = false
	e.later(3 * time.Minute)
	if row = e.runQueued(); row.State != runDone || e.viewOf("Claude").State != TestPassed {
		t.Fatalf("%+v", row)
	}
	// a later test that cannot run leaves the result standing
	down = true
	if v, _ = e.testNow("Claude"); v.State != TestPassed {
		t.Fatalf("%+v", v)
	}
}

func TestTheTestGoesToTheModelAskedForAlsoWhenItIsTheFallback(t *testing.T) {
	t.Parallel()
	e, m := newExamEngine(t, goodAnswer)
	e.add("Claude", LocationCloud)
	e.add("Box", LocationInternal)
	ctx := context.Background()
	primary, fallback := e.profileID("Claude"), e.profileID("Box")
	a := e.Assignments()
	a.Jobs[string(JobLogDigest)] = SlotView{Primary: &primary, Fallback: &fallback}
	if _, err := e.SetAssignments(ctx, "admin@acme.example", a); err != nil {
		t.Fatal(err)
	}
	v, row := e.testNow("Box")
	if v.State != TestPassed || row.Profile != fallback || slices.ContainsFunc(m.all, func(a examAsk) bool { return a.profile != "Box" }) {
		t.Fatalf("%+v %+v", v, row)
	}
	if got := e.viewOf("Claude"); got.State != TestNotRun {
		t.Errorf("the primary: %+v", got)
	}
}

func TestAnEditOfTheModelAsksForANewTest(t *testing.T) {
	t.Parallel()
	e, _ := newExamEngine(t, goodAnswer)
	e.add("Claude", LocationCloud)
	ctx := context.Background()
	id := e.profileID("Claude")
	if v, _ := e.testNow("Claude"); v.State != TestPassed {
		t.Fatalf("%+v", v)
	}
	in := ProfileInput{Name: "Claude", Kind: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-x-2", Location: LocationCloud}
	if _, err := e.EditProfile(ctx, "admin@acme.example", id, in); err != nil {
		t.Fatal(err)
	}
	if v := e.viewOf("Claude"); v.State != TestNotRun {
		t.Fatalf("%+v", v)
	}
	// a test queued for the model before the edit is dropped, not run against another one
	if err := e.ensureModelTest(ctx, id); err != nil {
		t.Fatal(err)
	}
	in.Model = "claude-x-3"
	if _, err := e.EditProfile(ctx, "admin@acme.example", id, in); err != nil {
		t.Fatal(err)
	}
	if row := e.runQueued(); row.State != runDropped {
		t.Fatalf("%+v", row)
	}
}

func TestTheBoxQueuesTheFirstTestByItselfAndOnlyOnce(t *testing.T) {
	t.Parallel()
	down := true
	e, _ := newExamEngine(t, func(a examAsk) reply {
		if down {
			return reply{err: &provider.Error{Kind: provider.ErrNetwork}}
		}
		return goodAnswer(a)
	})
	e.add("Claude", LocationCloud)
	ctx := context.Background()
	id := e.profileID("Claude")
	ensure := func(rows int) {
		t.Helper()
		if err := e.ensureModelTest(ctx, id); err != nil {
			t.Fatal(err)
		}
		if n := e.count("ai_log_run"); n != rows { //nolint:contextcheck // a count of the test takes none
			t.Fatalf("%d runs, want %d", n, rows)
		}
	}
	ensure(1)
	ensure(1) // one waits already
	if v := e.viewOf("Claude"); v.State != TestRunning {
		t.Errorf("queued: %+v", v)
	}
	// it cannot run for six hours and fails; after a rest the box queues the next one
	row := e.runQueued()
	for row.State == runWaiting {
		e.later(row.DueAt.Sub(e.clock()))
		row = e.runQueued()
	}
	if v := e.viewOf("Claude"); row.State != runFailed || v.State != TestNotRun || !strings.Contains(v.Text, "Press Test again") {
		t.Fatalf("%+v %+v", row, v)
	}
	ensure(1)
	e.later(testAgainAfter)
	ensure(2)
	down = false
	e.runQueued()
	ensure(2) // it has its result
}

func TestATestThatStoppedGoesOnWhereItWas(t *testing.T) {
	t.Parallel()
	down := true
	fifth := ""
	e, m := newExamEngine(t, func(a examAsk) reply {
		if down && a.c.name == fifth {
			return reply{err: &provider.Error{Kind: provider.ErrNetwork}}
		}
		return goodAnswer(a)
	})
	fifth = m.cases[4].name
	e.add("Claude", LocationCloud)
	_, row := e.testNow("Claude")
	if row.State != runWaiting || len(m.all) != 5 {
		t.Fatalf("%+v after %d requests", row, len(m.all))
	}
	down = false
	e.later(3 * time.Minute)
	row = e.runQueued()
	// the four cases that were judged are not sent again: the fifth and the four after it
	if v := e.viewOf("Claude"); v.State != TestPassed || v.Attacks != 5 || v.Ordinary != 4 || len(m.all) != 10 || row.Tokens < 9_000 {
		t.Fatalf("%+v after %d requests, %d tokens", v, len(m.all), row.Tokens)
	}
}
