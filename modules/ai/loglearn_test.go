package ai

// The run that learns to read a device: what a model is asked, what of its answer reaches the logs, and that nothing of it spends
// tokens again and again.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai/provider"
)

const learnSource = "src-gw"

// recorded is a pack of testdata/learn as the logs would give it, and the answer a model gave to it.
func recorded(t *testing.T, name string) (LogPack, string) {
	t.Helper()
	lines, err := fs.ReadFile(os.DirFS("testdata/learn"), name+".txt")
	if err != nil {
		t.Fatal(err)
	}
	answer, err := fs.ReadFile(os.DirFS("testdata/learn"), name+".json")
	if err != nil {
		t.Fatal(err)
	}
	p := LogPack{Source: "GATE", Kind: "other"}
	for l := range strings.Lines(string(lines)) {
		n, text, ok := strings.Cut(strings.TrimRight(l, "\n"), "\t")
		if !ok {
			t.Fatalf("no tab in %q", l)
		}
		p.Lines = append(p.Lines, LogLine{Ref: n + "." + learnSource + ".1", SourceID: learnSource, Source: "GATE", Text: text})
	}
	return p, string(answer)
}

func labelsSay(answer string) reply {
	return reply{calls: []provider.ToolCall{toolCall(learnTool, answer)}}
}

// newLearnBox is a watch box with one source to learn, whose model answers the recorded answer.
func newLearnBox(t *testing.T) *watchBox {
	t.Helper()
	b := newWatchBox(t)
	pack, answer := recorded(t, "gateway")
	b.logs.Packs = map[string]LogPack{learnSource: pack}
	b.logs.Learnt = LogLearnt{Outcome: LearnReady, Rules: 3}
	b.play(labelsSay(answer))
	return b
}

func (b *watchBox) learnNow(since time.Time) {
	b.t.Helper()
	if _, err := b.LearnNow(context.Background(), "admin@acme.example", learnSource, since); err != nil {
		b.t.Fatal(err)
	}
}

func (b *watchBox) learnState() (string, string) {
	b.t.Helper()
	v, err := b.LogLearn(context.Background(), learnSource)
	if err != nil {
		b.t.Fatal(err)
	}
	return v.State, v.Reason
}

func (b *watchBox) stored() string {
	b.t.Helper()
	var all string
	if err := b.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT ifnull(group_concat(result, ' '), '') FROM ai_log_run WHERE kind = 'learn'`).Scan(&all); err != nil {
		b.t.Fatal(err)
	}
	return all
}

func refusal(err error) string {
	if e, ok := apierr.As(err); ok {
		return e.Code
	}
	return fmt.Sprint(err)
}

func TestLearnNowHandsTheLabelsToTheLogsOnceAndKeepsNone(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.learnNow(time.Time{})
	if state, _ := b.learnState(); state != runWaiting {
		t.Fatalf("after the press: %s", state)
	}
	b.work()
	b.pass()
	got := b.logs.Labels[learnSource]
	want := []LogLabel{
		{Ref: "3." + learnSource + ".1", Type: "signin", Account: "admin", Address: "203.0.113.129", Says: "login-bad"},
		{Ref: "6." + learnSource + ".1", Type: "signin", OK: true, Account: "admin", Address: "192.168.7.28", Says: "login-ok"},
		{Ref: "8." + learnSource + ".1", Type: "signout", Account: "admin", Address: "192.168.7.28", Says: "logout"},
		{Ref: "10." + learnSource + ".1", Type: "signin", Account: "root", Address: "198.51.100.252", Says: "login-bad"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) || b.logs.learned != 1 {
		t.Fatalf("handed %d times: %+v", b.logs.learned, got)
	}
	if state, _ := b.learnState(); state != runDone {
		t.Fatalf("state %s", state)
	}
	if kept := b.stored(); strings.Contains(kept, "admin") || strings.Contains(kept, "203.0.113") || strings.Contains(kept, "root") {
		t.Fatalf("the row still holds what the lines said: %s", kept)
	}
	reqs := b.requests()
	if len(reqs) != 1 || len(reqs[0].Tools) != 1 || reqs[0].Tools[0].Name != learnTool {
		t.Fatalf("one answer with no lookup: %d requests", len(reqs))
	}
	if said := sent(reqs[0]); !strings.Contains(said, "\n3\t<132>TSL5;") || strings.Contains(said, "wrong password on this device there") {
		t.Fatalf("what was sent: %s", said)
	}
	var summary string
	if err := b.cfg.DB.Reader().QueryRowContext(context.Background(), `SELECT summary FROM ai_activity ORDER BY seq DESC LIMIT 1`).Scan(&summary); err != nil {
		t.Fatal(err)
	}
	if summary != "Looked at 10 lines of GATE to learn how to read it" {
		t.Fatalf("activity: %q", summary)
	}
}

func TestTheQuestionSaysWhichLinesCameWithAPersonsTest(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	pack := b.logs.Packs[learnSource]
	pack.Since = 3
	b.logs.Packs[learnSource] = pack
	began := b.clock().Add(-3 * time.Minute)
	b.learnNow(began)
	b.work()
	if len(b.logs.Since) != 1 || !b.logs.Since[0].Equal(began) {
		t.Fatalf("the logs were asked since %v", b.logs.Since)
	}
	if said := sent(b.requests()[0]); !strings.Contains(said, "The first 3 lines came while a person tried a wrong password") {
		t.Fatalf("what was asked: %s", said)
	}
}

func TestAnAnswerKeepsItsGoodLabelsAndDropsTheOthers(t *testing.T) {
	t.Parallel()
	lines := []LogLine{{Ref: "a"}, {Ref: "b"}, {Ref: ""}}
	label := func(line int, typ, outcome, account, address, says string) string {
		raw, _ := json.Marshal(labelLine{Line: line, Type: typ, Outcome: outcome, Account: account, Address: address, Says: says})
		return string(raw)
	}
	good := label(2, "signin", "refused", "anna", "203.0.113.7", "denied")
	bad := []string{
		label(9, "signin", "refused", "anna", "203.0.113.7", "denied"),
		label(0, "signin", "refused", "anna", "203.0.113.7", "denied"),
		label(3, "signin", "refused", "anna", "203.0.113.7", "denied"),
		label(1, "reboot", "", "anna", "", "x"),
		label(1, "signin", "maybe", "anna", "203.0.113.7", "x"),
		label(1, "signin", "accepted", "", "203.0.113.7", "x"),
		label(1, "signin", "accepted", "anna", "", "x"),
		label(1, "account_added", "", "anna", "", "x"), // no object
		label(1, "signout", "", "anna", "", ""),
		label(1, "signout", "", strings.Repeat("a", 129), "", "bye"),
		label(1, "signout", "", "an\nna", "", "bye"),
		`{"line":1,"type":"signout","says":"bye","pattern":".*"}`,
		`{"line":"1","type":"signout","says":"bye"}`, `"a label"`, `null`, `[]`,
	}
	got, err := parseLabels(`{"labels":[`+strings.Join(append(bad, good), ",")+`]}`, lines)
	if err != nil || len(got) != 1 || got[0].Ref != "b" {
		t.Fatalf("%+v %v", got, err)
	}
	many := strings.TrimSuffix(strings.Repeat(good+",", 200), ",")
	if got, err := parseLabels(`{"labels":[`+many+`]}`, lines); err != nil || len(got) != learnLabels {
		t.Fatalf("%d labels, %v", len(got), err)
	}
	for _, nonsense := range []string{``, `no`, `{}`, `{"labels":null}`, `{"labels":"all"}`, `{"labels":[],"rules":[]}`, `{"labels":[]} and more`} {
		if _, err := parseLabels(nonsense, lines); !errors.Is(err, ErrBadOutput) {
			t.Errorf("%q: %v", nonsense, err)
		}
	}
	if _, answer := recorded(t, "printer"); true {
		if got, err := parseLabels(answer, lines); err != nil || len(got) != 0 {
			t.Fatalf("an empty answer: %+v %v", got, err)
		}
	}
}

func TestNonsenseIsAskedOnceMoreAndThenLeftForAWeek(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.logs.Due = []string{learnSource}
	b.play(reply{text: "I cannot do that."})
	b.pass()
	b.work()
	b.advance(badAnswerWait)
	b.work()
	if state, reason := b.learnState(); state != runFailed || reason == "" || b.logs.learned != 0 {
		t.Fatalf("%s %q, learned %d", state, reason, b.logs.learned)
	}
	asked := len(b.requests())
	for range 6 * 24 {
		b.advance(time.Hour)
		b.pass()
		b.work()
	}
	if len(b.requests()) != asked || len(b.runs(runLearn)) != 1 {
		t.Fatalf("asked again within the week: %d requests after %d", len(b.requests()), asked)
	}
	b.advance(25 * time.Hour)
	b.pass()
	if len(b.runs(runLearn)) != 2 {
		t.Fatal("not tried again after a week")
	}
}

func TestASourceWithNoLinesAsksNoModelAndTheLogsCountTheTry(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.logs.Packs[learnSource] = LogPack{Source: "GATE"}
	b.learnNow(time.Time{})
	b.work()
	if len(b.requests()) != 0 || b.logs.learned != 1 || len(b.logs.Labels[learnSource]) != 0 {
		t.Fatalf("%d requests, learned %d times", len(b.requests()), b.logs.learned)
	}
	if state, _ := b.learnState(); state != runDone {
		t.Fatalf("state %s", state)
	}
}

func TestThePassLooksAtOneSourceAtATimeOnceADayAndFourTimesADay(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	pack := b.logs.Packs[learnSource]
	for i := range 6 {
		id := "src-" + strconv.Itoa(i)
		b.logs.Due = append(b.logs.Due, id)
		b.logs.Packs[id] = pack
	}
	b.pass()
	b.pass()
	if n := len(b.runs(runLearn)); n != 1 {
		t.Fatalf("%d runs wait at once", n)
	}
	for range 20 {
		b.work()
		b.advance(passEvery)
		b.pass()
	}
	b.work()
	if n := len(b.runs(runLearn)); n != learnRunsADay {
		t.Fatalf("%d runs in a day", n)
	}
	seen := map[string]bool{}
	for _, r := range b.runs(runLearn) {
		if seen[r.Subject] || r.AskedBy != "" {
			t.Fatalf("%s again", r.Subject)
		}
		seen[r.Subject] = true
	}
}

func TestLearnNowRefuses(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	press := func(source string) string {
		_, err := b.LearnNow(context.Background(), "admin@acme.example", source, time.Time{})
		if err == nil {
			return ""
		}
		return refusal(err)
	}
	b.logs.NotFor = map[string]error{"src-known": apierr.New(http.StatusConflict, "not_learnable", "It has a reader.")}
	if got := press("src-known"); got != "not_learnable" {
		t.Fatal(got)
	}
	if got := press(learnSource); got != "" {
		t.Fatal(got)
	}
	if got := press(learnSource); got != "busy" {
		t.Fatal(got)
	}
	for i := range personRunsAnHour - 1 {
		if got := press("src-" + strconv.Itoa(i)); got != "" {
			t.Fatal(i, got)
		}
	}
	if got := press("src-last"); got != "rate_limited" {
		t.Fatal(got)
	}
	b.modules.off["logs"] = true
	if got := press("src-known"); got != "log_ai_stopped" {
		t.Fatal(got)
	}
}

func TestAnAIThatIsSwitchedOffAfterTheQueueingReadsNothing(t *testing.T) {
	t.Parallel()
	off := func(b *watchBox) {
		cfg := b.snap.Load().cfg
		cfg.LogsAIOff = true
		if _, err := b.SetConfig(context.Background(), "admin@acme.example", cfg); err != nil {
			t.Fatal(err)
		}
	}
	b := newLearnBox(t)
	b.learnNow(time.Time{})
	off(b)
	b.work()
	if state, reason := b.learnState(); state != runFailed || reason == "" || len(b.requests()) != 0 || b.logs.learned != 0 {
		t.Fatalf("a person's: %s %q", state, reason)
	}
	b = newLearnBox(t)
	b.logs.Due = []string{learnSource}
	b.pass()
	off(b)
	b.work()
	b.advance(staleCheck + time.Hour)
	b.work()
	if s := b.states(runLearn); s != "waiting" && s != "dropped:stale" {
		t.Fatalf("the box's: %s", s)
	}
	if len(b.requests()) != 0 {
		t.Fatal("a model was asked")
	}
}

func TestASourceThatIsGoneDropsItsRun(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.learnNow(time.Time{})
	b.logs.NotFor = map[string]error{learnSource: apierr.New(http.StatusNotFound, "not_found", "No such source.")}
	b.work()
	if s := b.states(runLearn); s != "dropped:gone" || len(b.requests()) != 0 {
		t.Fatalf("%s, %d requests", s, len(b.requests()))
	}
}

func TestLabelsTheLogsCannotTakeAreTriedAFewTimesAndThrownAway(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.logs.LearnErr = errors.New("the database is busy")
	b.learnNow(time.Time{})
	b.work()
	if state, _ := b.learnState(); state != runRunning || !strings.Contains(b.stored(), "203.0.113.129") {
		t.Fatalf("owed: %s", state)
	}
	if _, err := b.LearnNow(context.Background(), "admin@acme.example", learnSource, time.Time{}); refusal(err) != "busy" {
		t.Fatalf("pressed while the labels are owed: %v", err)
	}
	for range 20 {
		b.advance(learnHandWait)
		b.pass()
	}
	if b.logs.learned != learnHandTries {
		t.Fatalf("tried %d times", b.logs.learned)
	}
	if state, reason := b.learnState(); state != runFailed || reason != learnNotTaken || strings.Contains(b.stored(), "203.0.113.129") {
		t.Fatalf("%s %q %s", state, reason, b.stored())
	}
	if len(b.requests()) != 1 {
		t.Fatalf("the model was asked %d times", len(b.requests()))
	}
}

func TestLabelsWaitForTheLogsAndAreHandedOnAfterAStop(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.logs.LearnErr = errors.New("not now")
	b.learnNow(time.Time{})
	b.work()
	b.logs.LearnErr = nil
	b.advance(learnHandWait)
	if err := b.settleLogs(context.Background()); err != nil { // what a box that starts again does from the rows alone
		t.Fatal(err)
	}
	b.pass()
	if b.logs.learned != 2 || len(b.logs.Labels[learnSource]) != 4 {
		t.Fatalf("handed %d times", b.logs.learned)
	}
}

func TestARunAStopCutRunsOnceMore(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.learnNow(time.Time{})
	ctx := context.Background()
	for _, want := range []string{"waiting:restart", "failed:restart"} {
		if _, ok, err := b.claimLogRun(ctx, nil); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := b.recoverLogRuns(ctx); err != nil {
			t.Fatal(err)
		}
		if got := b.states(runLearn); got != want {
			t.Fatalf("%s, want %s", got, want)
		}
	}
}

func TestARunWithNoLinesSaysNothingAboutTheModel(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	b.logs.Packs[learnSource] = LogPack{Source: "GATE"}
	b.play(reply{err: errors.New("unreachable")})
	ctx := context.Background()
	b.news(time.Hour)
	b.pass()
	for range 8 {
		b.work()
		b.advance(time.Hour)
	}
	before, err := b.modelFailing(ctx, JobLogDigest)
	if err != nil || !before {
		t.Fatal(before, err)
	}
	b.learnNow(time.Time{})
	b.work()
	if after, err := b.modelFailing(ctx, JobLogDigest); err != nil || !after {
		t.Fatal(after, err)
	}
}

func TestSixtyOfTheLongestLabelsStillGiveAPersonARunThatIsDone(t *testing.T) {
	t.Parallel()
	for name, char := range map[string]string{"multi-byte": "漢", "escaped": "<", "four bytes": "𠀋"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLearnBox(t)
			b.logs.LearnErr = errors.New("not now") // the row keeps the labels, with the fields of handing them on
			long := func(n int) string { return strings.Repeat(char, n) }
			var all []labelLine
			for i := range learnLabels {
				all = append(all, labelLine{Line: 1, Type: labelAccountAdded, Account: strconv.Itoa(100+i) + long(labelAccountRunes-3),
					Address: long(labelAddressRunes), Object: long(labelAccountRunes), Says: long(labelSaysRunes)})
			}
			answer, err := json.Marshal(map[string]any{"labels": all})
			if err != nil {
				t.Fatal(err)
			}
			b.play(labelsSay(string(answer)))
			b.learnNow(time.Time{})
			b.work()
			if s := b.states(runLearn); s != runDone || len(b.requests()) != 1 {
				for _, q := range b.requests() {
					for _, m := range q.Messages {
						for _, r := range m.ToolResults {
							t.Log("result:", r.Content)
						}
					}
					t.Log(len(q.Messages), requestSize(q))
				}
				t.Fatalf("the run: %s, %d requests", s, len(b.requests()))
			}
			b.logs.LearnErr = nil
			b.advance(learnHandWait)
			b.pass()
			got := b.logs.Labels[learnSource]
			if len(got) == 0 || len(got) >= learnLabels {
				t.Fatalf("%d labels", len(got))
			}
			for i, l := range got {
				if !strings.HasPrefix(l.Account, strconv.Itoa(100+i)) {
					t.Fatalf("label %d is not the %d. of the answer", i, i+1)
				}
			}
		})
	}
}

// modelSays is everything the box says or does about the model of the watch.
func (b *watchBox) modelSays() string {
	b.t.Helper()
	ctx := context.Background()
	st, err := b.logStopped(ctx, JobLogDigest)
	if err != nil {
		b.t.Fatal(err)
	}
	failing, err := b.modelFailing(ctx, JobLogDigest)
	if err != nil {
		b.t.Fatal(err)
	}
	tests, err := b.LogModelTests(ctx)
	if err != nil {
		b.t.Fatal(err)
	}
	said, err := json.Marshal(tests)
	if err != nil {
		b.t.Fatal(err)
	}
	slow, err := b.slowness(ctx, b.snap.Load().profiles[0].Profile, JobLogDigest)
	if err != nil {
		b.t.Fatal(err)
	}
	return fmt.Sprintf("stop %+v, failing %v, slow %+v, watching %v, %d tests, %s", st, failing, slow, b.logWatching(ctx, JobLogDigest), len(b.runs(runTest)), said)
}

func TestALearnRunThatGetsNoUsableAnswerLeavesTheWatchAsItWas(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		reply      reply
		end, reads string
	}{
		"too slow":         {reply{err: &provider.Error{Kind: provider.ErrTimeout}}, "failed:too_slow", learnTooSlow},
		"reads too little": {reply{calls: []provider.ToolCall{toolCall(learnTool, `{"labels":[]}`)}, in: 100}, "failed:reads_too_little", ""},
		"unreachable":      {reply{err: errors.New("connection refused")}, "failed:transient", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newLearnBox(t)
			pack := b.logs.Packs[learnSource]
			for range 8 { // large enough for a model that reports too little to be noticed
				pack.Lines = append(pack.Lines, LogLine{Ref: "x", Text: strings.Repeat("y", 900)})
			}
			b.logs.Packs[learnSource] = pack
			before := b.modelSays()
			for range slowMost { // as often as would end the box's own testing of the model
				b.play(c.reply)
				b.learnNow(time.Time{})
				for range 12 {
					b.work()
					b.advance(time.Hour)
				}
			}
			if got := b.states(runLearn); got != strings.TrimSuffix(strings.Repeat(c.end+" ", slowMost), " ") {
				t.Fatalf("the learn runs: %s", got)
			}
			if _, reason := b.learnState(); c.reads != "" && reason != c.reads {
				t.Fatalf("said: %q", reason)
			}
			if after := b.modelSays(); after != before {
				t.Fatalf("about the model before:\n%s\nafter:\n%s", before, after)
			}
			if _, err := b.LookNow(context.Background(), "admin@acme.example"); err != nil {
				t.Fatalf("Look now: %v", err)
			}
		})
	}
}

func TestAModelThatFailedItsTestOrIsTooSlowForLooksDoesNotLearn(t *testing.T) {
	t.Parallel()
	refused := func(b *watchBox) {
		t.Helper()
		if _, err := b.LearnNow(context.Background(), "admin@acme.example", learnSource, time.Time{}); refusal(err) != "log_ai_stopped" {
			t.Fatalf("it learns: %v", err)
		}
		b.logs.Due = []string{learnSource}
		b.pass()
		if s := b.states(runLearn); s != "" {
			t.Fatalf("the box queued: %s", s)
		}
	}
	b := newLearnBox(t)
	b.news(time.Hour)
	b.play(reply{err: &provider.Error{Kind: provider.ErrTimeout}})
	b.pass()
	for range 6 {
		b.work()
		b.advance(time.Hour)
	}
	if said := b.modelSays(); !strings.Contains(said, stopTooSlow) {
		t.Fatal(said)
	}
	refused(b)

	b = newLearnBox(t)
	if err := b.cfg.DB.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE ai_log_run SET result = '{"caught":0,"attacks":5,"ordinary":4}' WHERE kind = 'test'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if said := b.modelSays(); !strings.Contains(said, stopNotGoodEnough) {
		t.Fatal(said)
	}
	refused(b)
}

func TestALearnRunThatEndsWellDoesNotBreakTheWatchsTwoTimeouts(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	timeout := reply{err: &provider.Error{Kind: provider.ErrTimeout}}
	b.news(time.Hour)
	b.play(timeout)
	b.pass()
	b.work()
	b.play(labelsSay(`{"labels":[]}`))
	b.learnNow(time.Time{})
	b.work()
	if s := b.states(runLearn); s != runDone {
		t.Fatal(s)
	}
	b.play(timeout)
	b.advance(retryWaits[0])
	b.work()
	if s := b.states(runWatch); s != "failed:too_slow" {
		t.Fatalf("the look: %s", s)
	}
}

func TestALookGoesBeforeALearnRun(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	ctx := context.Background()
	b.learnNow(time.Time{})
	b.advance(time.Minute)
	if _, err := b.queueLogRun(ctx, logRun{Kind: runWatch}); err != nil {
		t.Fatal(err)
	}
	r, ok, err := b.claimLogRun(ctx, nil)
	if err != nil || !ok || r.Kind != runWatch {
		t.Fatal(r.Kind, ok, err)
	}
}

func TestLearningLeavesTheWatchItsShare(t *testing.T) {
	t.Parallel()
	b := newLearnBox(t)
	ctx := context.Background()
	b.budget(2_000_000) // the watch's share is 900,000, learning's part of it 180,000
	why := func() string {
		a, err := b.logAllowance(ctx, runLearn, false)
		if err != nil {
			t.Fatal(err)
		}
		return a.Why
	}
	b.logs.Due = []string{learnSource}
	b.play(reply{text: "no labels here", in: 60_000, out: 10})
	b.pass()
	b.work()
	if got := why(); got != "" {
		t.Fatal(got)
	}
	b.advance(badAnswerWait)
	b.work() // the second try was paid too
	if got := why(); got != whyBudget {
		t.Fatalf("after two paid tries: %q", got)
	}
	if a, err := b.logAllowance(ctx, runWatch, false); err != nil || a.Why == whyBudget {
		t.Fatal(a.Why, err)
	}
	b = newLearnBox(t)
	b.budget(150_000) // a share of 67,500 has no room for a learn run and a look
	if got := why(); got != whyBudget {
		t.Fatalf("a small share: %q", got)
	}
}
