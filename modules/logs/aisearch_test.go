package logs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/logs/story"
)

func (e *env) lines(q LineQuery) LinePage {
	e.t.Helper()
	if q.From.IsZero() {
		q.From = e.clock.Add(-24 * time.Hour)
	}
	if q.To.IsZero() {
		q.To = *e.clock
	}
	got, err := e.svc.LinesFor(e.t.Context(), q)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func pageTexts(p LinePage) []string {
	out := []string{}
	for _, l := range p.Lines {
		out = append(out, l.Text)
	}
	return out
}

// searchEnv is two sources with a line a minute.
func searchEnv(t *testing.T) (*env, Source, Source) {
	t.Helper()
	e := newEnv(t)
	a := e.add("FW-HQ", "192.168.10.1")
	b := e.addKind("linux-rsyslog", "SRV-1", "192.168.10.2")
	for _, x := range []struct {
		src  Source
		text string
	}{
		{a, "proxy 10.0.0.1 fetched report.pdf"},
		{a, "proxy 10.0.0.10 fetched report.pdf"},
		{b, "app[1]: bob at 10.0.0.1:443 saved the file"},
		{b, "app[1]: bobby saved the file"},
		{b, "app[1]: connection 10.0.0.2 closed"},
	} {
		e.advance(time.Minute)
		e.ingest(x.src, x.text)
	}
	return e, a, b
}

func TestLinesForAnswersTheNewestFirstWithWhatItSearched(t *testing.T) {
	e, a, _ := searchEnv(t)
	got := e.lines(LineQuery{Limit: 2})
	if got.Matched != 5 || !got.More || got.Cut || len(got.Lines) != 2 || got.Lines[0].Text != "app[1]: connection 10.0.0.2 closed" || got.Lines[0].Source != "SRV-1" {
		t.Errorf("%+v", got)
	}
	if got.Lines[0].Ref == "" || !got.From.Equal(e.clock.Add(-24*time.Hour)) || !got.To.Equal(*e.clock) {
		t.Errorf("ref %q range %v %v", got.Lines[0].Ref, got.From, got.To)
	}
	old := e.lines(LineQuery{Limit: 1, Oldest: true, Sources: []string{a.ID}})
	if old.Matched != 2 || old.Lines[0].Text != "proxy 10.0.0.1 fetched report.pdf" {
		t.Errorf("oldest %+v", old)
	}
}

func TestLinesForMatchesAnAddressOrAnAccountAsAWholeWord(t *testing.T) {
	e, _, b := searchEnv(t)
	e.ingest(e.add("FW-2", "192.168.10.3"), fortiSignin("bob", "10.0.0.9", true))
	e.storyStep() // bob is now an account seen signing in
	for _, c := range []struct {
		q    LineQuery
		want int
	}{
		{LineQuery{All: []string{"10.0.0.1"}}, 2},
		{LineQuery{All: []string{"10.0.0.1", "saved"}}, 1},
		{LineQuery{Any: []string{"10.0.0.10", "10.0.0.2"}}, 2},
		{LineQuery{All: []string{"fetched"}, None: []string{"10.0.0.1"}}, 1},
		{LineQuery{All: []string{"BOB"}}, 2}, // the account, not bobby
		{LineQuery{All: []string{"bobb"}}, 1},
		{LineQuery{Regex: `saved the \w+`}, 2},
		{LineQuery{Regex: `10\.0\.0\.\d+`, Sources: []string{b.ID}}, 2},
	} {
		if got := e.lines(c.q); got.Matched != c.want {
			t.Errorf("%+v: %d %v, want %d", c.q, got.Matched, pageTexts(got), c.want)
		}
	}
}

func TestLinesForCannotBeUsedToGuessWhatIsMasked(t *testing.T) {
	e, a, _ := searchEnv(t)
	e.ingest(a, "app: connect password=Zq7Lmp4Xv done")
	e.ingest(a, fortiSignin("Winter2026pw", outsider, false))
	for _, q := range []LineQuery{{All: []string{"zq7"}}, {Regex: "Zq7Lm"}, {All: []string{"winter2026pw"}}, {Regex: "(?i)winter2026"}} {
		if got := e.lines(q); got.Matched != 0 {
			t.Errorf("%+v found %v", q, pageTexts(got))
		}
	}
	all := e.lines(LineQuery{All: []string{"status"}})
	if all.Matched != 1 || strings.Contains(all.Lines[0].Text, "Winter2026pw") || !strings.Contains(all.Lines[0].Text, unnamed) {
		t.Errorf("%v", pageTexts(all))
	}
	if got := e.lines(LineQuery{All: []string{"connect password"}, None: []string{"zq7lmp4xv"}}); got.Matched != 1 {
		t.Errorf("a masked word left a line out: %v", pageTexts(got))
	}
}

func TestLinesForSaysWhichSourcesKeepNoLines(t *testing.T) {
	e, a, b := searchEnv(t)
	e.save(a, false)
	got := e.lines(LineQuery{Sources: []string{a.ID, b.ID}})
	if len(got.NotSaved) != 1 || got.NotSaved[0] != "FW-HQ" {
		t.Errorf("%+v", got.NotSaved)
	}
}

func TestLinesForRefusesWhatItCannotSearch(t *testing.T) {
	e, _, _ := searchEnv(t)
	now := *e.clock
	for name, q := range map[string]LineQuery{
		"no range":   {},
		"reversed":   {From: now, To: now.Add(-time.Hour)},
		"bad regex":  {From: now.Add(-time.Hour), To: now, Regex: "("},
		"long regex": {From: now.Add(-time.Hour), To: now, Regex: strings.Repeat("a", 201)},
		"many words": {From: now.Add(-time.Hour), To: now, Any: []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}},
	} {
		if _, err := e.svc.LinesFor(t.Context(), q); code(err) != "bad_search" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLinesForSaysHowFarItGotWhenTheTimeIsUp(t *testing.T) {
	e, _, _ := searchEnv(t)
	e.svc.scanRows = 2
	e.svc.timeUp = func(step int) bool { return step == 1 }
	got := e.lines(LineQuery{All: []string{"saved"}})
	if !got.Cut || got.Matched != 1 || !got.From.After(e.clock.Add(-24*time.Hour)) {
		t.Errorf("%+v", got)
	}
	got = e.lines(LineQuery{All: []string{"fetched"}, Oldest: true})
	if !got.Cut || got.Matched != 2 || !got.To.Before(*e.clock) {
		t.Errorf("oldest %+v", got)
	}
}

func TestACountWithoutWordsSaysHowFarItGotWhenTheTimeIsUp(t *testing.T) {
	e, a, _ := searchEnv(t)
	e.advance(26 * time.Hour)
	e.ingest(a, "a line of the next day")
	e.svc.timeUp = func(step int) bool { return step == 1 } // only the newest day is counted
	q := LineQuery{From: e.clock.Add(-48 * time.Hour)}
	got := e.lines(q)
	if !got.Cut || got.Matched != 1 || len(got.Lines) != 1 || !got.From.Equal(e.clock.Add(-24*time.Hour)) {
		t.Errorf("%+v", got)
	}
	q.To, q.Oldest = *e.clock, true
	got = e.lines(q)
	if !got.Cut || got.Matched != 5 || !got.To.Equal(e.clock.Add(-24*time.Hour)) {
		t.Errorf("oldest %+v", got)
	}
	c, err := e.svc.CountLines(t.Context(), LineQuery{From: q.From, To: q.To}, "source")
	if err != nil || !c.Cut || c.Total != 1 {
		t.Errorf("%+v %v", c, err)
	}
}

func TestLinesAndCountsIncludeBothEndsOfTheRangeOnce(t *testing.T) {
	e, a, _ := searchEnv(t)
	first := e.clock.Add(-4 * time.Minute)
	e.advance(24*time.Hour - 4*time.Minute) // a line lies exactly a day before the end
	got := e.lines(LineQuery{From: first, Limit: 1})
	c, err := e.svc.CountLines(t.Context(), LineQuery{From: first, To: *e.clock}, "source")
	if got.Matched != 5 || err != nil || c.Total != 5 {
		t.Errorf("%+v %+v %v", got, c, err)
	}
	if only := e.lines(LineQuery{From: first, To: first, Sources: []string{a.ID}}); only.Matched != 1 || len(only.Lines) != 1 {
		t.Errorf("%+v", only)
	}
}

func TestLinesForTakesPercentAndUnderscoreAsThemselves(t *testing.T) {
	e, a, _ := searchEnv(t)
	e.ingest(a, "disk 100% full on vol_1!", "disk 1000 full on volx1")
	for _, w := range []string{"100%", "VOL_1", "1!"} {
		if got := e.lines(LineQuery{All: []string{w}}); got.Matched != 1 {
			t.Errorf("%q: %v", w, pageTexts(got))
		}
	}
}

func TestAPersonNeverWaitsForTheWatchNorThePageForEither(t *testing.T) {
	e, _, _ := searchEnv(t)
	for range MaxSearches {
		e.svc.searchSem <- struct{}{}
	}
	e.svc.aiSearch[0] <- struct{}{} // the watch is searching
	if got := e.lines(LineQuery{Person: true}); got.Matched != 5 {
		t.Errorf("%+v", got)
	}
}

func TestLinesPastTheirTimeAreNotShown(t *testing.T) {
	e, a, _ := searchEnv(t)
	e.keepDays(1)
	e.advance(24 * time.Hour)
	got := e.lines(LineQuery{From: e.clock.Add(-48 * time.Hour), Sources: []string{a.ID}})
	if len(got.Lines) != 0 {
		t.Errorf("%v", pageTexts(got))
	}
}

func TestCountLinesByTimeSourceAndPattern(t *testing.T) {
	e, _, _ := searchEnv(t)
	q := LineQuery{From: e.clock.Add(-time.Hour), To: *e.clock}
	count := func(q LineQuery, by string) LineCounts {
		t.Helper()
		got, err := e.svc.CountLines(t.Context(), q, by)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	bySource := count(q, "source")
	if bySource.Total != 5 || !slices.Equal(bySource.Rows, []CountRow{{"SRV-1", 3}, {"FW-HQ", 2}}) {
		t.Errorf("%+v", bySource)
	}
	if byHour := count(q, "hour"); len(byHour.Rows) != 1 || byHour.Rows[0].Key != "2026-11-09 10:00" || byHour.Rows[0].N != 5 {
		t.Errorf("%+v", byHour)
	}
	if byMinute := count(q, "minute"); len(byMinute.Rows) != 5 {
		t.Errorf("%+v", byMinute)
	}
	if byDay := count(q, "day"); len(byDay.Rows) != 1 || byDay.Rows[0].Key != "2026-11-09" {
		t.Errorf("%+v", byDay)
	}
	q.Regex = `(10\.0\.0\.\d+)`
	if byGroup := count(q, "group"); byGroup.Total != 4 || byGroup.Rows[0] != (CountRow{"10.0.0.1", 2}) {
		t.Errorf("%+v", byGroup)
	}
	q.Regex, q.All = "", []string{"saved"}
	if words := count(q, "source"); words.Total != 2 {
		t.Errorf("%+v", words)
	}
	if _, err := e.svc.CountLines(t.Context(), LineQuery{From: q.From, To: q.To, Regex: "x"}, "group"); code(err) != "bad_search" {
		t.Errorf("no group: %v", err)
	}
	if _, err := e.svc.CountLines(t.Context(), q, "weekday"); code(err) != "bad_search" {
		t.Errorf("unknown: %v", err)
	}
}

func TestCountLinesKeepsTheLargestFiftyAndCountsTheOthers(t *testing.T) {
	e, a, _ := searchEnv(t)
	for i := range 60 {
		e.ingest(a, fmt.Sprintf("key=v%d x", i))
	}
	e.ingest(a, "key=v3 x")
	got, err := e.svc.CountLines(t.Context(), LineQuery{From: e.clock.Add(-time.Hour), To: *e.clock, Regex: `key=(\w+)`}, "group")
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 61 || len(got.Rows) != 50 || got.Others != 10 || got.Rows[0] != (CountRow{"v3", 2}) {
		t.Errorf("%d rows, %d others, %d total, %+v", len(got.Rows), got.Others, got.Total, got.Rows[:2])
	}
}

func TestAroundReadsOneLineOfEachShapeNearEachMoment(t *testing.T) {
	e := newEnv(t)
	a := e.add("FW-HQ", "192.168.10.1")
	b := e.addKind("linux-rsyslog", "SRV-1", "192.168.10.2")
	send := func(src Source, minute int, text string) {
		*e.clock = t0.Add(time.Duration(minute) * time.Minute)
		e.ingest(src, text)
	}
	send(a, 0, "too early 1")
	send(a, 3, "heartbeat ok 1")
	send(a, 4, "heartbeat ok 2")
	send(b, 5, "app: 10.0.0.7 read a file")
	send(b, 6, "app: unrelated thing")
	send(a, 10, "change made now")
	send(a, 12, "after it")
	send(a, 13, "too late")
	*e.clock = t0.Add(time.Hour)
	at := t0.Add(10 * time.Minute)
	got, err := e.svc.Around(t.Context(), []Moment{{SourceID: a.ID, At: at, Who: Who{Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.7")}}}}, 40)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"heartbeat ok 2", "app: 10.0.0.7 read a file", "change made now", "after it"}
	if !slices.Equal(pageTexts(got), want) {
		t.Errorf("%v, want %v", pageTexts(got), want)
	}
	two, err := e.svc.Around(t.Context(), []Moment{{SourceID: a.ID, At: at}, {SourceID: b.ID, At: t0.Add(6 * time.Minute)}}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(two.Lines) != 2 || two.Lines[0].SourceID == two.Lines[1].SourceID {
		t.Errorf("the limit is shared: %v", pageTexts(two))
	}
}

// A password is often typed where the name goes: a name that was only refused is hidden, however the device writes its fields.
func TestANameThatWasOnlyRefusedIsHiddenHoweverItIsWritten(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	src := e.addKind("syslog-generic", "GATE", "192.168.10.9")
	r, err := e.svc.newReader(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`<134>gate gated: login failed user=%s from=45.9.1.1`,
		`<134>gate gated: login failed user="%s" from=45.9.1.1`,
		`<134>gate gated: login failed, user: '%s' from 45.9.1.1`,
		`<134>{"event":"login","result":"failed","user":"%s","ip":"45.9.1.1"}`,
		`<134>{"event": "login", "result": "failed", "ip": "45.9.1.1", "username": "%s"}`,
		`<134>gate gated: login failed srcuser=%s from=45.9.1.1`,
	} {
		for _, typed := range []string{"S3cret!pw", "Winter;2024!", "a,b<c>d"} {
			if got, want := r.masked(src.ID, fmt.Sprintf(line, typed)), fmt.Sprintf(line, unnamed); got != want {
				t.Errorf("a model would read\n%s, want\n%s", got, want)
			}
		}
	}
}

func TestAboutReadsWhatWasStoredThenTheLinesThatNameThem(t *testing.T) {
	e := newEnv(t)
	a := e.add("FW-HQ", "192.168.10.1")
	e.ingest(a, fortiSignin("carol", "10.0.0.7", true))
	e.advance(time.Minute)
	for i := range 10 {
		e.ingest(a, fmt.Sprintf("flow from 10.0.0.7 bytes %d", i))
	}
	e.ingest(a, "flow from 10.0.0.70 bytes 1", "note about carol", "note about carolina", "note about 192.168.10.1")
	got, err := e.svc.About(t.Context(), Who{Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.7")}, Accounts: []string{"carol"}}, t0.Add(-time.Hour), *e.clock, 50)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(pageTexts(got), "\n")
	if !strings.Contains(all, "Admin login successful") || !strings.Contains(all, "note about carol") || strings.Contains(all, "carolina") || strings.Contains(all, "10.0.0.70") {
		t.Errorf("%s", all)
	}
	if n := strings.Count(all, "flow from 10.0.0.7 bytes"); n != aboutPerShape {
		t.Errorf("%d flows of one shape", n)
	}
	// The log's sender is nobody to read about.
	none, err := e.svc.About(t.Context(), Who{Addresses: []netip.Addr{netip.MustParseAddr("192.168.10.1")}}, t0.Add(-time.Hour), *e.clock, 50)
	if err != nil || len(none.Lines) != 0 {
		t.Errorf("sender: %v %v", pageTexts(none), err)
	}
}

func TestTheSourcesAsAModelSeesThem(t *testing.T) {
	e := newEnv(t)
	on := false
	e.svc.cfg.ModuleOn = func() bool { return on }
	ready := func() string {
		why, err := e.svc.Ready(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return why
	}
	if ready() != "The Logs module is off." {
		t.Errorf("%q", ready())
	}
	on = true
	if ready() != "No log source sends lines yet." {
		t.Errorf("%q", ready())
	}
	a := e.add("FW-HQ", "192.168.10.1")
	e.ingest(a, "one")
	e.advance(time.Hour)
	e.ingest(a, "two")
	if ready() != "" {
		t.Errorf("%q", ready())
	}
	got, err := e.svc.ReadSources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "FW-HQ" || got[0].Kind != "fortigate" || got[0].Lines24h != 2 || !got[0].Saved || !got[0].First.Equal(t0) || !got[0].Last.Equal(*e.clock) {
		t.Errorf("%+v", got)
	}
	e.save(a, false)
	if ready() != "No log source keeps its lines, so none can be read." {
		t.Errorf("%q", ready())
	}
}

func TestTheDiaryAsAModelReadsIt(t *testing.T) {
	e := newEnv(t)
	a := e.add("FW-HQ", "192.168.10.1")
	e.ingest(a, fortiSignin("carol", "10.0.0.7", true))
	e.advance(time.Minute)
	e.ingest(a, fortiSignin("Winter2026pw", outsider, false))
	e.advance(time.Minute)
	e.ingest(a, fortiNewAdmin("carol", "10.0.0.7", "support2"))
	e.storyStep()
	all, err := e.svc.Deeds(t.Context(), Who{}, t0.Add(-time.Hour), *e.clock, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || !strings.Contains(all[0].Text, "support2") || !all[0].Weighty || !all[0].Incident || all[0].Ref == "" || all[0].Source != "FW-HQ" {
		t.Fatalf("%+v", all)
	}
	if strings.Contains(all[1].Text, "Winter2026pw") || !strings.Contains(all[1].Text, "names not known here") {
		t.Errorf("%q", all[1].Text)
	}
	mine, err := e.svc.Deeds(t.Context(), Who{Accounts: []string{"ACME\\Carol"}}, t0.Add(-time.Hour), *e.clock, 10)
	if err != nil || len(mine) != 2 {
		t.Errorf("%+v %v", mine, err)
	}
}

func TestAStoryAsAModelReadsIt(t *testing.T) {
	e, src, p := storyEnv(t)
	var handled Handled
	e.svc.learn = time.Second // the source is learned: its sign-ins are asked about
	e.svc.cfg.Handled = func(context.Context, string) (Handled, error) { return handled, nil }
	for range 6 {
		e.ingest(src, fortiSignin("Winter2026pw", outsider, false))
	}
	e.advance(time.Minute)
	e.ingest(src, fortiSignin("admin", outsider, true))
	e.storyStep()
	var id string
	for _, v := range p.got {
		if v.Account == "admin" {
			id = v.Story
		}
	}
	got, found, err := e.svc.ReadStory(t.Context(), id)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	if got.Level != "critical" && got.Level != "high" || got.Title == "" || got.Rev == 0 || got.Noticed || got.Handled != "" || got.Lost {
		t.Errorf("%+v", got)
	}
	if len(got.Steps) < 2 || got.Steps[len(got.Steps)-1].Ref == "" || got.Steps[len(got.Steps)-1].Who.Accounts[0] != "admin" {
		t.Errorf("steps %+v", got.Steps)
	}
	for _, st := range got.Steps {
		if strings.Contains(st.Text, "Winter2026pw") {
			t.Errorf("a name only tried: %q", st.Text)
		}
	}
	if !strings.Contains(got.Question, "admin") {
		t.Errorf("question %q", got.Question)
	}

	handled = Handled{Resolved: *e.clock}
	q := StoryQuestion{Kind: story.AskSignin, Account: "admin", Address: outsider, SourceID: src.ID}
	if err := e.svc.answered(t.Context(), events.Event{Name: EventIncidentAnswered, Data: AnswerEvent{Incident: "in-1", Story: id, Answer: story.AnswerYes, Remember: "address",
		By: "anna@acme.example", Question: q}}); err != nil {
		t.Fatal(err)
	}
	e.storyStep()
	got, _, err = e.svc.ReadStory(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Question != "" || got.Handled != "resolved by a person on 9 Nov" || len(got.Known) != 1 || !strings.Contains(got.Known[0], outsider) {
		t.Errorf("question %q handled %q known %q", got.Question, got.Handled, got.Known)
	}
	for _, st := range got.Steps {
		if strings.Contains(st.Text, "anna@acme.example") {
			t.Errorf("who answered: %q", st.Text)
		}
	}
	list, err := e.svc.ReadStories(t.Context(), e.clock.Add(-time.Hour), 10)
	if err != nil || len(list) == 0 || !slices.ContainsFunc(list, func(s StoryRead) bool { return s.ID == id }) {
		t.Errorf("%+v %v", list, err)
	}
	if _, found, err := e.svc.ReadStory(t.Context(), "st-none-a1"); found || err != nil {
		t.Error(found, err)
	}
}

func TestAStoryOfAFindingSaysSoAndWhatWasOnlyCounted(t *testing.T) {
	e, src, _ := storyEnv(t)
	ref := e.sent(src, fortiUpload("10.0.0.5", "1.1.1.1"))
	id := e.notice(finding("run-1", "data_leaving", "high", ref)).Story
	e.storyStep()
	if err := e.svc.volumeExec(t.Context(), `INSERT INTO logs_sec_quota (hour, source_id, class, kept, over) VALUES (?, ?, 'refused', 500, 3)`,
		e.clock.Unix()/3600, src.ID); err != nil {
		t.Fatal(err)
	}
	got, _, err := e.svc.ReadStory(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Noticed || !got.Lost || got.Question != "Is this expected?" {
		t.Errorf("%+v", got)
	}
}

// save sets whether a source keeps its lines.
func (e *env) save(src Source, keep bool) {
	e.t.Helper()
	if _, err := e.svc.SetPolicy(e.t.Context(), "admin@acme.example", src.ID, Policy{SaveLines: keep, KeepHours: 720}); err != nil {
		e.t.Fatal(err)
	}
}

func TestANumberMatchesAsAWholeNumber(t *testing.T) {
	e := newEnv(t)
	src := e.add("FW-HQ", "192.168.10.1")
	for _, text := range []string{"event 4625 failed", "id=4625, user", "port 54625 open", "host 10.4625 down", "pid 46251 ran", "version 4625.1 loaded", "EventID4625: logon"} {
		e.advance(time.Second)
		e.ingest(src, text)
	}
	for _, c := range []struct {
		q    LineQuery
		want int
	}{
		{LineQuery{All: []string{"4625"}}, 3},
		{LineQuery{Any: []string{"4625"}}, 3},
		{LineQuery{None: []string{"4625"}}, 4},
	} {
		if got := e.lines(c.q); got.Matched != c.want {
			t.Errorf("%+v: %d %v, want %d", c.q, got.Matched, pageTexts(got), c.want)
		}
	}
}

// quietAmongBusy is a busy source and two that sent two lines each.
func quietAmongBusy(t *testing.T) (*env, []string) {
	t.Helper()
	e := newEnv(t)
	busy := e.add("BUSY", "192.168.10.1")
	a := e.add("QUIET-A", "192.168.10.2")
	b := e.add("QUIET-B", "192.168.10.3")
	for i := range 4 {
		e.advance(time.Minute)
		e.ingest([]Source{a, b}[i%2], fmt.Sprintf("quiet word %d", i))
		for range 30 {
			e.advance(time.Second)
			e.ingest(busy, "busy word")
		}
	}
	return e, []string{a.ID, b.ID, a.ID}
}

func TestSeveralSourcesAreReadEachByItsOwnIndex(t *testing.T) {
	e, sources := quietAmongBusy(t)
	for _, oldest := range []bool{false, true} {
		for _, rows := range []int{1, 2, 3, 5, 1000} { // the pieces of the walk lose and double nothing
			e.svc.scanRows = rows
			got := e.lines(LineQuery{Sources: sources, All: []string{"word"}, Oldest: oldest})
			want := []string{"quiet word 3", "quiet word 2", "quiet word 1", "quiet word 0"}
			if oldest {
				slices.Reverse(want)
			}
			if got.Matched != 4 || !slices.Equal(pageTexts(got), want) {
				t.Errorf("oldest %v, pieces of %d: %d %v", oldest, rows, got.Matched, pageTexts(got))
			}
			if all := e.lines(LineQuery{Sources: sources, Oldest: oldest, Limit: 3}); all.Matched != 4 || !slices.Equal(pageTexts(all), want[:3]) {
				t.Errorf("oldest %v, no word, pieces of %d: %d %v", oldest, rows, all.Matched, pageTexts(all))
			}
		}
	}
	// Every statement of the walk goes by the index of the source.
	for _, oldest := range []bool{false, true} {
		for _, query := range []string{boundarySQL(oldest, true, 10), pieceSQL(oldest, true, true, " AND "+holds), pieceSQL(oldest, true, false, "")} {
			args := slices.Repeat([]any{"x"}, strings.Count(query, "?"))
			rows, err := e.vol.Reader().QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			var plan string
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
					t.Fatal(err)
				}
				plan += detail + ";"
			}
			if err := errors.Join(rows.Err(), rows.Close()); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(plan, "logs_events_source_ts (source_id=?") || strings.Contains(plan, "TEMP B-TREE") {
				t.Errorf("%s: %s", query, plan)
			}
		}
	}
}

func TestReadingTheFirstLinesStopsWhenTheRequestIsGone(t *testing.T) {
	e, sources := quietAmongBusy(t)
	r, err := e.svc.newReader(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	n := 0
	err = e.svc.firstLines(ctx, r, LineQuery{From: t0.Add(-time.Hour), To: *e.clock, Sources: sources}, 10, func(rawLine, string) { n++ })
	if !errors.Is(err, context.Canceled) || n != 0 {
		t.Errorf("%d lines, %v", n, err)
	}
}
