package logs

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// spelled is a different word of letters for every i, so that each makes its own kind of message.
func spelled(i int) string {
	return string([]byte{'q', byte('a' + i/676%26), byte('a' + i/26%26), byte('a' + i%26), 'z'})
}

// junk sends n kinds of message never seen before, a second apart, starting with kind from.
func (e *env) junk(src Source, from, n int) {
	e.t.Helper()
	for i := from; i < from+n; i++ {
		e.advance(time.Second)
		e.feed(src, spelled(i)+": "+spelled(i)+" said hello", 1)
	}
}

func (e *env) allNews() []News {
	e.t.Helper()
	items, _, err := e.svc.News(e.t.Context(), 2000)
	if err != nil {
		e.t.Fatal(err)
	}
	return items
}

func newsHolding(items []News, what string) bool {
	for _, n := range items {
		if strings.Contains(n.Line.Text+n.Text, what) {
			return true
		}
	}
	return false
}

func moreOf(items []News) (rows, listed int, text string) {
	for _, n := range items {
		if n.Kind == "more" {
			rows, listed, text = rows+1, listed+n.Count, n.Text
		}
	}
	return rows, listed, text
}

const shell = "apache: POST /uploads/shell.php?cmd=id"

func TestAFloodOfKindsNeitherKeepsAnAttackOutNorPushesItOut(t *testing.T) {
	for name, c := range map[string]struct{ before, after int }{"flood before": {60, 0}, "flood after": {0, 60}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			src := e.warmSource("syslog-generic", "192.168.10.9")
			e.junk(src, 0, c.before)
			e.detectNews()
			e.advance(time.Minute)
			e.feed(src, shell, 1)
			e.detectNews()
			e.junk(src, 100, c.after)
			e.detectNews()
			e.detectNews() // what was pushed out is not found and counted again
			items := e.allNews()
			if !newsHolding(items, "shell.php") {
				t.Errorf("the attack is not in the news")
			}
			rows, more, text := moreOf(items)
			if len(items)-rows != 50 || rows != 1 || more != c.before+c.after+1-50 {
				t.Errorf("%d listed, %d rows of more counting %d: %q", len(items)-rows, rows, more, text)
			}
			if want := strconv.Itoa(more) + " more kinds of message, new or far more frequent than usual, came from SRC-syslog-generic today and are not listed here."; text != want {
				t.Errorf("text %q, want %q", text, want)
			}
		})
	}
}

// A flood that used up the day must not leave the attack of the evening out: a few an hour are always listed.
func TestAnAttackHoursAfterAFloodThatUsedUpTheDayIsListed(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	e.junk(src, 0, 260)
	e.detectNews()
	e.drainNews(t)
	e.advance(2 * time.Hour)
	e.junk(src, 400, 8)
	e.feed(src, shell, 1)
	e.detectNews()
	if items := e.allNews(); !newsHolding(items, "shell.php") {
		t.Errorf("the attack is not among the %d items", len(items))
	}
	e.junk(src, 500, 30)
	e.detectNews()
	items := e.allNews()
	if rows, _, _ := moreOf(items); len(items)-rows != newsPerHourPast {
		t.Errorf("%d listed in this hour, want %d", len(items)-rows, newsPerHourPast)
	}
}

func TestPastTwoHundredADayKindsAreOnlyCountedAndTheCountWaitsAgain(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	e.junk(src, 0, 210)
	e.detectNews()
	e.detectNews()
	_, more, _ := moreOf(e.allNews())
	if more != 160 {
		t.Fatalf("%d not listed, want 160", more)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_news WHERE kind <> 'more'`); n != 50 {
		t.Errorf("%d rows", n)
	}
	e.drainNews(t)
	e.junk(src, 300, 639)
	e.detectNews()
	if _, w := e.news(); w != 0 {
		t.Errorf("%d waiting before it grew five times", w)
	}
	e.junk(src, 1000, 1)
	e.detectNews()
	if rows, more, _ := moreOf(e.allNews()); rows != 1 || more != 800 {
		t.Errorf("%d rows of more counting %d", rows, more)
	}
}

func TestANewSignInIsNewsAfterAFloodAndABacklog(t *testing.T) {
	e, src := learnedSource(t)
	pairs := func(from, n int) {
		var lines []string
		for i := from; i < from+n; i++ {
			lines = append(lines, fortiSignin(fmt.Sprintf("user%d", i), fmt.Sprintf("10.1.%d.%d", i/200, i%200+1), true))
		}
		e.ingest(src, lines...)
		e.storyStep()
	}
	for day := range 4 { // nobody looks for days
		pairs(day*150, 150)
		e.advance(24 * time.Hour)
	}
	pairs(1000, 150)
	e.advance(time.Hour)
	e.stepAfter(src, fortiSignin("mallory", "10.9.9.9", true))
	items := e.allNews()
	if !newsHolding(items, "mallory") || !newsHolding(items, "user0 ") {
		t.Errorf("mallory or the first is not in the news")
	}
	rows, more, text := moreOf(items)
	if len(items)-rows != 50 || rows != 5 || more != 751-50 || !strings.Contains(text, "sign-ins and changes") {
		t.Errorf("%d listed, %d rows of more counting %d: %q", len(items)-rows, rows, more, text)
	}
}

func TestPastFiveHundredWaitingTheSourceWithTheMostGivesWay(t *testing.T) {
	e := newEnv(t)
	var srcs []Source
	for i := range 11 {
		srcs = append(srcs, e.addKind("syslog-generic", fmt.Sprintf("S%d", i), fmt.Sprintf("192.168.10.%d", 20+i)))
		e.history(srcs[i], 3)
		*e.clock = t0
	}
	*e.clock = t0.Add(3*24*time.Hour + 2*time.Hour)
	for i, src := range srcs[:10] {
		e.junk(src, i*100, 50)
	}
	e.detectNews()
	e.junk(srcs[10], 2000, 1)
	e.detectNews()
	items := e.allNews()
	rows, more, _ := moreOf(items)
	if len(items)-rows != 500 || more != 1 || !newsHolding(items, spelled(2000)) {
		t.Errorf("%d listed, %d not, the last one listed: %v", len(items)-rows, more, newsHolding(items, spelled(2000)))
	}
}

func TestNewsThatWaitedAWeekWithoutALookGoes(t *testing.T) {
	e, src := learnedSource(t)
	e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true))
	e.advance(6 * 24 * time.Hour)
	e.stepAfter(src, fortiSignin("dora", "10.0.0.8", true))
	e.advance(25 * time.Hour)
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if items := e.allNews(); len(items) != 1 || !newsHolding(items, "dora") {
		t.Errorf("news %+v", items)
	}
}

func TestAKindThatKeepsComingSaysSoAndShowsALineOfNow(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	first := e.clock.UTC().Format("2 Jan 15:04")
	e.feed(src, "app: job 1111 failed hard", 3)
	e.detectNews()
	e.drainNews(t)
	e.advance(time.Hour)
	e.feed(src, "app: job 2222 failed hard", 22)
	e.detectNews()
	items := e.allNews()
	if len(items) != 1 {
		t.Fatalf("news %+v", items)
	}
	want := "A kind of message first seen " + first + " from SRC-syslog-generic keeps coming: 25 lines so far"
	if items[0].Text != want || !strings.Contains(items[0].Line.Text, "2222") {
		t.Errorf("text %q, want %q; line %q", items[0].Text, want, items[0].Line.Text)
	}
}

func TestTheLineOfAKindIsFoundAmongManyOfOneMoment(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	batch := make([]string, 0, 301)
	for range 300 {
		batch = append(batch, "kernel: link is up")
	}
	e.ingest(src, append(batch, shell)...)
	e.detectNews()
	items := e.allNews()
	for _, n := range items {
		if strings.Contains(n.Line.Text, "shell.php") {
			return
		}
	}
	t.Errorf("no item shows the line of the attack: %+v", items)
}

func TestAKindWithoutAKeptLineShowsTheKindAndNoOtherLine(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	e.save(src, false)
	e.feed(src, "app: the backup was deleted", 1)
	e.detectNews()
	items := e.allNews()
	if len(items) != 1 || items[0].Line.Text != "" || !strings.Contains(items[0].Text, "backup") {
		t.Fatalf("news %+v", items)
	}
}
