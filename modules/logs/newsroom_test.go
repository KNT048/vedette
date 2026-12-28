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

// The room may never be used up by what a writer puts around an attack: whatever they send before it, after it or on both sides.
func TestAFloodOfKindsNeitherKeepsAnAttackOutNorPushesItOut(t *testing.T) {
	for _, n := range []int{25, 60, 180} {
		for name, c := range map[string]struct {
			before, after  int
			looks, midnigt bool
		}{
			"before": {before: n}, "after": {after: n}, "both sides": {before: n, after: n},
			"both sides, two looks":       {before: n, after: n, looks: true},
			"both sides, across midnight": {before: n, after: n, midnigt: true},
		} {
			t.Run(fmt.Sprintf("%d %s", n, name), func(t *testing.T) {
				e := newEnv(t)
				src := e.warmSource("syslog-generic", "192.168.10.9")
				if c.midnigt {
					*e.clock = e.clock.UTC().Truncate(24 * time.Hour).Add(24*time.Hour - time.Duration(c.before)*time.Second - time.Second)
				}
				e.junk(src, 0, c.before)
				e.detectNews()
				if c.looks {
					e.drainNews(t)
				}
				e.advance(time.Second)
				e.feed(src, shell, 1)
				e.detectNews()
				e.junk(src, 1000, c.after)
				e.detectNews()
				e.detectNews() // what was pushed out is not found and counted again
				items := e.allNews()
				if !newsHolding(items, "shell.php") {
					t.Errorf("the attack is not in the news")
				}
				all := c.before + c.after + 1
				if c.looks {
					all = c.after + 1 + max(c.before-100, 0) // drainNews reads the oldest 100
				}
				rows, more, _ := moreOf(items)
				if listed := len(items) - rows; listed != min(all, maxWaitingSource) || more != all-listed {
					t.Errorf("%d listed, %d not listed of %d", listed, more, all)
				}
			})
		}
	}
}

// Past the room of a source, which of the later kinds stay is drawn: the first and the newest stay, and the others that stay are from
// anywhere in between, so that no number of kinds after an attack is sure to push it out.
func TestWhatGivesWayPastTheRoomIsNotChosenByPosition(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	const sent = 900
	e.junk(src, 0, sent)
	e.detectNews()
	items := e.allNews()
	there := func(i int) bool { return newsHolding(items, spelled(i)+" said") }
	for i := range keptFirst {
		if !there(i) {
			t.Fatalf("kind %d of the first is gone", i)
		}
	}
	const keptNewest = 200
	for i := sent - keptNewest; i < sent; i++ {
		if !there(i) {
			t.Fatalf("kind %d of the newest is gone", i)
		}
	}
	early, late, drawn := 0, 0, maxWaitingSource/drawnShare
	middle := sent - keptFirst - keptNewest
	for i := keptFirst; i < sent-keptNewest; i++ {
		switch {
		case !there(i):
		case i < keptFirst+middle/2:
			early++
		default:
			late++
		}
	}
	if early+late != drawn || early < drawn/5 || late < drawn/5 {
		t.Errorf("%d of the first half and %d of the second stay, %d in all want %d", early, late, early+late, drawn)
	}
	rows, more, text := moreOf(items)
	if rows != 1 || more != sent-maxWaitingSource {
		t.Errorf("%d rows of more counting %d", rows, more)
	}
	if want := strconv.Itoa(more) + " more kinds of message, new or far more frequent than usual, came from SRC-syslog-generic today and are not listed here."; text != want {
		t.Errorf("text %q, want %q", text, want)
	}
}

func TestTheCountOfWhatIsNotListedWaitsAgainAfterMoreOfIt(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	e.junk(src, 0, maxWaitingSource+200)
	e.detectNews()
	var ids []int64
	for _, n := range e.allNews() {
		ids = append(ids, n.ID)
	}
	if err := e.svc.NewsRead(t.Context(), ids, "look"); err != nil {
		t.Fatal(err)
	}
	// The source has its whole room again; what is past it is counted on the row of the day.
	e.junk(src, 1000, maxWaitingSource+moreAgain-1)
	e.detectNews()
	if rows, _, _ := moreOf(e.allNews()); rows != 0 {
		t.Errorf("the count waits before it grew by %d", moreAgain)
	}
	e.junk(src, 2000, 1)
	e.detectNews()
	if rows, more, _ := moreOf(e.allNews()); rows != 1 || more != 200+moreAgain {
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
	e.advance(time.Hour)
	e.stepAfter(src, fortiSignin("mallory", "10.9.9.9", true))
	pairs(1000, 150)
	items := e.allNews()
	if !newsHolding(items, "mallory") || !newsHolding(items, "user0 ") {
		t.Errorf("mallory or the first is not in the news")
	}
	rows, more, text := moreOf(items)
	if len(items)-rows != maxWaitingSource || more != 751-maxWaitingSource || !strings.Contains(text, "sign-ins and changes") {
		t.Errorf("%d listed, %d rows of more counting %d: %q", len(items)-rows, rows, more, text)
	}
}

func TestPastTheRoomOfAHalfTheSourceWithTheMostGivesWay(t *testing.T) {
	e := newEnv(t)
	var srcs []Source
	for i := range 6 {
		srcs = append(srcs, e.addKind("syslog-generic", fmt.Sprintf("S%d", i), fmt.Sprintf("192.168.10.%d", 20+i)))
		e.history(srcs[i], 3)
		*e.clock = t0
	}
	*e.clock = t0.Add(3*24*time.Hour + 2*time.Hour)
	for i, src := range srcs[:5] {
		e.junk(src, i*1000, 200)
	}
	e.detectNews()
	e.junk(srcs[5], 9000, 1)
	e.detectNews()
	items := e.allNews()
	rows, more, _ := moreOf(items)
	if len(items)-rows != maxWaitingNews || more != 1 || !newsHolding(items, spelled(9000)) || !newsHolding(items, spelled(0)+" said") {
		t.Errorf("%d listed, %d not, the last one listed: %v", len(items)-rows, more, newsHolding(items, spelled(9000)))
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

// When the half is full each source keeps less than its room, and a part of what it keeps is still drawn.
func TestWhatGivesWayInAFullHalfIsNotChosenByPositionEither(t *testing.T) {
	e := newEnv(t)
	var srcs []Source
	for i := range 6 {
		srcs = append(srcs, e.addKind("syslog-generic", fmt.Sprintf("S%d", i), fmt.Sprintf("192.168.10.%d", 20+i)))
		e.history(srcs[i], 3)
		*e.clock = t0
	}
	*e.clock = t0.Add(3*24*time.Hour + 2*time.Hour)
	for i, src := range srcs {
		e.junk(src, i*1000, 500)
	}
	e.detectNews()
	// Of the source read first, what stays from between its first 25 and its newest 200.
	items, middle := e.allNews(), 0
	for i := keptFirst; i < 300; i++ {
		if newsHolding(items, spelled(i)+" said") {
			middle++
		}
	}
	if middle < 10 {
		t.Errorf("%d of the middle stay", middle)
	}
}
