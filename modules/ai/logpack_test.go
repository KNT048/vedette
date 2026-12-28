package ai

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// What a look and a check are given: every part has a room of its own, so a flood in one leaves the others whole.

func packSeen() *logSeen {
	return newLogSeen(JobLogDigest, time.UTC, func() time.Time { return judgeNow })
}

func longLine(ref, mark string) LogLine {
	return LogLine{Ref: ref, At: judgeNow.Add(-time.Hour), SourceID: "s", Source: "FW-HQ", Text: mark + " " + filler(500)}
}

// manyLines are n long lines that each say flood.
func manyLines(n int) []LogLine {
	out := make([]LogLine, n)
	for i := range out {
		out[i] = longLine(fmt.Sprintf("flood.%d", i), "flood")
	}
	return out
}

func manyNews(source string, n int) []LogNews {
	out := make([]LogNews, n)
	for i := range out {
		id := int64(i + 1)
		out[i] = LogNews{ID: id, Kind: NewsKind, SourceID: source, Source: source, At: judgeNow.Add(time.Duration(i-n) * time.Minute),
			Text: fmt.Sprintf("NEWS-%s-%d", source, id), Count: 1, Line: longLine(fmt.Sprintf("news-%s.%d", source, id), "sample")}
	}
	return out
}

func fullInput() watchInput {
	return watchInput{
		now: judgeNow, news: manyNews("FW-HQ", 2), waiting: 2,
		due: []LogLine{longLine("due.1", "DUE-LINE")}, around: []LogLine{longLine("ar.1", "AROUND")}, about: []LogLine{longLine("ab.1", "ABOUT")},
		diary:   []LogDeed{{At: judgeNow, Text: "DIARY anna signed in", Source: "FW-HQ", Ref: "di.1"}},
		stories: []LogStory{{ID: "st-1", Level: "high", Title: "STORY password guessed", First: judgeNow, Last: judgeNow, Handled: "resolved by a person on 9 Nov", Question: "Was this you?"}},
		others:  []LogOther{{Level: "high", Title: "OTHER cam1 connected to a listed address", First: judgeNow, Last: judgeNow, Open: true}},
		earlier: []earlierLook{{fact: "EARLIER break_in about anna"}}, devices: []string{"DEVICE NAS-1, a NAS"},
	}
}

var packMarks = []string{"NEWS-FW-HQ-1", "DUE-LINE", "AROUND", "ABOUT", "DIARY anna", "STORY password guessed", "resolved by a person on 9 Nov", "Was this you?", "high, open, ", "OTHER cam1", "EARLIER break_in", "DEVICE NAS-1"}

func wantAll(t *testing.T, text string, marks []string) {
	t.Helper()
	for _, m := range marks {
		if !strings.Contains(text, m) {
			t.Errorf("the pack lacks %q", m)
		}
	}
}

func TestAPackHoldsEveryPartAndNumbersItsLines(t *testing.T) {
	t.Parallel()
	seen := packSeen()
	text, news := watchPack(seen, fullInput())
	wantAll(t, text, packMarks)
	if fmt.Sprint(news) != "[1 2]" && fmt.Sprint(news) != "[2 1]" {
		t.Errorf("news in the pack %v", news)
	}
	if seen.cut || strings.Contains(text, "did not fit") {
		t.Errorf("nothing was left out: %s", text)
	}
	seen.show(text)
	if seen.read() != 6 { // two samples, due, around, about, diary
		t.Errorf("%d lines can be named", seen.read())
	}
	if l, ok := seen.lineOf("L1"); !ok || l.Ref == "" {
		t.Error("L1 names no line")
	}
}

func TestEachPartOfAPackKeepsItsRoomWhenAnotherIsFlooded(t *testing.T) {
	t.Parallel()
	for name, flood := range map[string]func(*watchInput){
		"news": func(in *watchInput) { in.news, in.waiting = append(in.news[:1:1], manyNews("SRV", 400)...), 401 },
		"due":  func(in *watchInput) { in.due = append(in.due, manyLines(300)...) },
		"around": func(in *watchInput) {
			in.around = append(in.around, manyLines(300)...)
		},
		"about": func(in *watchInput) { in.about = append(in.about, manyLines(300)...) },
		"diary": func(in *watchInput) {
			for i := range 500 {
				in.diary = append(in.diary, LogDeed{At: judgeNow, Text: "flood " + filler(200), Source: "FW-HQ", Ref: fmt.Sprint("d.", i)})
			}
		},
		"stories": func(in *watchInput) {
			for range 500 {
				in.stories = append(in.stories, LogStory{ID: "st-f", Level: "medium", Title: "flood " + filler(200)})
			}
		},
		"others": func(in *watchInput) {
			for range 500 {
				in.others = append(in.others, LogOther{Level: "medium", Title: "flood " + filler(200)})
			}
		},
		"earlier": func(in *watchInput) {
			for range 500 {
				in.earlier = append(in.earlier, earlierLook{fact: "flood " + filler(100)})
			}
		},
		"devices": func(in *watchInput) {
			for range 500 {
				in.devices = append(in.devices, "flood "+filler(100))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := fullInput()
			flood(&in)
			seen := packSeen()
			text, news := watchPack(seen, in)
			wantAll(t, text, packMarks)
			if n := utf8.RuneCountInString(text); n > 40_000 {
				t.Errorf("%d characters", n)
			}
			if !seen.cut {
				t.Error("the run does not know that something was left out")
			}
			if name == "news" {
				if len(news) >= 401 || !strings.Contains(text, fmt.Sprintf("%d more wait for the next look", 401-len(news))) {
					t.Errorf("%d in the pack, and what is left is not said", len(news))
				}
			} else if !strings.Contains(text, "more did not fit") {
				t.Error("what was left out is not said")
			}
		})
	}
}

func TestTheNewsThatMadeALookDueIsAlwaysInIt(t *testing.T) {
	t.Parallel()
	old := LogNews{ID: 1, Kind: NewsKind, SourceID: "old", Source: "old", At: judgeNow.Add(-5 * time.Hour), Text: "THE-DUE-NEWS"}
	items := []LogNews{old}
	for i := range 300 {
		src := fmt.Sprint("src-", i%3)
		items = append(items, LogNews{ID: int64(i + 2), Kind: NewsSpike, SourceID: src, Source: src, At: judgeNow.Add(-time.Duration(300-i) * time.Second),
			Text: "a later spike " + strings.Repeat("s", 100)})
	}
	diary := LogNews{ID: 900, Kind: NewsSignin, SourceID: "src-1", Source: "src-1", At: judgeNow.Add(-2 * time.Hour), Text: "DIARY-NEWS"}
	got := orderNews(append(items, diary))
	// the one that made the look due first; then each source in turn, what people did before the rest, the newest first
	if got[0].ID != 1 {
		t.Fatalf("first is %d", got[0].ID)
	}
	if got[1].SourceID == got[2].SourceID || got[2].SourceID == got[3].SourceID {
		t.Errorf("not by turns: %s %s %s", got[1].SourceID, got[2].SourceID, got[3].SourceID)
	}
	at := 0
	for i, n := range got {
		if n.ID == 900 {
			at = i
		}
	}
	if at < 1 || at > 3 {
		t.Errorf("the sign-in is at %d", at)
	}
	if len(got) != 302 {
		t.Errorf("%d items", len(got))
	}
}

func TestACheckPackKeepsItsPartsAndSaysWhatItLeftOut(t *testing.T) {
	t.Parallel()
	in := checkInput{now: judgeNow, head: []string{"HEAD the incident"}, cited: []LogLine{longLine("c.1", "CITED")},
		steps:  []LogStep{{Key: "a", At: judgeNow, Level: "high", Text: "STEP a password was guessed", Source: "FW-HQ", Ref: "st.1"}},
		around: manyLines(300), about: []LogLine{longLine("ab.1", "ABOUT")}, devices: []string{"DEVICE NAS-1"}, known: []string{"KNOWN anna signs in from 203.0.113.7"}}
	seen := packSeen()
	text := checkPack(seen, in)
	wantAll(t, text, []string{"HEAD", "CITED", "STEP a password", "(high)", "ABOUT", "DEVICE NAS-1", "KNOWN anna", "more did not fit"})
	if n := utf8.RuneCountInString(text); n > 40_000 || !seen.cut {
		t.Errorf("%d characters, cut %v", n, seen.cut)
	}
	// a step's own line stands under the box's sentence for it, under the same number, and is written once
	seen = packSeen()
	dup := longLine("st.1", "DUP")
	text = checkPack(seen, checkInput{now: judgeNow, steps: in.steps, around: []LogLine{dup}, about: []LogLine{dup}})
	if strings.Count(text, "DUP") != 1 || !strings.Contains(text, "STEP a password was guessed (high)\nL1 ") {
		t.Errorf("the step's line: %s", text)
	}
	seen.show(text)
	if l, ok := seen.lineOf("L1"); !ok || l.SourceID != "s" {
		t.Errorf("the number names %+v %v", l, ok)
	}
}

func TestAPackSaysHowManyNewsStillWaitBeyondWhatWasRead(t *testing.T) {
	t.Parallel()
	in := watchInput{now: judgeNow, news: manyNews("FW-HQ", 200), waiting: 1000}
	text, news := watchPack(packSeen(), in)
	if want := fmt.Sprintf("(%d more wait for the next look)", 1000-len(news)); !strings.Contains(text, want) || strings.Count(text, "more wait") != 1 {
		t.Errorf("want %q once in %s", want, text[len(text)-200:])
	}
}

// How much of a flood is not listed is said before its newest kinds, so that a pack that is full of them says it.
func TestWhatIsNotListedGoesBeforeTheKindsOfItsSource(t *testing.T) {
	t.Parallel()
	items := []LogNews{{ID: 1, Kind: NewsKind, SourceID: "a", At: at(24, 9, 0, 0)}}
	for i := range 40 {
		items = append(items, LogNews{ID: int64(i + 2), Kind: NewsKind, SourceID: "a", At: at(24, 10, i, 0)})
	}
	items = append(items, LogNews{ID: 90, Kind: NewsMore, SourceID: "a", At: at(24, 9, 30, 0), Count: 87})
	if got := orderNews(items); got[0].ID != 1 || got[1].Kind != NewsMore || len(got) != len(items) {
		t.Errorf("first %d, then %s", got[0].ID, got[1].Kind)
	}
}

// A flood after an attack does not keep its kind at the end of the queue of its source: besides the newest, every other turn takes a kind
// that the writer cannot choose.
func TestTheKindsOfASourceAreNotTakenByTimeAlone(t *testing.T) {
	t.Parallel()
	items := []LogNews{{ID: 1, Kind: NewsKind, SourceID: "a", At: at(24, 8, 0, 0)}}
	for i := range 400 {
		items = append(items, LogNews{ID: int64(i + 2), Kind: NewsKind, SourceID: "a", At: at(24, 9, i/60, i%60)})
	}
	got := orderNews(items)
	if len(got) != len(items) || got[1].ID != 401 {
		t.Fatalf("%d items, then %d", len(got), got[1].ID)
	}
	taken, old := map[int64]bool{}, 0
	for _, n := range got[1:41] {
		if n.ID <= 201 {
			old++
		}
	}
	for _, n := range got {
		taken[n.ID] = true
	}
	if old < 3 || len(taken) != len(items) {
		t.Errorf("%d of the older half among the first 40, %d different", old, len(taken))
	}
}

// Sign-ins and changes that somebody writes into a source do not keep its kinds of message out of the pack.
func TestWhatPeopleDidDoesNotPushTheKindsOfItsSourceBack(t *testing.T) {
	t.Parallel()
	items := []LogNews{{ID: 1, Kind: NewsKind, SourceID: "a", At: at(24, 8, 0, 0)}}
	for i := range 100 {
		items = append(items, LogNews{ID: int64(i + 2), Kind: NewsSignin, SourceID: "a", At: at(24, 10, i/60, i%60)})
	}
	items = append(items, LogNews{ID: 500, Kind: NewsKind, SourceID: "a", At: at(24, 9, 0, 0)},
		LogNews{ID: 501, Kind: NewsMore, SourceID: "a", At: at(24, 9, 0, 0), Count: 9})
	got := orderNews(items)
	if got[1].ID != 501 || got[2].Kind != NewsSignin || got[3].ID != 500 || len(got) != len(items) {
		t.Errorf("then %d, %s, %d", got[1].ID, got[2].Kind, got[3].ID)
	}
}
