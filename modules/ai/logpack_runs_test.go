package ai

// What the runs themselves give their models: the cited lines by reference, what earlier looks rested on, who asked, and what the
// instructions say of rows without a number and of what the rules already told.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestASecondLookReadsEveryCitedLineByItsReference(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, "download of file-1 by anna", "download of file-2 by anna", "download of file-3 by anna")
	// the diary shows them to the look; the lines around, one of each shape, give none of them
	a.logs.Kept, a.logs.Page.Lines = a.logs.Page.Lines, nil
	for _, l := range a.logs.Kept {
		a.logs.Deeds = append(a.logs.Deeds, LogDeed{At: l.At, Source: l.Source, Ref: l.Ref, Text: l.Text})
	}
	a.play(watchSays("now", "data_leaving", "x", "L2", "L3", "L4"), checkSays("likely", "L1"))
	a.pass()
	a.work()
	reqs := a.requests()
	if len(reqs) < 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	second := sent(reqs[1])
	cited, _, _ := strings.Cut(second[strings.Index(second, "THE LINES IT RESTS ON"):], "\n\n")
	for i := 1; i <= 3; i++ {
		if !strings.Contains(cited, fmt.Sprintf("file-%d ", i)) {
			t.Errorf("file-%d is not among the cited lines:\n%s", i, cited)
		}
	}
}

func TestWhatAnEarlierLookRestedOnComesWithItAndNoSentenceOfAModel(t *testing.T) {
	t.Parallel()
	a := newAttacked(t, "upload of payroll by anna", "upload of plans by anna")
	a.lookAndConfirm(watchSays("today", "data_leaving", "SENTENCE-OF-THE-MODEL", "L1", "L2"), reply{})
	a.logs.Kept = a.logs.Page.Lines // still stored, though no lookup of the next look finds them
	a.now = a.now.Add(2 * time.Hour)
	a.news(20 * time.Minute)
	a.play(watchSays("no", "nothing", ""))
	a.pass()
	a.work()
	request := sent(a.requests()[0])
	_, earlier, ok := strings.Cut(request, "WHAT EARLIER LOOKS RAISED\n")
	if !ok {
		t.Fatalf("no earlier part:\n%s", request)
	}
	earlier, _, _ = strings.Cut(earlier, "\n\n")
	if strings.Contains(earlier, "Z:") || !strings.Contains(earlier, "a look raised data leaving") ||
		!strings.Contains(request, "upload of payroll") || strings.Contains(request, "SENTENCE-OF-THE-MODEL") {
		t.Errorf("earlier:\n%s", earlier)
	}
	if !strings.Contains(earlier, " upload of ") && !strings.Contains(earlier, "(line L") {
		t.Errorf("the earlier finding has no line:\n%s", earlier)
	}
}

func TestALookAPersonAskedForSaysSoWhenNothingIsNew(t *testing.T) {
	t.Parallel()
	a := newAttacked(t)
	a.logs.Waiting = nil
	a.play(watchSays("no", "nothing", ""))
	if _, err := a.queueLogRun(context.Background(), logRun{Kind: runWatch, AskedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	a.work()
	if request := sent(a.requests()[0]); !strings.Contains(request, "nothing. A person asked for this look.") {
		t.Errorf("%s", request)
	}
}

func TestTheInstructionsOfALookSayWhatToDoWithRowsAndIncidents(t *testing.T) {
	t.Parallel()
	for _, want := range []string{
		"malware covers a computer here that reached a listed address or domain",
		"A row without a number has no stored line and cannot be cited",
		"What the box already made an incident of, or an earlier look called, is known to a person: call only for what goes beyond it",
	} {
		if !strings.Contains(string(logWatchTask), want) {
			t.Errorf("the instructions do not say %q", want)
		}
	}
	if !strings.Contains(logLinesDesc, "a number matches as a whole number") {
		t.Error("the tool does not say how a number matches")
	}
}
