package logs

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func (e *env) table(q LineQuery, most, bytes int) LineTable {
	e.t.Helper()
	q.From, q.To = e.clock.Add(-24*time.Hour), *e.clock
	got, err := e.svc.TableFor(e.t.Context(), q, most, bytes)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func tableTexts(t LineTable) []string {
	out := []string{}
	for _, l := range t.Lines {
		out = append(out, l.Text)
	}
	return out
}

func TestATableHoldsEveryLineOldestFirstMasked(t *testing.T) {
	e, a, _ := searchEnv(t)
	e.ingest(a, "app: connect password=Zq7Lmp4Xv done")
	got := e.table(LineQuery{}, 100, 1<<20)
	if got.Over != "" || got.Matched != 6 || len(got.Lines) != 6 || got.Lines[0].Text != "proxy 10.0.0.1 fetched report.pdf" || got.Lines[0].Ref == "" {
		t.Fatalf("%+v", got)
	}
	if last := got.Lines[5].Text; strings.Contains(last, "Zq7Lmp4Xv") || !strings.Contains(last, maskWord) {
		t.Errorf("not masked: %q", last)
	}
	// the filter is that of a search, and a masked word is not found
	if got := e.table(LineQuery{All: []string{"saved"}}, 100, 1<<20); got.Matched != 2 || len(got.Lines) != 2 {
		t.Errorf("%v", tableTexts(got))
	}
	if got := e.table(LineQuery{All: []string{"zq7lmp4xv"}}, 100, 1<<20); got.Matched != 0 || len(got.Lines) != 0 || got.Over != "" {
		t.Errorf("%v", tableTexts(got))
	}
}

func TestATableOfTooMuchHoldsNoLineAndSaysWhatWasCounted(t *testing.T) {
	e, _, _ := searchEnv(t)
	for name, c := range map[string]struct {
		q           LineQuery
		most, bytes int
		over        string
		matched     int
		bySource    string
	}{
		"lines, no filter":   {LineQuery{}, 4, 1 << 20, overLines, 5, "[{SRV-1 3} {FW-HQ 2}]"},
		"lines, filtered":    {LineQuery{Any: []string{"fetched", "saved"}}, 3, 1 << 20, overLines, 4, "[{FW-HQ 2} {SRV-1 2}]"},
		"bytes, no filter":   {LineQuery{}, 100, 100, overBytes, 5, "[{SRV-1 3} {FW-HQ 2}]"},
		"bytes, filtered":    {LineQuery{All: []string{"saved"}}, 100, 80, overBytes, 2, "[{SRV-1 2}]"},
		"exactly the most":   {LineQuery{}, 5, 1 << 20, "", 5, "[]"},
		"exactly the matche": {LineQuery{All: []string{"saved"}}, 2, 1 << 20, "", 2, "[]"},
	} {
		got := e.table(c.q, c.most, c.bytes)
		if got.Over != c.over || got.Matched != c.matched || fmt.Sprint(got.BySource) != c.bySource || (c.over != "") != (len(got.Lines) == 0) {
			t.Errorf("%s: over %q, matched %d, by source %v, %d lines", name, got.Over, got.Matched, got.BySource, len(got.Lines))
		}
	}
}

func TestATableWhoseTimeIsUpHoldsNoLine(t *testing.T) {
	e, _, _ := searchEnv(t)
	e.svc.scanRows = 2
	e.svc.timeUp = func(step int) bool { return step == 1 }
	got := e.table(LineQuery{All: []string{"fetched"}}, 100, 1<<20)
	if got.Over != overTime || len(got.Lines) != 0 || got.Matched != 2 || fmt.Sprint(got.BySource) != "[{FW-HQ 2}]" {
		t.Errorf("%+v", got)
	}
}

func TestATableGivesEveryTriedNameAStandInOfItsOwn(t *testing.T) {
	e, a, _ := searchEnv(t)
	for _, name := range []string{"Winter2026pw", "hunter2x", "winter2026PW"} {
		e.ingest(a, fortiSignin(name, outsider, false))
	}
	got := e.table(LineQuery{All: []string{"status"}}, 100, 1<<20)
	if len(got.Lines) != 3 {
		t.Fatalf("%v", tableTexts(got))
	}
	var stand []string
	for _, l := range got.Lines {
		low := strings.ToLower(l.Text)
		if strings.Contains(low, "winter2026pw") || strings.Contains(low, "hunter2x") {
			t.Errorf("the tried name is in %q", l.Text)
		}
		for _, n := range []string{"name1", "name2", "name3"} {
			if strings.Contains(l.Text, n) {
				stand = append(stand, n)
			}
		}
	}
	if !slices.Equal(stand, []string{"name1", "name2", "name1"}) {
		t.Errorf("stand-ins %v in %v", stand, tableTexts(got))
	}
	// a search does not find a name through its stand-in, and a page of lines stays as it was
	if got := e.table(LineQuery{All: []string{"name1"}}, 100, 1<<20); got.Matched != 0 {
		t.Errorf("%v", tableTexts(got))
	}
	if p := e.lines(LineQuery{All: []string{"status"}}); !strings.Contains(p.Lines[0].Text, unnamed) {
		t.Errorf("%v", pageTexts(p))
	}
}
