package logs

import (
	"slices"
	"testing"
	"time"
)

// Around says which pick of its moment each line was and serves the newest moment first; Stored reads lines by their references.

func TestAroundSaysThePickOfEachLineAndServesTheNewestMomentFirst(t *testing.T) {
	e := newEnv(t)
	a := e.addKind("linux-rsyslog", "SRV-1", "192.168.10.2")
	send := func(minute int, text string) {
		*e.clock = t0.Add(time.Duration(minute) * time.Minute)
		e.ingest(a, text)
	}
	send(0, "app: old thing happened")
	send(1, "app: old and other words here")
	send(30, "app: new thing happened")
	send(31, "app: new and other words here")
	*e.clock = t0.Add(time.Hour)
	old, recent := t0.Add(time.Minute), t0.Add(31*time.Minute)
	got, err := e.svc.Around(t.Context(), []Moment{{SourceID: a.ID, At: old}, {SourceID: a.ID, At: recent}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"app: new and other words here"}; !slices.Equal(pageTexts(got), want) {
		t.Errorf("one line for two moments: %v, want %v", pageTexts(got), want)
	}
	got, err = e.svc.Around(t.Context(), []Moment{{SourceID: a.ID, At: old}, {SourceID: a.ID, At: recent}}, 10)
	if err != nil {
		t.Fatal(err)
	}
	var picks []int
	for _, l := range got.Lines {
		picks = append(picks, l.Pick)
		want := old
		if l.At.After(t0.Add(10 * time.Minute)) {
			want = recent
		}
		if !l.Near.Equal(want) {
			t.Errorf("%q is of %v, want %v", l.Text, l.Near, want)
		}
	}
	if !slices.Equal(picks, []int{2, 1, 2, 1}) {
		t.Errorf("picks %v", picks)
	}
}

func TestStoredReadsEveryLineNamedThoughTheyLookAlike(t *testing.T) {
	e := newEnv(t)
	a := e.add("FW-HQ", "192.168.10.1")
	e.ingest(a, "download of file 1", "download of file 2", "download of file 3", "set password s3cretValue9")
	page, err := e.svc.LinesFor(t.Context(), LineQuery{From: t0.Add(-time.Hour), To: e.clock.Add(time.Hour), Oldest: true})
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, l := range page.Lines {
		refs = append(refs, l.Ref)
	}
	got, err := e.svc.Stored(t.Context(), append(refs, "not a ref", "999999."+a.ID+".1"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pageTexts(got), pageTexts(page)) || len(got.Lines) != 4 {
		t.Errorf("%v, want %v", pageTexts(got), pageTexts(page))
	}
}
