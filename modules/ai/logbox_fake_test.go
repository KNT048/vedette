package ai

// A LogBox of the tests: what a test puts in it is what a lookup finds, and it keeps what it was asked. Exported for the tests of
// package ai_test.

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

type FakeLogBox struct {
	mu         sync.Mutex
	Why        string // why the logs cannot be read; "" = they can
	SourceList []LogSourceInfo
	Page       LogLines  // Lines answers with it; Matched 0 with lines is taken as their number
	Kept       []LogLine // stored lines that only Stored finds
	Counted    LogCounts
	Tabled     LogTable
	Deeds      []LogDeed
	StoryList  []LogStory
	OtherList  []LogOther
	Err        error
	Queries    []LogQuery
	Bys        []string
	Asked      []LogWho // by Activity
	Since      []time.Time

	// What waits for a look, oldest first; NewsRead takes from it and keeps what it was told in ReadBy.
	Waiting []LogNews
	ReadBy  map[int64]string
	// What Notice was handed, and what it answers ({"told", "st-noticed", "anna"} unless set).
	Notices   []LogFinding
	Told      LogNoticed
	NoticeErr error
	Moments   [][]LogMoment // by Around
	Abouts    []LogWho
	// What LearnDue and LabelPack (by source) answer, what Learn was handed, by source, and what it answers.
	Due      []string
	Packs    map[string]LogPack
	Labels   map[string][]LogLabel
	Learnt   LogLearnt
	NotFor   map[string]error // by source: what Learnable refuses it with
	LearnErr error            // what Learn fails with
	learned  int              // how often Learn was called
	// OnActivity and OnNotice run inside those calls: a test cuts a run, or waits for one.
	OnActivity, OnNotice func()
}

func (f *FakeLogBox) Ready(context.Context) (string, error) { return f.Why, nil }

func (f *FakeLogBox) Sources(context.Context) ([]LogSourceInfo, error) { return f.SourceList, nil }

func (f *FakeLogBox) Lines(_ context.Context, q LogQuery) (LogLines, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Queries = append(f.Queries, q)
	if f.Err != nil {
		return LogLines{}, f.Err
	}
	p := f.Page
	p.Lines = slices.Clone(p.Lines)
	p.Matched = max(p.Matched, len(p.Lines))
	if q.Limit > 0 && len(p.Lines) > q.Limit {
		p.Lines = p.Lines[:q.Limit]
	}
	if p.From.IsZero() {
		p.From, p.To = q.From, q.To
	}
	return p, nil
}

func (f *FakeLogBox) Count(_ context.Context, q LogQuery, by string) (LogCounts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Queries, f.Bys = append(f.Queries, q), append(f.Bys, by)
	c := f.Counted
	if c.From.IsZero() {
		c.From, c.To = q.From, q.To
	}
	return c, f.Err
}

func (f *FakeLogBox) Around(_ context.Context, m []LogMoment, _ int) (LogLines, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Moments = append(f.Moments, m)
	return f.Page, f.Err
}

// Stored are the lines of Page, Around's included, and of Kept that the references name.
func (f *FakeLogBox) Stored(_ context.Context, refs []string) (LogLines, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	all := slices.Concat(f.Kept, f.Page.Lines)
	var p LogLines
	for _, ref := range refs {
		if i := slices.IndexFunc(all, func(l LogLine) bool { return l.Ref == ref }); i >= 0 {
			p.Lines = append(p.Lines, all[i])
		}
	}
	return p, f.Err
}

func (f *FakeLogBox) Table(_ context.Context, q LogQuery, _, _ int) (LogTable, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Queries = append(f.Queries, q)
	if f.Err != nil {
		return LogTable{}, f.Err
	}
	t := f.Tabled
	t.Lines = slices.Clone(t.Lines)
	if t.Over == "" {
		t.Matched = max(t.Matched, len(t.Lines))
	}
	if t.From.IsZero() {
		t.From, t.To = q.From, q.To
	}
	return t, nil
}

func (f *FakeLogBox) About(_ context.Context, who LogWho, _, _ time.Time, _ int) (LogLines, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Abouts = append(f.Abouts, who)
	return f.Page, f.Err
}

func (f *FakeLogBox) Activity(_ context.Context, who LogWho, _, _ time.Time, limit int) ([]LogDeed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Asked = append(f.Asked, who)
	if f.OnActivity != nil {
		f.OnActivity()
	}
	return f.Deeds[:min(len(f.Deeds), limit)], f.Err
}

func (f *FakeLogBox) Story(_ context.Context, id string) (LogStory, bool, error) {
	i := slices.IndexFunc(f.StoryList, func(s LogStory) bool { return s.ID == id })
	if i < 0 {
		return LogStory{}, false, f.Err
	}
	return f.StoryList[i], true, f.Err
}

func (f *FakeLogBox) Stories(_ context.Context, since time.Time, limit int) ([]LogStory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Since = append(f.Since, since)
	return f.StoryList[:min(len(f.StoryList), limit)], f.Err
}

func (f *FakeLogBox) Others(_ context.Context, _ time.Time, limit int) ([]LogOther, error) {
	return f.OtherList[:min(len(f.OtherList), limit)], f.Err
}

func (f *FakeLogBox) News(_ context.Context, limit int) ([]LogNews, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Waiting[:max(min(len(f.Waiting), limit), 0)]), len(f.Waiting), f.Err
}

func (f *FakeLogBox) NewsRead(_ context.Context, ids []int64, run string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ReadBy == nil {
		f.ReadBy = map[int64]string{}
	}
	for _, id := range ids {
		f.ReadBy[id] = run
	}
	f.Waiting = slices.DeleteFunc(f.Waiting, func(n LogNews) bool { return slices.Contains(ids, n.ID) })
	return f.Err
}

func (f *FakeLogBox) Notice(_ context.Context, finding LogFinding) (LogNoticed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.NoticeErr != nil {
		return LogNoticed{}, f.NoticeErr
	}
	f.Notices = append(f.Notices, finding)
	if f.OnNotice != nil {
		defer f.OnNotice()
		f.OnNotice = nil
	}
	if f.Told.Outcome == "" {
		return LogNoticed{Outcome: NoticeTold, Story: "st-noticed", Who: "anna"}, nil
	}
	return f.Told, nil
}

// LastQuery is the query of the last lookup of lines or count, its words joined, for a test to compare.
func (f *FakeLogBox) LastQuery() (LogQuery, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.Queries) == 0 {
		return LogQuery{}, ""
	}
	q := f.Queries[len(f.Queries)-1]
	return q, strings.Join(q.All, " ") + "|" + strings.Join(q.Any, " ") + "|" + strings.Join(q.None, " ")
}

func (f *FakeLogBox) LearnDue(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Due), f.Err
}

func (f *FakeLogBox) Learnable(_ context.Context, source string) error { return f.NotFor[source] }

func (f *FakeLogBox) LabelPack(_ context.Context, source string, since time.Time) (LogPack, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Since = append(f.Since, since)
	return f.Packs[source], f.Err
}

func (f *FakeLogBox) Learn(_ context.Context, source string, labels []LogLabel) (LogLearnt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Labels == nil {
		f.Labels = map[string][]LogLabel{}
	}
	f.learned++
	if f.LearnErr != nil {
		return LogLearnt{}, f.LearnErr
	}
	f.Labels[source] = labels
	return f.Learnt, f.Err
}
