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
	Page       LogLines // Lines answers with it; Matched 0 with lines is taken as their number
	Counted    LogCounts
	Deeds      []LogDeed
	StoryList  []LogStory
	Err        error
	Queries    []LogQuery
	Bys        []string
	Asked      []LogWho // by Activity
	Since      []time.Time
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

func (f *FakeLogBox) Around(context.Context, []LogMoment, int) (LogLines, error) { return f.Page, nil }

func (f *FakeLogBox) About(context.Context, LogWho, time.Time, time.Time, int) (LogLines, error) {
	return f.Page, nil
}

func (f *FakeLogBox) Activity(_ context.Context, who LogWho, _, _ time.Time, limit int) ([]LogDeed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Asked = append(f.Asked, who)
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

func (f *FakeLogBox) News(context.Context, int) ([]LogNews, int, error) { return nil, 0, nil }

func (f *FakeLogBox) NewsRead(context.Context, []int64, string) error { return nil }

func (f *FakeLogBox) Notice(context.Context, LogFinding) (LogNoticed, error) {
	return LogNoticed{}, nil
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
