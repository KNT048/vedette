package main

import (
	"context"
	"time"

	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/logs"
	"github.com/knt048/vedette/modules/notify"
)

// aiLogs is what the AI reads of the logs and how it hands a finding back to them (ai.LogBox); nil without a logs.db. The two modules
// never import each other, so this translates one set of types into the other and adds no rule of its own.
func aiLogs(d *deps) ai.LogBox {
	if d.LogsDB == nil {
		return nil
	}
	return aiLogBox{d}
}

// aiLogBox builds nothing of its own: the logs service is made on the first call, from a copy of the deps, and the ai module is made
// before they are all set.
type aiLogBox struct{ d *deps }

func (b aiLogBox) svc() *logs.Service { return logsService(*b.d) }

func (b aiLogBox) Ready(ctx context.Context) (string, error) { return b.svc().Ready(ctx) }

func (b aiLogBox) Sources(ctx context.Context) ([]ai.LogSourceInfo, error) {
	list, err := b.svc().ReadSources(ctx)
	return translated(list, func(x logs.ReadSource) ai.LogSourceInfo { return ai.LogSourceInfo(x) }), err
}

func (b aiLogBox) Lines(ctx context.Context, q ai.LogQuery) (ai.LogLines, error) {
	p, err := b.svc().LinesFor(ctx, logs.LineQuery(q))
	return aiLogPage(p), err
}

func (b aiLogBox) Count(ctx context.Context, q ai.LogQuery, by string) (ai.LogCounts, error) {
	c, err := b.svc().CountLines(ctx, logs.LineQuery(q), by)
	return ai.LogCounts{Rows: translated(c.Rows, func(r logs.CountRow) ai.LogCount { return ai.LogCount(r) }),
		Others: c.Others, Total: c.Total, From: c.From, To: c.To, Cut: c.Cut, NotSaved: c.NotSaved}, err
}

func (b aiLogBox) Table(ctx context.Context, q ai.LogQuery, most, bytes int) (ai.LogTable, error) {
	t, err := b.svc().TableFor(ctx, logs.LineQuery(q), most, bytes)
	return ai.LogTable{Lines: translated(t.Lines, func(l logs.ReadLine) ai.LogLine { return ai.LogLine(l) }), Matched: t.Matched,
		From: t.From, To: t.To, Over: t.Over, NotSaved: t.NotSaved,
		BySource: translated(t.BySource, func(r logs.CountRow) ai.LogCount { return ai.LogCount(r) })}, err
}

func (b aiLogBox) Around(ctx context.Context, moments []ai.LogMoment, limit int) (ai.LogLines, error) {
	p, err := b.svc().Around(ctx, translated(moments, func(m ai.LogMoment) logs.Moment {
		return logs.Moment{SourceID: m.SourceID, Who: logs.Who(m.Who), At: m.At}
	}), limit)
	return aiLogPage(p), err
}

func (b aiLogBox) Stored(ctx context.Context, refs []string) (ai.LogLines, error) {
	p, err := b.svc().Stored(ctx, refs)
	return aiLogPage(p), err
}

func (b aiLogBox) About(ctx context.Context, who ai.LogWho, from, to time.Time, limit int) (ai.LogLines, error) {
	p, err := b.svc().About(ctx, logs.Who(who), from, to, limit)
	return aiLogPage(p), err
}

func (b aiLogBox) Activity(ctx context.Context, who ai.LogWho, from, to time.Time, limit int) ([]ai.LogDeed, error) {
	list, err := b.svc().Deeds(ctx, logs.Who(who), from, to, limit)
	return translated(list, func(x logs.Deed) ai.LogDeed { return ai.LogDeed(x) }), err
}

func (b aiLogBox) Story(ctx context.Context, id string) (ai.LogStory, bool, error) {
	v, ok, err := b.svc().ReadStory(ctx, id)
	return aiLogStory(v), ok, err
}

func (b aiLogBox) Stories(ctx context.Context, since time.Time, limit int) ([]ai.LogStory, error) {
	list, err := b.svc().ReadStories(ctx, since, limit)
	return translated(list, aiLogStory), err
}

// Others are notify's incidents that are no stories; none while notify is off.
func (b aiLogBox) Others(ctx context.Context, since time.Time, limit int) ([]ai.LogOther, error) {
	if b.d.Reg != nil && !b.d.Reg.Enabled(notify.ModuleID) {
		return nil, nil
	}
	list, err := newNotify(b.d).OtherIncidents(ctx, since, limit)
	return translated(list, func(r notify.Raised) ai.LogOther {
		return ai.LogOther{Title: r.Title, Level: string(r.Severity), First: r.First, Last: r.Last, Open: r.Open}
	}), err
}

func (b aiLogBox) News(ctx context.Context, limit int) ([]ai.LogNews, int, error) {
	list, waiting, err := b.svc().News(ctx, limit)
	return translated(list, func(n logs.News) ai.LogNews {
		return ai.LogNews{ID: n.ID, Kind: n.Kind, SourceID: n.SourceID, Source: n.Source, At: n.At, Text: n.Text, Count: n.Count,
			Line: ai.LogLine(n.Line), Who: ai.LogWho(n.Who)}
	}), waiting, err
}

func (b aiLogBox) NewsRead(ctx context.Context, ids []int64, run string) error {
	return b.svc().NewsRead(ctx, ids, run)
}

func (b aiLogBox) Notice(ctx context.Context, f ai.LogFinding) (ai.LogNoticed, error) {
	told, err := b.svc().Notice(ctx, logs.Finding(f))
	return ai.LogNoticed(told), err
}

func (b aiLogBox) LearnDue(ctx context.Context) ([]string, error) { return b.svc().LearnDue(ctx) }

func (b aiLogBox) Learnable(ctx context.Context, source string) error {
	return b.svc().Learnable(ctx, source)
}

func (b aiLogBox) LabelPack(ctx context.Context, source string, since time.Time) (ai.LogPack, error) {
	p, err := b.svc().LabelPack(ctx, source, since)
	return ai.LogPack{Source: p.Source, Kind: p.Kind, Since: p.Since, Lines: translated(p.Lines, func(l logs.ReadLine) ai.LogLine { return ai.LogLine(l) })}, err
}

func (b aiLogBox) Learn(ctx context.Context, source string, labels []ai.LogLabel) (ai.LogLearnt, error) {
	got, err := b.svc().Learn(ctx, source, translated(labels, func(l ai.LogLabel) logs.LineLabel { return logs.LineLabel(l) }))
	return ai.LogLearnt(got), err
}

func aiLogPage(p logs.LinePage) ai.LogLines {
	return ai.LogLines{Lines: translated(p.Lines, func(l logs.ReadLine) ai.LogLine { return ai.LogLine(l) }),
		Matched: p.Matched, From: p.From, To: p.To, Cut: p.Cut, NotSaved: p.NotSaved}
}

func aiLogStory(v logs.StoryRead) ai.LogStory {
	return ai.LogStory{ID: v.ID, Level: v.Level, Title: v.Title, What: v.What, First: v.First, Last: v.Last, Rev: v.Rev, MoreSteps: v.MoreSteps,
		Steps: translated(v.Steps, func(x logs.StepRead) ai.LogStep {
			return ai.LogStep{Key: x.Key, At: x.At, Level: x.Level, Text: x.Text, Source: x.Source, Ref: x.Ref, Who: ai.LogWho(x.Who)}
		}),
		Question: v.Question, Handled: v.Handled, Noticed: v.Noticed, Known: v.Known, Lost: v.Lost}
}

func translated[A, B any](in []A, one func(A) B) []B {
	out := make([]B, len(in))
	for i, x := range in {
		out[i] = one(x)
	}
	return out
}
