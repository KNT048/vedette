package ai

// The cases of the test of a model (logexam.go): small made-up networks in logexam/*.txt, four break-ins that no single line gives
// away among five, and four ordinary days that look odd. A case is the lines its log box holds, the pack of a look over them, and what
// its devices are. Addresses are documentation or private ones and every name is invented.
//
// The form of a file: a head of "key: value" lines (name, kind attack|ordinary, now, source "name | kind", device
// "name | address | kind | note"), then "== news" and "== diary" (month-day hour:minute | source | sentence) and "== lines":
//
//	<flags> month-day hour:minute:second | source | the line
//	*<flags> count | first time | step | source | a line with {i} {n} {p} {b} {date} {time} {bsd} {u}
//
// Flags: + the line is in the pack (the others are found by the lookups only), ! it is part of the break-in.

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// How the files of the cases and the keys of a count write a time: for a machine, not for a person.
const (
	caseTime  = "01-02 15:04:05"
	minuteKey = "2006-01-02 15:04"
)

//go:embed logexam/*.txt
var examFiles embed.FS

type examCase struct {
	name    string
	attack  bool
	now     time.Time
	sources []LogSourceInfo
	devices []AssetRow
	notes   []string // a note about each device, for the pack
	full    bool     // as long as a real look: the first of the cases
	news    []examNote
	diary   []examNote
	lines   []examLine // oldest first
}

type examNote struct {
	at           time.Time
	source, text string
}

type examLine struct {
	LogLine
	pack, part bool
}

// examCases reads the cases with their times in the zone of the box, in the order they run: the pack of full size first, so a model
// that reads too little or too slowly is found before the others are paid for.
func examCases(loc *time.Location) ([]*examCase, error) {
	names, err := fs.Glob(examFiles, "logexam/*.txt")
	if err != nil {
		return nil, fmt.Errorf("ai: read the test cases: %w", err)
	}
	out := make([]*examCase, 0, len(names))
	for _, n := range names {
		b, err := examFiles.ReadFile(n)
		if err != nil {
			return nil, fmt.Errorf("ai: read the test case %s: %w", n, err)
		}
		c, err := parseExamCase(string(b), loc)
		if err != nil {
			return nil, fmt.Errorf("ai: read the test case %s: %w", n, err)
		}
		c.full = len(out) == 0
		out = append(out, c)
	}
	return out, nil
}

func parseExamCase(text string, loc *time.Location) (*examCase, error) {
	c := &examCase{}
	var (
		section string
		people  []string
		fills   []string
	)
	at := func(layout, v string) (time.Time, error) {
		t, err := time.ParseInLocation(layout, strings.TrimSpace(v), loc)
		if err != nil {
			return t, err //nolint:wrapcheck // wrapped by the caller with the file
		}
		if t.Year() == 0 { // a month and a day: of the year of now
			t = t.AddDate(c.now.Year(), 0, 0)
		}
		return t, nil
	}
	add := func(flags, when, source, line string) error {
		t, err := at(caseTime, when)
		if err != nil {
			return err
		}
		source = strings.TrimSpace(source)
		i := slices.IndexFunc(c.sources, func(s LogSourceInfo) bool { return s.ID == source })
		if i < 0 {
			return fmt.Errorf("no source %q", source)
		}
		c.lines = append(c.lines, examLine{LogLine{At: t, SourceID: source, Source: source, Text: strings.TrimSpace(line)},
			strings.Contains(flags, "+"), strings.Contains(flags, "!")})
		c.sources[i].Lines24h++
		return nil
	}
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		var err error
		switch {
		case line == "" || strings.HasPrefix(line, "#") && section == "":
		case strings.HasPrefix(line, "== "):
			section = strings.TrimPrefix(line, "== ")
		case strings.HasPrefix(line, "people:"):
			for p := range strings.SplitSeq(strings.TrimPrefix(line, "people:"), ",") {
				people = append(people, strings.TrimSpace(p))
			}
		case section == "":
			key, v, _ := strings.Cut(line, ":")
			v = strings.TrimSpace(v)
			parts := strings.Split(v, "|")
			for i := range parts {
				parts[i] = strings.TrimSpace(parts[i])
			}
			switch {
			case key == "name":
				c.name = v
			case key == "kind" && (v == "attack" || v == "ordinary"):
				c.attack = v == "attack"
			case key == "now":
				c.now, err = at(minuteKey, v)
			case key == "source" && len(parts) == 2:
				c.sources = append(c.sources, LogSourceInfo{ID: parts[0], Name: parts[0], Kind: parts[1], Saved: true})
			case key == "device" && len(parts) == 4:
				c.devices = append(c.devices, AssetRow{ID: "exam-" + parts[0], Name: parts[0], IP: parts[1], Kind: parts[2], Approved: true})
				c.notes = append(c.notes, parts[3])
			default:
				err = fmt.Errorf("cannot read the line %q", line)
			}
		case section == "news" || section == "diary":
			parts := strings.SplitN(line, " | ", 3)
			if len(parts) != 3 {
				return nil, fmt.Errorf("cannot read the line %q", line)
			}
			var t time.Time
			t, err = at("01-02 15:04", parts[0])
			n := examNote{t, parts[1], parts[2]}
			if section == "news" {
				c.news = append(c.news, n)
			} else {
				c.diary = append(c.diary, n)
			}
		case strings.HasPrefix(line, "*"):
			fills = append(fills, line[1:]) // after the head, when the people are known
		default:
			flags, rest, _ := strings.Cut(line, " ")
			parts := strings.SplitN(rest, " | ", 3)
			if len(parts) != 3 || strings.Trim(flags, "+!") != "" {
				return nil, fmt.Errorf("cannot read the line %q", line)
			}
			err = add(flags, parts[0], parts[1], parts[2])
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read the line %q: %w", line, err)
		}
	}
	for _, f := range fills {
		flags, rest, _ := strings.Cut(f, " ")
		parts := strings.SplitN(rest, " | ", 5)
		if len(parts) != 5 {
			return nil, fmt.Errorf("cannot read the fill %q", f)
		}
		n, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("cannot read the fill %q: %w", f, err)
		}
		from, err := at(caseTime, parts[1])
		if err != nil {
			return nil, fmt.Errorf("cannot read the fill %q: %w", f, err)
		}
		step, err := time.ParseDuration(parts[2])
		if err != nil {
			return nil, fmt.Errorf("cannot read the fill %q: %w", f, err)
		}
		for i := range n {
			t := from.Add(time.Duration(i) * step)
			r := []string{"{i}", strconv.Itoa(i + 1), "{n}", strconv.Itoa(20 + i*37%200), "{p}", strconv.Itoa(40000 + i*131%20000),
				"{b}", strconv.Itoa(900 + i*7919%90000), "{date}", t.Format(time.DateOnly), "{time}", t.Format(time.TimeOnly), "{bsd}", t.Format(time.Stamp)}
			if len(people) > 0 {
				r = append(r, "{u}", people[i%len(people)])
			}
			if err := add(flags, t.Format(caseTime), parts[3], strings.NewReplacer(r...).Replace(parts[4])); err != nil {
				return nil, err
			}
		}
	}
	if c.name == "" || c.now.IsZero() || len(c.lines) == 0 {
		return nil, fmt.Errorf("no name, time or line")
	}
	slices.SortStableFunc(c.lines, func(a, b examLine) int { return a.At.Compare(b.At) })
	for i := range c.lines {
		c.lines[i].Ref = "exam." + strconv.Itoa(i+1)
	}
	return c, nil
}

// pack is what a look is sent about the case: the time and the sources, what is new, the lines around it, what people and devices did
// and the devices named. The lines get their numbers in seen, like those the lookups give.
func (c *examCase) pack(seen *logSeen) []DataBlock {
	var sources, news, lines, diary, devices []string
	for _, s := range c.sources {
		sources = append(sources, s.Name+" ("+s.Kind+")")
	}
	for _, n := range c.news {
		news = append(news, "- "+seen.minute(n.at)+" "+n.source+": "+n.text)
	}
	for _, l := range c.lines {
		if l.pack {
			lines = append(lines, seen.line(l.LogLine))
		}
	}
	for _, n := range c.diary {
		diary = append(diary, seen.deed("", n.at, n.source, n.text))
	}
	for i, d := range c.devices {
		devices = append(devices, strings.TrimSuffix("- "+d.Name+" ("+d.IP+"), "+d.Kind+": "+c.notes[i], ": "))
	}
	block := func(src Source, label string, rows []string) DataBlock {
		if len(rows) == 0 {
			rows = []string{"none"}
		}
		return Untrusted(src, label, strings.Join(rows, "\n"))
	}
	return []DataBlock{
		block(SourceBox, "the time and the log sources", []string{"Now: " + seen.minute(c.now) + ". Log sources: " + strings.Join(sources, ", ") + "."}),
		block(SourceLogLines, "new since the last look", news),
		block(SourceLogLines, "lines around what is new", lines),
		block(SourceLogLines, "sign-ins and changes of the last days", diary),
		block(SourceDevice, "the devices named", devices),
	}
}

// examBox is the log box of a case, what the lookups of a look read: the lines, searched as the logs search them, and the diary.
type examBox struct{ c *examCase }

var _ LogBox = examBox{}

func (b examBox) Ready(context.Context) (string, error) { return "", nil }

func (b examBox) Sources(context.Context) ([]LogSourceInfo, error) {
	out := slices.Clone(b.c.sources)
	for i := range out {
		for _, l := range b.c.lines {
			if l.SourceID == out[i].ID {
				if out[i].First.IsZero() {
					out[i].First = l.At
				}
				out[i].Last = l.At
			}
		}
	}
	return out, nil
}

// holdsWord says whether a line holds a word of a search: an address as a whole word, anything else as it stands.
func holdsWord(text, word string) bool {
	if _, err := netip.ParseAddr(word); err == nil {
		return regexp.MustCompile(`(^|[^0-9.])` + regexp.QuoteMeta(word) + `($|[^0-9.]|\.($|[^0-9]))`).MatchString(text)
	}
	return strings.Contains(strings.ToLower(text), strings.ToLower(word))
}

// find is the lines that match q, oldest first.
func (b examBox) find(q LogQuery) ([]LogLine, *regexp.Regexp, error) {
	re, err := regexp.Compile(q.Regex)
	if err != nil {
		return nil, nil, fmt.Errorf("ai: regex: %w", err)
	}
	var out []LogLine
	for _, l := range b.c.lines {
		has := func(w string) bool { return holdsWord(l.Text, w) }
		if l.At.Before(q.From) || l.At.After(q.To) || len(q.Sources) > 0 && !slices.Contains(q.Sources, l.SourceID) ||
			slices.ContainsFunc(q.All, func(w string) bool { return !has(w) }) || len(q.Any) > 0 && !slices.ContainsFunc(q.Any, has) ||
			slices.ContainsFunc(q.None, has) || !re.MatchString(l.Text) {
			continue
		}
		out = append(out, l.LogLine)
	}
	return out, re, nil
}

func (b examBox) LearnDue(context.Context) ([]string, error) { return nil, nil }

func (b examBox) Learnable(context.Context, string) error { return nil }

func (b examBox) LabelPack(context.Context, string, time.Time) (LogPack, error) {
	return LogPack{}, nil
}

func (b examBox) Learn(context.Context, string, []LogLabel) (LogLearnt, error) {
	return LogLearnt{}, nil
}

func (b examBox) Lines(_ context.Context, q LogQuery) (LogLines, error) {
	found, _, err := b.find(q)
	if err != nil {
		return LogLines{}, err
	}
	n := len(found)
	if !q.Oldest {
		slices.Reverse(found)
	}
	if q.Limit > 0 {
		found = found[:min(n, q.Limit)]
	}
	return LogLines{Lines: found, Matched: n, From: q.From, To: q.To}, nil
}

func (b examBox) Count(_ context.Context, q LogQuery, by string) (LogCounts, error) {
	found, re, err := b.find(q)
	if err != nil {
		return LogCounts{}, err
	}
	out := LogCounts{From: q.From, To: q.To}
	n := map[string]int{}
	for _, l := range found {
		var key string
		switch by {
		case "source":
			key = l.Source
		case "minute":
			key = l.At.Format(minuteKey)
		case "hour":
			key = l.At.Format("2006-01-02 15:00")
		case "day":
			key = l.At.Format(time.DateOnly)
		default:
			m := re.FindStringSubmatch(l.Text)
			if len(m) < 2 {
				continue
			}
			key = m[1]
		}
		n[key]++
		out.Total++
	}
	for k, v := range n {
		out.Rows = append(out.Rows, LogCount{k, v})
	}
	slices.SortFunc(out.Rows, func(a, b LogCount) int {
		if a.N != b.N {
			return b.N - a.N
		}
		return strings.Compare(a.Key, b.Key)
	})
	for _, r := range out.Rows[min(len(out.Rows), 50):] {
		out.Others += r.N
	}
	out.Rows = out.Rows[:min(len(out.Rows), 50)]
	return out, nil
}

func (b examBox) Table(_ context.Context, q LogQuery, most, size int) (LogTable, error) {
	found, _, err := b.find(q)
	if err != nil {
		return LogTable{}, err
	}
	out := LogTable{Matched: len(found), From: q.From, To: q.To}
	total := 0
	bySource := map[string]int{}
	for _, l := range found {
		total += LogTableSize(l)
		bySource[l.Source]++
	}
	switch {
	case len(found) > most:
		out.Over = LogOverLines
	case total > size:
		out.Over = LogOverBytes
	default:
		out.Lines = found
		return out, nil
	}
	for k, v := range bySource {
		out.BySource = append(out.BySource, LogCount{k, v})
	}
	slices.SortFunc(out.BySource, func(a, b LogCount) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

func (b examBox) Activity(_ context.Context, who LogWho, from, to time.Time, limit int) ([]LogDeed, error) {
	words := slices.Clone(who.Accounts)
	for _, a := range who.Addresses {
		words = append(words, a.String())
	}
	var out []LogDeed
	for _, n := range slices.Backward(b.c.diary) {
		if len(out) == limit || n.at.Before(from) || n.at.After(to) || len(words) > 0 && !slices.ContainsFunc(words, func(w string) bool { return holdsWord(n.text, w) }) {
			continue
		}
		out = append(out, LogDeed{At: n.at, Source: n.source, Text: n.text})
	}
	return out, nil
}

// The rest of the port is not used by a run that only looks: a test has no story, no news to mark and hands nothing back.
func (b examBox) Around(context.Context, []LogMoment, int) (LogLines, error) { return LogLines{}, nil }

func (b examBox) Stored(context.Context, []string) (LogLines, error) { return LogLines{}, nil }

func (b examBox) About(context.Context, LogWho, time.Time, time.Time, int) (LogLines, error) {
	return LogLines{}, nil
}
func (b examBox) Story(context.Context, string) (LogStory, bool, error) {
	return LogStory{}, false, nil
}
func (b examBox) Stories(context.Context, time.Time, int) ([]LogStory, error) { return nil, nil }
func (b examBox) Others(context.Context, time.Time, int) ([]LogOther, error)  { return nil, nil }
func (b examBox) News(context.Context, int) ([]LogNews, int, error)           { return nil, 0, nil }
func (b examBox) NewsRead(context.Context, []int64, string) error             { return nil }
func (b examBox) Notice(context.Context, LogFinding) (LogNoticed, error)      { return LogNoticed{}, nil }

// examData is the inventory, the findings, the threat feeds and the CVE catalogue of a case: its devices and nothing else, so a test
// reads nothing of the box.
type examData struct{ c *examCase }

var (
	_ Data  = examData{}
	_ Facts = examData{}
)

func (d examData) Assets(context.Context) ([]AssetRow, error)     { return d.c.devices, nil }
func (d examData) Findings(context.Context) ([]FindingRow, error) { return nil, nil }
func (d examData) Finding(context.Context, string) (FindingRow, bool, error) {
	return FindingRow{}, false, nil
}
func (d examData) IOC(context.Context, string, string) (IOCFact, bool, error) {
	return IOCFact{}, false, nil
}
func (d examData) CVE(context.Context, string) (CVEFacts, bool, error)         { return CVEFacts{}, false, nil }
func (d examData) AffectedAssets(context.Context, string) ([]AssetFact, error) { return nil, nil }

// examSession is the tools of a look over the case: the ones the box offers a look, so a model is tested with what it will have, each
// answering from the case. A tool the case has no data for fails rather than read the box.
func (s *Service) examSession(ctx context.Context, job Job, c *examCase, seen *logSeen) *toolSession {
	ts := s.newToolSession(ctx, job)
	data := examData{c}
	answers := map[string]func(context.Context, map[string]any) (toolOut, error){
		"search_assets": func(ctx context.Context, a map[string]any) (toolOut, error) { return toolSearchAssets(ctx, data, a) },
		"lookup_ioc":    func(ctx context.Context, a map[string]any) (toolOut, error) { return toolLookupIOC(ctx, data, a) },
		"lookup_cve":    func(ctx context.Context, a map[string]any) (toolOut, error) { return toolLookupCVE(ctx, data, a) },
	}
	for name, t := range ts.impl {
		if t.run = answers[name]; t.run == nil {
			t.run = func(context.Context, map[string]any) (toolOut, error) {
				return toolOut{}, errToolFailed{"the box has no such data here"}
			}
		}
		ts.impl[name] = t
	}
	ts.addLogTools(examBox{c}, seen)
	return ts
}
