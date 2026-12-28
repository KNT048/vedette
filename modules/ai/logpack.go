package ai

// What a look and a check are given to read, as one block of log lines: functions of data to text, no call and no database. Every
// part has a room of its own, so whoever floods one of them (the news, the lines, the diary) does not push out the others, and what
// did not fit is counted in words and marks the run as cut. Every line goes under its number of the run (logSeen). Nothing a model
// said in an earlier run is ever part of a pack.

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The rooms of a look, in characters; together with the headings under 40,000. The lines around the news that made the look due have
// theirs apart, and so do the lines about the addresses and accounts.
const (
	roomNews    = 8000
	roomDue     = 4000
	roomAround  = 7000
	roomAbout   = 3000
	roomDiary   = 6000
	roomStories = 4000
	roomEarlier = 2000
	roomDevices = 3000
)

// The rooms of a check.
const (
	roomSteps       = 10_000
	roomCited       = 4000
	roomCheckAround = 12_000
	roomCheckAbout  = 8000
	roomKnown       = 2000
)

type packer struct {
	b    strings.Builder
	seen *logSeen
	has  map[string]bool // lines written already
}

func newPacker(seen *logSeen, now time.Time) *packer {
	p := &packer{seen: seen, has: map[string]bool{}}
	p.b.WriteString("It is now " + seen.argTime(now) + ".\n")
	return p
}

// part writes the rows of one part while they fit its room. row gives the i-th row and the lines it writes, "" for one that adds
// nothing. It returns how many of the n were taken; the rest, and the beyond that were never read for this pack, is said with left.
func (p *packer) part(title, left string, room, n, beyond int, row func(i int) (string, []string)) int {
	taken, head := 0, "\n"+title+"\n"
	for ; taken < n; taken++ {
		text, refs := row(taken)
		if text == "" {
			continue
		}
		if room -= utf8.RuneCountInString(text) + 1; room < 0 {
			break
		}
		p.b.WriteString(head + text + "\n")
		head = ""
		for _, r := range refs {
			p.has[r] = true
		}
	}
	if rest := n - taken + beyond; rest > 0 {
		p.seen.cut = true
		fmt.Fprintf(&p.b, "(%d "+left+")\n", rest)
	}
	return taken
}

const didNotFit = "more did not fit"

// line writes a line under its number, "" when the pack has it already.
func (p *packer) line(l LogLine) (string, []string) {
	if l.Ref == "" {
		return p.seen.line(l), nil
	}
	if p.has[l.Ref] {
		return "", nil
	}
	return p.seen.line(l), []string{l.Ref}
}

func (p *packer) lines(title string, room int, lines []LogLine) {
	p.part(title, didNotFit, room, len(lines), 0, func(i int) (string, []string) { return p.line(lines[i]) })
}

func (p *packer) rows(title string, room int, rows []string) {
	p.part(title, didNotFit, room, len(rows), 0, func(i int) (string, []string) { return "- " + cleanLine(rows[i], 400), nil })
}

// diaryNews are the kinds of news about what somebody did; they go before the kinds of message.
func diaryNews(kind string) bool { return kind == NewsSignin || kind == NewsBack || kind == NewsChange }

// orderNews is the news as a pack takes it: the oldest first, which made the look due and so is never left behind, then the sources in
// turn, each with what people did before the rest and the newest first.
func orderNews(items []LogNews) []LogNews {
	if len(items) == 0 {
		return nil
	}
	first := 0
	for i, n := range items {
		if n.At.Before(items[first].At) || n.At.Equal(items[first].At) && n.ID < items[first].ID {
			first = i
		}
	}
	out := []LogNews{items[first]}
	bySource := map[string][]LogNews{}
	for i, n := range items {
		if i != first {
			bySource[n.SourceID] = append(bySource[n.SourceID], n)
		}
	}
	sources := make([]string, 0, len(bySource))
	for id, list := range bySource {
		sources = append(sources, id)
		slices.SortFunc(list, func(a, b LogNews) int {
			da, db := 1, 1
			if diaryNews(a.Kind) {
				da = 0
			}
			if diaryNews(b.Kind) {
				db = 0
			}
			return cmp.Or(cmp.Compare(da, db), b.At.Compare(a.At), cmp.Compare(b.ID, a.ID))
		})
	}
	// the source with a diary item or the newest one first, so the order does not depend on the map
	slices.SortFunc(sources, func(a, b string) int {
		x, y := bySource[a][0], bySource[b][0]
		if dx, dy := diaryNews(x.Kind), diaryNews(y.Kind); dx != dy {
			if dx {
				return -1
			}
			return 1
		}
		return cmp.Or(y.At.Compare(x.At), cmp.Compare(a, b))
	})
	for i := 0; len(out) < len(items); i++ {
		for _, id := range sources {
			if i < len(bySource[id]) {
				out = append(out, bySource[id][i])
			}
		}
	}
	return out
}

// watchInput is what a look is given.
type watchInput struct {
	now     time.Time
	news    []LogNews // as orderNews gives it
	waiting int       // all that waits for a look
	due     []LogLine // around the news that made the look due
	around  []LogLine // around the rest of the news
	about   []LogLine // about the addresses and accounts the news names
	diary   []LogDeed // newest first
	stories []LogStory
	earlier []string // what earlier looks raised, as facts the box writes
	devices []string
}

// watchPack writes the block of a look and returns the news it holds: only those count as read when the look has finished.
func watchPack(seen *logSeen, in watchInput) (string, []int64) {
	p := newPacker(seen, in.now)
	var news []int64
	taken := p.part("NEW SINCE THE LAST LOOK", "more wait for the next look", roomNews, len(in.news), max(in.waiting-len(in.news), 0), func(i int) (string, []string) {
		n := in.news[i]
		row := "- " + cleanLine(n.Text, 300) + " (" + cleanLine(n.Source, 60) + ", " + seen.minute(n.At) + ")"
		var refs []string
		if n.Line.Text != "" {
			line, r := p.line(n.Line)
			if line != "" {
				row, refs = row+"\n"+line, r
			}
		}
		return row, refs
	})
	for _, n := range in.news[:taken] {
		news = append(news, n.ID)
	}
	p.lines("LINES AROUND WHAT IS NEW", roomDue, in.due)
	p.lines("LINES AROUND THE OTHER NEWS", roomAround, in.around)
	p.lines("LINES ABOUT THE SAME ADDRESSES AND ACCOUNTS, LAST 24 HOURS", roomAbout, in.about)
	p.part("WHAT PEOPLE AND DEVICES DID, LAST 24 HOURS, NEWEST FIRST", didNotFit, roomDiary, len(in.diary), 0, func(i int) (string, []string) {
		d := in.diary[i]
		return p.line(LogLine{Ref: d.Ref, At: d.At, Source: d.Source, Text: d.Text})
	})
	p.part("INCIDENTS OF THE BOX'S FIXED RULES, LAST 3 DAYS", didNotFit, roomStories, len(in.stories), 0, func(i int) (string, []string) {
		v := in.stories[i]
		row := "- " + seen.storyHead(v)
		if v.Question != "" {
			row += "; it asks: " + cleanLine(v.Question, 200)
		}
		return row, nil
	})
	p.rows("WHAT EARLIER LOOKS RAISED", roomEarlier, in.earlier)
	p.rows("DEVICES NAMED", roomDevices, in.devices)
	return p.b.String(), news
}

// checkInput is what a check of an incident, or the second look at a finding, is given.
type checkInput struct {
	now     time.Time
	head    []string // what is checked, in the box's words
	cited   []LogLine
	steps   []LogStep
	around  []LogLine
	about   []LogLine
	devices []string
	known   []string // what people said is theirs
	cut     bool     // a lookup did not give all it was asked: its time was up, or a source keeps no lines
}

func checkPack(seen *logSeen, in checkInput) string {
	p := newPacker(seen, in.now)
	seen.cut = seen.cut || in.cut
	for _, h := range in.head {
		p.b.WriteString(cleanLine(h, 400) + "\n")
	}
	p.lines("THE LINES IT RESTS ON", roomCited, in.cited)
	stored := map[string]LogLine{} // what the lookups found, by reference: a step's own line goes under the step
	for _, l := range slices.Concat(in.around, in.about) {
		stored[l.Ref] = l
	}
	p.part("ITS STEPS", didNotFit, roomSteps, len(in.steps), 0, func(i int) (string, []string) {
		x := in.steps[i]
		text := x.Text
		if x.Level != "" {
			text += " (" + x.Level + ")"
		}
		raw, refs := "", []string(nil)
		if l, ok := stored[x.Ref]; ok && x.Ref != "" && !p.has[x.Ref] {
			raw, refs = p.line(l) // first, so that the number names the stored line and not the sentence about it
		}
		said := p.seen.line(LogLine{Ref: x.Ref, At: x.At, Source: x.Source, Text: text})
		if raw != "" {
			return said + "\n" + raw, refs
		}
		if x.Ref != "" {
			refs = []string{x.Ref}
		}
		return said, refs
	})
	p.lines("LINES AROUND THEM", roomCheckAround, in.around)
	p.lines("LINES ABOUT THE SAME ADDRESSES AND ACCOUNTS", roomCheckAbout, in.about)
	p.rows("DEVICES HERE WITH A FLAW THAT ATTACKERS USE", roomDevices, in.devices)
	p.rows("WHAT PEOPLE SAID IS THEIRS", roomKnown, in.known)
	return p.b.String()
}
