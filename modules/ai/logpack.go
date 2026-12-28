package ai

// What a look and a check are given to read, as one block of log lines: functions of data to text, no call and no database. Every
// part has a room of its own, so whoever floods one of them (the news, the lines, the diary) does not push out the others, and what
// did not fit is counted in words, with the lookup that finds it, and marks the run as cut. What fits is chosen by importance and then
// printed in time order, and a long run of padding is written once with its count. Every line goes under its number of the run
// (logSeen). Nothing a model said in an earlier run is ever part of a pack.

import (
	"cmp"
	"fmt"
	"hash/maphash"
	"slices"
	"strconv"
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
	roomOthers  = 1500
	roomEarlier = 2000
	roomDevices = 3000
)

// The lines that come with what an earlier look raised, and the length of each.
const (
	earlierLines = 2
	earlierRunes = 200
)

// citedLeast is the shortest a line a check rests on is cut to; rowNumber is the room of the number in front of a line.
const (
	citedLeast = 80
	rowNumber  = 8
)

// A run of the same 1 to runUnit characters that is at least runLeast long is padding: it is shown runShown characters long and then
// counted. Without this a line of padding takes the room of the others, and a provider counts far fewer tokens than characters.
const (
	runUnit, runLeast, runShown = 4, 32, 8
)

// logText is text of the logs as a model reads it: cleanText, padding written once with its count, cut to n characters.
func logText(s string, n int) string { return clipRunes(collapseRuns(cleanText(s)), n) }

func collapseRuns(s string) string {
	if len(s) < runLeast {
		return s
	}
	r := []rune(s)
	var b strings.Builder
	for i := 0; i < len(r); {
		unit, run := 0, 0
		for p := 1; p <= runUnit; p++ {
			end := i + p
			for end < len(r) && r[end] == r[end-p] {
				end++
			}
			if whole := (end - i) / p * p; whole >= runLeast && whole > run {
				unit, run = p, whole
			}
		}
		if run == 0 {
			b.WriteRune(r[i])
			i++
			continue
		}
		b.WriteString(strings.Repeat(string(r[i:i+unit]), runShown/unit))
		b.WriteString("…[x" + strconv.Itoa(run/unit) + "]")
		i += run
	}
	return b.String()
}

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
	p.b.WriteString("It is now " + seen.argTime(now) + " (UTC" + now.In(seen.loc).Format("-07:00") + ", the zone of this box).\n" +
		"The time in front of a line is in that zone. A time written inside a line is the device's own clock and zone and may be hours off: " +
		"order things by the time in front.\n")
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
		p.write(&head, text, refs)
	}
	p.leftOut(n-taken+beyond, left)
	return taken
}

// write adds a row under the head of its part, which is written before the first one.
func (p *packer) write(head *string, text string, refs []string) {
	p.b.WriteString(*head + text + "\n")
	*head = ""
	for _, r := range refs {
		p.has[r] = true
	}
}

// leftOut says how many of a part the pack does not hold.
func (p *packer) leftOut(rest int, left string) {
	if rest > 0 {
		p.seen.cut = true
		fmt.Fprintf(&p.b, "(%d "+left+")\n", rest)
	}
}

// What is said of a part that did not fit whole: with the lookup that finds the rest, where there is one.
const (
	didNotFit      = "more did not fit"
	findByLines    = didNotFit + "; " + toolLogLines + " finds them"
	findByActivity = didNotFit + "; " + toolLogActivity + " finds them"
	findByStory    = didNotFit + "; " + toolLogStory + " finds them"
)

// cost is the room a line takes, its number included.
func (p *packer) cost(l LogLine, runes int) int {
	return utf8.RuneCountInString(p.seen.said(l, runes)) + rowNumber
}

// moreImportant orders the lines of a part: the first pick of every moment, the newest moment first, then the second picks, and so
// on (Around); lines that are no picks of a moment, the newest first.
func moreImportant(a, b LogLine) int {
	return cmp.Or(cmp.Compare(a.Pick, b.Pick), b.Near.Compare(a.Near), b.At.Compare(a.At))
}

// lines writes those of the lines that fit, chosen by importance and printed in time order.
func (p *packer) lines(title string, room int, lines []LogLine) {
	order := slices.Clone(lines)
	slices.SortStableFunc(order, moreImportant)
	var chosen []LogLine
	taken, rest := map[string]bool{}, 0
	for _, l := range order {
		if l.Ref != "" && (p.has[l.Ref] || taken[l.Ref]) {
			continue
		}
		c := p.cost(l, logLineRunes)
		if c > room {
			rest++
			continue
		}
		room -= c
		taken[l.Ref] = true
		chosen = append(chosen, l)
	}
	p.inOrder(title, chosen, logLineRunes)
	p.leftOut(rest, findByLines)
}

func (p *packer) inOrder(title string, lines []LogLine, runes int) {
	slices.SortStableFunc(lines, func(a, b LogLine) int { return a.At.Compare(b.At) })
	head := "\n" + title + "\n"
	for _, l := range lines {
		if text, refs := p.lineCut(l, runes); text != "" {
			p.write(&head, text, refs)
		}
	}
}

// cited writes every line a check rests on: they are cut shorter when together they are too long, none is left out.
func (p *packer) cited(title string, lines []LogLine) {
	runes := logLineRunes
	for ; runes > citedLeast; runes = max(runes*3/4, citedLeast) {
		total := 0
		for _, l := range lines {
			total += p.cost(l, runes)
		}
		if total <= roomCited {
			break
		}
	}
	p.inOrder(title, slices.Clone(lines), runes)
}

// line writes a line under its number, "" when the pack has it already.
func (p *packer) line(l LogLine) (string, []string) { return p.lineCut(l, logLineRunes) }

func (p *packer) lineCut(l LogLine, runes int) (string, []string) {
	if l.Ref != "" && p.has[l.Ref] {
		return "", nil
	}
	var refs []string
	if l.Ref != "" {
		refs = []string{l.Ref}
	}
	return p.seen.lineCut(l, runes), refs
}

// pointer names the number of a line the pack holds already, "" when it does not.
func (p *packer) pointer(ref string) string {
	if !p.has[ref] {
		return ""
	}
	return " (line L" + strconv.Itoa(p.seen.nums[ref]) + ")"
}

func (p *packer) rows(title string, room int, rows []string) {
	p.part(title, didNotFit, room, len(rows), 0, func(i int) (string, []string) { return "- " + logText(rows[i], 400), nil })
}

// didNews says that the news is something somebody did.
func didNews(kind string) bool { return kind == NewsSignin || kind == NewsBack || kind == NewsChange }

// newsSeed makes the order of pickedOrder one that whoever writes the lines cannot foresee.
var newsSeed = maphash.MakeSeed()

// taking is the news of one source as its turns take it: how much is not listed, then what people did and the kinds of message in
// turn, so that neither keeps the other out. What people did goes newest first. The kinds go alternately the newest and one picked by a
// hash of its id, so that a flood after an attack does not keep the attack at the end of the queue.
func taking(list []LogNews) []LogNews {
	var out, did, kinds []LogNews
	for _, n := range list {
		switch {
		case n.Kind == NewsMore:
			out = append(out, n)
		case didNews(n.Kind):
			did = append(did, n)
		default:
			kinds = append(kinds, n)
		}
	}
	newest := func(a, b LogNews) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(b.ID, a.ID)) }
	slices.SortFunc(out, newest)
	slices.SortFunc(did, newest)
	slices.SortFunc(kinds, newest)
	picked := slices.Clone(kinds)
	slices.SortFunc(picked, func(a, b LogNews) int {
		return cmp.Compare(maphash.Comparable(newsSeed, a.ID), maphash.Comparable(newsSeed, b.ID))
	})
	all := len(kinds)
	taken := make(map[int64]bool, all)
	// next gives the first kind of a queue that no queue has given yet.
	next := func(queue *[]LogNews) (LogNews, bool) {
		for len(*queue) > 0 {
			n := (*queue)[0]
			*queue = (*queue)[1:]
			if !taken[n.ID] {
				taken[n.ID] = true
				return n, true
			}
		}
		return LogNews{}, false
	}
	queues := [2]*[]LogNews{&kinds, &picked}
	for i, turn := 0, 0; i < len(did) || len(taken) < all; i++ {
		if i < len(did) {
			out = append(out, did[i])
		}
		if n, ok := next(queues[turn]); ok {
			out, turn = append(out, n), 1-turn
		}
	}
	return out
}

// orderNews is the news as a pack takes it: the oldest first, which made the look due and so is never left behind, then the sources in
// turn, each as taking gives it.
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
		bySource[id] = taking(list)
	}
	// the source with a count or a diary item or the newest one first, so the order does not depend on the map
	slices.SortFunc(sources, func(a, b string) int {
		x, y := bySource[a][0], bySource[b][0]
		if dx, dy := x.Kind == NewsMore || didNews(x.Kind), y.Kind == NewsMore || didNews(y.Kind); dx != dy {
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
	asked   bool      // a person asked for this look
	news    []LogNews // as orderNews gives it
	waiting int       // all that waits for a look
	due     []LogLine // around the news that made the look due
	around  []LogLine // around the rest of the news
	about   []LogLine // about the addresses and accounts the news names
	diary   []LogDeed // newest first
	stories []LogStory
	others  []LogOther
	earlier []earlierLook
	devices []string
}

// earlierLook is what an earlier look raised: a fact the box writes, and up to earlierLines of its lines that are still kept.
type earlierLook struct {
	fact  string
	lines []LogLine
}

// watchPack writes the block of a look and returns the news it holds: only those count as read when the look has finished.
func watchPack(seen *logSeen, in watchInput) (string, []int64) {
	p := newPacker(seen, in.now)
	var news []int64
	if len(in.news) == 0 {
		why := "This is the daily look over what people and devices did."
		if in.asked {
			why = "A person asked for this look."
		}
		p.b.WriteString("\nNEW SINCE THE LAST LOOK: nothing. " + why + "\n")
	}
	taken := p.part("NEW SINCE THE LAST LOOK", "more wait for the next look", roomNews, len(in.news), max(in.waiting-len(in.news), 0), func(i int) (string, []string) {
		n := in.news[i]
		row := "- " + logText(n.Text, 300) + " (" + logText(n.Source, 60) + ", " + seen.minute(n.At) + ")"
		var refs []string
		if n.Line.Text != "" {
			line, r := p.line(n.Line)
			if line != "" {
				row, refs = row+"\n"+line, r
			} else {
				row += p.pointer(n.Line.Ref)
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
	p.part("WHAT PEOPLE AND DEVICES DID, LAST 24 HOURS, NEWEST FIRST", findByActivity, roomDiary, len(in.diary), 0, func(i int) (string, []string) {
		d := in.diary[i]
		return p.line(LogLine{Ref: d.Ref, At: d.At, Source: d.Source, Text: d.Text})
	})
	p.part("INCIDENTS OF THE BOX'S FIXED RULES, LAST 3 DAYS", findByStory, roomStories, len(in.stories), 0, func(i int) (string, []string) {
		v := in.stories[i]
		row := "- " + seen.storyHead(v)
		if v.Question != "" {
			row += "; it asks: " + logText(v.Question, 200)
		}
		return row, nil
	})
	p.part("OTHER INCIDENTS OF THE BOX, LAST 3 DAYS", didNotFit, roomOthers, len(in.others), 0, func(i int) (string, []string) {
		o := in.others[i]
		state := "open"
		if !o.Open {
			state = "resolved"
		}
		return "- " + cleanLine(o.Level, 12) + ", " + state + ", " + seen.span(o.First, o.Last) + ": " + logText(o.Title, 200), nil
	})
	p.part("WHAT EARLIER LOOKS RAISED", didNotFit, roomEarlier, len(in.earlier), 0, func(i int) (string, []string) {
		e := in.earlier[i]
		row := "- " + logText(e.fact, 300)
		var refs []string
		for _, l := range e.lines {
			if line, r := p.lineCut(l, earlierRunes); line != "" {
				row, refs = row+"\n"+line, append(refs, r...)
			} else {
				row += p.pointer(l.Ref)
			}
		}
		return row, refs
	})
	p.rows("DEVICES NAMED", roomDevices, in.devices)
	return p.b.String(), news
}

// checkInput is what a check of an incident, or the second look at a finding, is given.
type checkInput struct {
	now     time.Time
	head    []string // what is checked, in the box's words
	cited   []LogLine
	steps   []LogStep
	own     []LogLine // the stored lines of the steps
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
		p.b.WriteString(logText(h, 400) + "\n")
	}
	p.cited("THE LINES IT RESTS ON", in.cited)
	p.steps("ITS STEPS", in)
	p.lines("LINES AROUND THEM", roomCheckAround, in.around)
	p.lines("LINES ABOUT THE SAME ADDRESSES AND ACCOUNTS", roomCheckAbout, in.about)
	p.rows("DEVICES HERE WITH A FLAW THAT ATTACKERS USE", roomDevices, in.devices)
	p.rows("WHAT PEOPLE SAID IS THEIRS", roomKnown, in.known)
	return p.b.String()
}

// serious steps are those of medium level or higher.
func seriousStep(x LogStep) int {
	if x.Level == "medium" || serious(x.Level) {
		return 0
	}
	return 1
}

// steps writes the steps of an incident: those of medium level or higher first, the newest first, then the rest, as far as they
// fit, and prints them in time order. A step's own line stands under the box's sentence for it, when there is room for both.
func (p *packer) steps(title string, in checkInput) {
	stored := map[string]LogLine{}
	for _, l := range slices.Concat(in.around, in.about, in.own) {
		stored[l.Ref] = l
	}
	order := make([]int, len(in.steps))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := in.steps[a], in.steps[b]
		return cmp.Or(cmp.Compare(seriousStep(x), seriousStep(y)), y.At.Compare(x.At), cmp.Compare(b, a))
	})
	said := func(x LogStep) LogLine {
		text := x.Text
		if x.Level != "" {
			text += " (" + x.Level + ")"
		}
		return LogLine{Ref: x.Ref, At: x.At, Source: x.Source, Text: text}
	}
	room, rest := roomSteps, 0
	raw := map[int]bool{} // the steps taken, and whether with their line
	used := map[string]bool{}
	for _, i := range order {
		x := in.steps[i]
		c := p.cost(said(x), logLineRunes)
		if l, ok := stored[x.Ref]; ok && x.Ref != "" && !p.has[x.Ref] && !used[x.Ref] {
			if both := c + p.cost(l, logLineRunes); both <= room {
				room -= both
				raw[i], used[x.Ref] = true, true
				continue
			}
		}
		if c > room {
			rest++
			continue
		}
		room -= c
		raw[i] = false
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Or(in.steps[a].At.Compare(in.steps[b].At), cmp.Compare(a, b)) })
	head := "\n" + title + "\n"
	for _, i := range order {
		withLine, ok := raw[i]
		if !ok {
			continue
		}
		x := in.steps[i]
		line, refs := "", []string(nil)
		if withLine {
			line, refs = p.line(stored[x.Ref]) // first, so that the number names the stored line and not the sentence about it
		}
		row := p.seen.line(said(x))
		switch {
		case line != "":
			row += "\n" + line
		case x.Ref != "":
			refs = []string{x.Ref}
		}
		p.write(&head, row, refs)
	}
	p.leftOut(rest, findByLines)
}
