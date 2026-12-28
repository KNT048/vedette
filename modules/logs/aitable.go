package logs

// The table of the lines an AI model computes over (ai.LogBox.Table): every line that matches, masked like every line a model reads,
// or none of them, so that no number computed over it is quietly wrong because lines were left out.

import (
	"cmp"
	"context"
	"maps"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// tablePersonTime and tableTime are the time of reading a table: somebody waits, or nobody does.
const (
	tablePersonTime = 3 * time.Second
	tableTime       = 15 * time.Second
)

// Why a table holds no line (ai.LogOver…).
const (
	overLines = "lines"
	overBytes = "bytes"
	overTime  = "time"
)

// LineTable is every line that matches a query, oldest first, or none of them.
type LineTable struct {
	Lines    []ReadLine
	Matched  int
	From, To time.Time  // the range asked
	Over     string     // "", or why Lines is empty: more than asked for, larger, or the time was up
	BySource []CountRow // set with Over: what was counted, the largest first
	NotSaved []string
}

// tableSize is what one line takes of a table (ai.LogTableSize).
func tableSize(text, source string) int { return len(text) + len(source) + 32 }

// tableLine is a line on its way into a table: masked, its names that were only tried still in it.
type tableLine struct {
	raw       rawLine
	text      string
	tried     []string
	ok, forAI bool
}

// maskTable masks and matches lines on every core but one, until ctx ends.
func (r *reader) maskTable(ctx context.Context, m *matcher, lines []rawLine) []tableLine {
	out := make([]tableLine, len(lines))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range max(1, runtime.GOMAXPROCS(0)-1) {
		wg.Go(func() {
			for ctx.Err() == nil {
				i := int(next.Add(1)) - 1
				if i >= len(lines) {
					return
				}
				l := lines[i]
				// a pattern is tried on the raw line first: only a line that matches as it came is masked
				if r.expired(l.source, l.at) || m.re != nil && !m.re.MatchString(l.text) {
					continue
				}
				text, tried := r.maskedNames(l.source, l.text)
				if !m.empty() && !m.match(hide(text, tried)) {
					continue
				}
				out[i] = tableLine{raw: l, text: text, tried: tried, ok: true, forAI: toAI(l.text)}
			}
		})
	}
	wg.Wait()
	return out
}

// TableFor reads every stored line of a range that matches, oldest first: at most most lines of at most bytes in all. When more match,
// they are larger, or the time is up, it holds no line and says how many match by source. A name that was only tried has a stand-in
// that is the same within the table, so that a try of fifty names does not look like one.
func (s *Service) TableFor(ctx context.Context, q LineQuery, most, bytes int) (LineTable, error) {
	span := tableTime
	if q.Person {
		span = tablePersonTime
	}
	ctx, cancel := context.WithTimeout(ctx, span)
	defer cancel()
	q.Oldest = true
	r, m, notSaved, err := s.prepare(ctx, q)
	if err != nil {
		return LineTable{}, err
	}
	release, err := s.aiSlot(ctx, q.Person)
	if err != nil {
		return LineTable{}, err
	}
	defer release()
	out := LineTable{From: q.From, To: q.To, NotSaved: notSaved}
	bySource := map[string]int{}
	finish := func(cut bool) LineTable {
		if cut {
			out.Over = overTime
		}
		if out.Over != "" {
			out.Lines = nil
			for id, n := range bySource {
				out.BySource = append(out.BySource, CountRow{r.source(id), n})
			}
			slices.SortFunc(out.BySource, func(a, b CountRow) int { return cmp.Or(cmp.Compare(b.N, a.N), strings.Compare(a.Key, b.Key)) })
		}
		return out
	}
	counted := 0
	var totals map[string]int
	if m.empty() { // every line of the range matches: counted by the index first, so that too many are never read
		_, _, cut, err := s.countAll(ctx, r, q, false, func(source, _ string, n int) {
			out.Matched += n
			bySource[source] += n
		})
		if err != nil {
			return LineTable{}, err
		}
		if out.Matched > most {
			out.Over = overLines
		}
		if cut || out.Over != "" {
			return finish(cut), nil
		}
		counted, totals = out.Matched, maps.Clone(bySource)
		out.Matched = 0
		clear(bySource)
	}
	size := 0
	stand := map[string]string{}
	standIn := func(name string) string {
		n := signature.NormAccount(name)
		if stand[n] == "" {
			stand[n] = "name" + strconv.Itoa(len(stand)+1)
		}
		return stand[n]
	}
	pre, preArgs := m.prefilter()
	_, _, cut, err := s.walk(ctx, q, func(read pieceReader) error {
		lines, err := read(pre, preArgs, nil, 0)
		if err != nil {
			return err
		}
		masked := r.maskTable(ctx, m, lines)
		if err := ctx.Err(); err != nil { // a piece that was not masked whole is not counted
			return err
		}
		for _, l := range masked {
			if !l.ok {
				continue
			}
			out.Matched++
			bySource[l.raw.source]++
			if out.Over != "" {
				continue
			}
			text, source := hideAs(l.text, l.tried, standIn), r.source(l.raw.source)
			size += tableSize(text, source)
			switch {
			case out.Matched > most:
				out.Over = overLines
			case size > bytes:
				out.Over = overBytes
			default:
				out.Lines = append(out.Lines, ReadLine{Ref: lineRef(l.raw.id, l.raw.source, l.raw.at), At: l.raw.at, SourceID: l.raw.source,
					Source: source, Text: text, ToAI: l.forAI})
				continue
			}
			out.Lines = nil
		}
		if out.Over != "" && totals != nil { // all of them are counted already: nothing more is read
			out.Matched, bySource = counted, totals
			return errEnough
		}
		return nil
	})
	if err != nil {
		return LineTable{}, err
	}
	return finish(cut), nil
}
