package signature

// What the logs ask about a kind of device when they learn to read one that has no rules of its own (modules/logs/learned.go).

import (
	"slices"
	"strings"
)

// Unwritten says whether a kind of device is read by the shared readers and by no rules of its own.
func (s *Set) Unwritten(kind string) bool {
	rd := s.events[kind]
	return generalKinds[kind] && (rd == nil || len(rd.rules) == 0)
}

// Readers are the kinds of device that have rules of their own: those that one file reads together, in the order that file names them.
// The file of the programs that any machine may run is none: it reads every source already.
func (s *Set) Readers() [][]string {
	seen := map[*eventReader]bool{}
	var out [][]string
	for _, rd := range s.events {
		if rd.own > 0 && rd.programs == nil && !seen[rd] {
			seen[rd] = true
			out = append(out, rd.file.Kinds)
		}
	}
	slices.SortFunc(out, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	return out
}

// OwnReads says whether the rules a kind's own file writes down read a line: not those it takes from another file, and not those of
// programs that any machine may run, so that only what is the maker's own counts.
func (s *Set) OwnReads(kind, raw string) bool {
	rd := s.events[kind]
	if rd == nil || rd.own == 0 {
		return false
	}
	own := *rd
	own.rules = rd.rules[:rd.own]
	l := newLine(strings.ToValidUTF8(clip(raw, maxEventScan), "?"))
	if l.spokenOver() {
		return false
	}
	if l.env.App == "" && !own.file.NameFirst {
		l = s.unwrapped(&own, l)
	}
	var r Result
	own.read(l, &r)
	return r.Read
}
