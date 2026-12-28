package learn

import (
	"cmp"
	"slices"
	"strings"
)

// PackSize is how many lines of a source are shown to whoever labels them, and packPerSender how many of one kind that name the
// same address.
const (
	PackSize      = 120
	packPerSender = 3
	packPerKind   = 9
)

// Seen is one stored line and the day it came.
type Seen struct{ Line, Day string }

// signinWords put a kind of line in front of the pack.
var signinWords = []string{"login", "log in", "log-in", "logon", "logged", "sign", "auth", "password", "passwd", "session", "user",
	"account", "operator", "created", "added", "enrol"}

// SpeaksOfSignin says whether a line uses a word of signing in or of accounts.
func SpeaksOfSignin(line string) bool {
	low := strings.ToLower(line)
	return slices.ContainsFunc(signinWords, func(w string) bool { return strings.Contains(low, w) })
}

type kind struct {
	lines         []int
	days, senders map[string]bool
	words         bool
}

// Pack chooses the lines to label: the kinds of line that speak of signing in first, then by the number of days and of senders they
// were seen; of each kind a few lines, at most three with one address.
func Pack(lines []Seen) []string {
	texts := make([]string, len(lines))
	for i, l := range lines {
		texts[i] = l.Line
	}
	src := newSource(texts)
	distinct := map[string]map[string]bool{}
	for _, p := range src.all {
		if p == nil {
			continue
		}
		for _, f := range p.fields {
			k := p.app + " " + f.key
			if distinct[k] == nil {
				distinct[k] = map[string]bool{}
			}
			if len(distinct[k]) <= maxKinds {
				distinct[k][f.val] = true
			}
		}
	}
	var kinds []*kind
	byShape := map[string]*kind{}
	for i, p := range src.all {
		if p == nil {
			continue
		}
		var b strings.Builder
		b.WriteString(p.app + "|" + p.form)
		for _, f := range p.fields {
			b.WriteString("|" + f.key)
			if len(distinct[p.app+" "+f.key]) <= maxKinds && !strings.ContainsAny(f.val, "0123456789 ") {
				b.WriteString("=" + f.val)
			}
		}
		if len(p.fields) == 0 {
			b.WriteString("|" + shape(unquotedText(p.msg)))
		}
		k := byShape[b.String()]
		if k == nil {
			k = &kind{days: map[string]bool{}, senders: map[string]bool{}, words: SpeaksOfSignin(p.msg)}
			byShape[b.String()] = k
			kinds = append(kinds, k)
		}
		k.lines = append(k.lines, i)
		k.days[lines[i].Day] = true
		k.senders[sender(p.msg)] = true
	}
	slices.SortStableFunc(kinds, func(a, b *kind) int {
		if a.words != b.words {
			if a.words {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(len(b.days), len(a.days)), cmp.Compare(len(b.senders), len(a.senders)))
	})

	var taken []int
	of := make([]map[string]int, len(kinds))
	at := make([]int, len(kinds))
	for round := 0; round < packPerKind && len(taken) < PackSize; round++ {
		for n, k := range kinds {
			// Kinds that do not speak of signing in give one line each.
			if len(taken) >= PackSize || round > 0 && !k.words {
				continue
			}
			if of[n] == nil {
				of[n] = map[string]int{}
			}
			for at[n] < len(k.lines) {
				i := k.lines[at[n]]
				at[n]++
				who := sender(src.all[i].msg)
				if of[n][who] < packPerSender {
					of[n][who]++
					taken = append(taken, i)
					break
				}
			}
		}
	}
	slices.Sort(taken)
	out := make([]string, len(taken))
	for i, n := range taken {
		out[i] = lines[n].Line
	}
	return out
}

// sender is the first address a line names, "" when it names none.
func sender(msg string) string {
	for _, t := range tokens(msg) {
		if t.kind == tokAddr {
			return msg[t.start:t.end]
		}
	}
	return ""
}
