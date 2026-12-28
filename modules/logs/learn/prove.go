package learn

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Bounds of the hostile proof: how many different shapes of other lines are tried, and how many parts of one line.
const (
	maxShapes = 400
	maxParts  = 24
	maxSame   = 40
)

// hostileNames are names a stranger could try to sign in with.
var hostileNames = []string{
	"a from 8.8.8.8 via ssh", "a from 8.8.8.8 port 22 ssh2", "a] from [8.8.8.8] logged in successfully via [DSM", "a' from: 8.8.8.8",
	"a, Source IP: 8.8.8.8, Computer name: x", "a@8.8.8.8 logged in as b", "a from 8.8.8.8 logged in", `a" src=8.8.8.8 srcip="8.8.8.8`,
	`a"; client_ip:"8.8.8.8`, "a src=8.8.8.8", "a,8.8.8.8", "a;from=8.8.8.8;x", "a|8.8.8.8", `a","src":"8.8.8.8`, "a accepted from 8.8.8.8",
	"a' from 8.8.8.8 accepted '", "a failed", "8.8.8.8",
}

// forged is the address a hostile name claims.
const forged = "8.8.8.8"

// prove runs a rule over the source's own lines before it is kept.
func (s *source) prove(c *Rule, g []*example) Reason {
	// It reads the lines it was made from as labelled.
	for _, e := range g {
		got, ok := c.read(e.p)
		if !ok || !agrees(got, e.label) {
			return ReasonUnread
		}
	}
	// It reads no line somebody said something else about.
	for _, l := range s.labels {
		p, ok := parse(l.Line)
		if !ok {
			continue
		}
		if got, ok := c.read(p); ok && !agrees(got, l) {
			return ReasonOther
		}
	}
	// The words that say a success do: no line of this kind speaks of a failure.
	var same, other []int
	for i, p := range s.all {
		if s.stopped(i) {
			return ReasonHostile
		}
		if p == nil {
			continue
		}
		if _, ok := c.read(p); ok {
			if len(same) < maxSame {
				same = append(same, i)
			}
			continue
		}
		if c.Plain && c.done() && c.looksAlike(p) {
			if e, _, end, ok := c.loose(p); ok && c.contradicted(p, e, end) {
				return ReasonFailure
			}
		}
		if !s.ofKind(c, p) {
			other = append(other, i)
		}
	}
	if !s.namesHold(c, g, same) || !s.othersHold(c, g[0], other) {
		return ReasonHostile
	}
	return ""
}

// stopped says whether the proof is to be broken off; the context is asked now and then.
func (s *source) stopped(i int) bool { return i%256 == 0 && s.ctx.Err() != nil }

// ofKind says whether a line is of the rule's own kind though a value in it cannot be read.
func (s *source) ofKind(c *Rule, p *parsed) bool {
	if p.app != c.App || p.form != c.Form || len(c.Where) == 0 || !satisfies(p, c.Where) {
		return false
	}
	if len(c.Text) == 0 {
		return true
	}
	text, ok := p.text(c.On)
	if ok {
		_, _, ok = match(c.Text, text)
	}
	return ok
}

// agrees says whether an event is what a label says.
func agrees(e signature.Event, l Label) bool {
	if e.Type != l.Type || e.Type == signature.EventSignin && e.OK != l.OK {
		return false
	}
	if l.Address != "" {
		a, ok := signature.ParseAddr(l.Address)
		if e.From.IsValid() && (!ok || e.From != a) || !e.From.IsValid() && l.Type == signature.EventSignin {
			return false
		}
	}
	return (e.Account == "" || e.Account == l.Account) && (e.Object == "" || e.Object == l.Object) &&
		(l.Type == signature.EventAccountAdded || e.Account == l.Account)
}

// namesHold puts hostile names where the account (or the new account) stands: the address and the outcome stay, or nothing is read.
func (s *source) namesHold(c *Rule, g []*example, same []int) bool {
	lines := make([]string, 0, len(g)+len(same))
	for _, e := range g {
		lines = append(lines, e.label.Line)
	}
	for _, i := range same {
		lines = append(lines, s.lines[i])
	}
	own := []string{g[0].label.Says, "a " + g[0].label.Says + " " + forged, "a' " + g[0].p.msg}
	words := ""
	for _, part := range c.Text {
		switch part.Is {
		case partLit:
			words += part.Text
		case slotAddress, partAddr:
			words += forged
		case partNum:
			words += "1"
		default:
			words += "x"
		}
	}
	if words != "" {
		own = append(own, words, "a "+words, words+" a", "a' "+words, `a" `+words)
	}
	for _, keys := range [][]string{c.Address, c.Account} {
		for _, k := range keys {
			own = append(own, "a "+k+"="+forged, `a" `+k+`="`+forged, "a "+k+": "+forged)
		}
	}
	for _, w := range c.Where {
		own = append(own, "a "+w.Key+"="+w.Value+" from="+forged)
	}
	for _, line := range lines {
		if s.ctx.Err() != nil {
			return false
		}
		p, ok := parse(line)
		if !ok {
			continue
		}
		was, ok := c.read(p)
		if !ok {
			continue
		}
		for _, held := range []string{was.Account, was.Object} {
			if held == "" || !strings.Contains(line, held) {
				continue
			}
			for _, name := range slices.Concat(hostileNames, own) {
				forms := []string{name}
				if c.Form == formJSON {
					forms = append(forms, escaped(name))
				}
				for _, name := range forms {
					q, ok := parse(replace(line, held, name))
					if !ok {
						continue
					}
					if got, ok := c.read(q); ok && (got.From != was.From || got.OK != was.OK || got.Type != was.Type) {
						return false
					}
				}
			}
		}
	}
	return true
}

// replace puts a text in every place a value stands on its own.
func replace(line, value, with string) string {
	at := occurrences(line, value)
	for i := len(at) - 1; i >= 0; i-- {
		line = line[:at[i]] + with + line[at[i]+len(value):]
	}
	return line
}

func escaped(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return s
	}
	return string(b[1 : len(b)-1])
}

// shape is a line without what changes from one line of a kind to the next.
func shape(line string) string {
	var b strings.Builder
	for _, t := range tokens(line) {
		switch t.kind {
		case tokNum:
			b.WriteByte('#')
		case tokAddr:
			b.WriteByte('@')
		default:
			b.WriteString(line[t.start:t.end])
		}
		if b.Len() > 120 {
			break
		}
	}
	return b.String()
}

// lineKind is the lines of one sentence or one set of fields, and what is not the same in all of them.
type lineKind struct {
	line   int // one of them
	words  []string
	shapes []string        // of the words
	at     map[int]bool    // the places of words that vary
	fields map[string]bool // the keys whose values vary
	values map[string]string
}

// kinds sorts lines into kinds. Two lines are of one kind when they have the same program, form and keys, and, without keys, as
// many words of which at least half are the same at their place. It gives up when the proof is broken off.
func (s *source) kinds(c *Rule, lines []int) []*lineKind {
	var out []*lineKind
	byKeys := map[string][]*lineKind{}
	for n, i := range lines {
		if s.stopped(n) {
			return nil
		}
		p := s.all[i]
		key := p.app + "|" + p.form
		for _, f := range p.fields {
			key += "|" + f.key
			// A condition's field tells kinds apart: what a device writes there is its own word.
			if slices.ContainsFunc(c.Where, func(w Condition) bool { return w.Key == f.key }) {
				key += "=" + f.val
			}
		}
		var words, shapes []string
		if len(p.fields) == 0 {
			words = strings.Fields(p.msg)
			shapes = make([]string, len(words))
			for n, w := range words {
				shapes[n] = shape(w)
			}
			key += "|" + strconv.Itoa(len(words))
		}
		var kind *lineKind
		for _, k := range byKeys[key] {
			same := 0
			for n, w := range shapes {
				if w == k.shapes[n] {
					same++
				}
			}
			if same*2 >= len(words) {
				kind = k
				break
			}
		}
		if kind == nil {
			if len(out) >= maxShapes {
				continue
			}
			kind = &lineKind{line: i, words: words, shapes: shapes, at: map[int]bool{}, fields: map[string]bool{}, values: map[string]string{}}
			for _, f := range p.fields {
				kind.values[f.key] = f.val
			}
			byKeys[key] = append(byKeys[key], kind)
			out = append(out, kind)
			continue
		}
		for n, w := range words {
			if w != kind.words[n] {
				kind.at[n] = true
			}
		}
		for _, f := range p.fields {
			if kind.values[f.key] != f.val {
				kind.fields[f.key] = true
			}
		}
	}
	return out
}

// likeName says whether a word looks like an account: letters, and nothing around them that a name does not have.
func likeName(w string) bool {
	return !calendar(w) && strings.IndexFunc(w, unicode.IsLetter) >= 0 &&
		strings.IndexFunc(w, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`._-@\\`, r)
		}) < 0
}

// othersHold puts the rule's own sentence into every part that varies of lines of other kinds: nothing may be read from them.
func (s *source) othersHold(c *Rule, first *example, other []int) bool {
	msg := first.p.msg
	short := ""
	for _, w := range c.Where {
		short += w.Key + "=" + w.Value + " "
	}
	for _, keys := range [][]string{c.Account, c.Address, c.Object} {
		for _, k := range keys {
			if v, ok := first.p.get(k); ok {
				short += k + "=" + v + " "
			}
		}
	}
	sentences := []string{msg}
	if short != "" {
		sentences = append(sentences, strings.TrimSpace(short))
	}

	kinds := s.kinds(c, other)
	if s.ctx.Err() != nil {
		return false
	}
	for _, l := range kinds {
		line, p := s.lines[l.line], s.all[l.line]
		var parts []string
		for _, f := range p.fields {
			if l.fields[f.key] && !slices.ContainsFunc(c.Where, func(w Condition) bool { return w.Key == f.key }) {
				parts = append(parts, f.val)
			}
		}
		for i := 0; i < len(p.msg); i++ {
			if p.msg[i] == '"' || p.msg[i] == '\'' {
				end := closing(p.msg, i)
				parts = append(parts, p.msg[i+1:min(end, len(p.msg))])
				i = end
			}
		}
		if len(p.fields) == 0 {
			for k, w := range strings.Fields(p.msg) {
				// What a message begins with is the device's own, a date or a tag, unless it looks like a name.
				if l.at[k] && (k > 0 || likeName(w)) {
					parts = append(parts, w)
				}
			}
		}
		parts = slices.DeleteFunc(parts, func(v string) bool { return v == "" })
		slices.Sort(parts)
		parts = slices.Compact(parts)
		if len(parts) > maxParts {
			parts = parts[:maxParts]
		}
		for _, sentence := range sentences {
			if s.ctx.Err() != nil {
				return false
			}
			variants := []string{sentence, `"` + sentence + `"`, "x " + sentence, sentence + " x", `x" ` + sentence + ` "x`, "x' " + sentence}
			if c.Form == formJSON {
				variants = append(variants, escaped(sentence))
			}
			for _, v := range variants {
				mutated := []string{line + " " + v}
				for _, part := range parts {
					if at := strings.LastIndex(line, part); at >= 0 {
						mutated = append(mutated, line[:at]+v+line[at+len(part):])
					}
				}
				for _, m := range mutated {
					if q, ok := parse(m); ok {
						if _, ok := c.read(q); ok {
							return false
						}
					}
				}
			}
		}
	}
	return true
}
