package learn

import (
	"slices"
	"strings"
)

// slots are what the slots of a template held, and the numbers it met, in their order.
type slots struct {
	account, address, object *string
	nums                     []token
	// more is how many other addresses stand behind the template, when a name stands in it: the genuine one could be among them.
	more int
}

// match reads a text with a template from its first character on. end is where the template stopped in the text.
//
// A name has no end of its own: it goes up to the words that follow its slot, and those must stand once in the rest of the text, so
// that a name that holds them gives nothing.
func match(parts []Part, text string) (got slots, end int, ok bool) {
	toks := tokens(text)
	at := 0
	lit := func(i int, want string) bool {
		if i >= len(toks) {
			return false
		}
		if toks[i].kind == tokSpace {
			return want == " "
		}
		return text[toks[i].start:toks[i].end] == want
	}
	free := false // a name stands before the address or other words: what follows the template is looked at too
	var delimiters [][]string
	for n, part := range parts {
		if part.Is == slotAccount || part.Is == slotObject {
			var after []string
			for _, next := range parts[n+1:] {
				if next.Is != partLit {
					break
				}
				after = append(after, next.Text)
			}
			to := len(toks)
			if len(after) > 0 {
				found := 0
				for i := at; i+len(after) <= len(toks); i++ {
					if matchesAt(lit, i, after) {
						if found == 0 {
							to = i
						}
						found++
					}
				}
				if found != 1 {
					return got, 0, false
				}
				delimiters = append(delimiters, after)
			} else if n+1 < len(parts) {
				return got, 0, false
			}
			if to <= at {
				return got, 0, false
			}
			held := toks[at:to]
			if held[0].kind == tokSpace || held[len(held)-1].kind == tokSpace || slices.ContainsFunc(held, func(t token) bool { return t.kind == tokAddr }) {
				return got, 0, false
			}
			v := text[held[0].start:held[len(held)-1].end]
			// Only quotes say where a name of several words begins and ends, and such a name holds no quote of their kind.
			if strings.ContainsAny(v, " \t") && !quoted(text, held[0].start, held[len(held)-1].end) {
				return got, 0, false
			}
			slot := &got.account
			if part.Is == slotObject {
				slot = &got.object
			}
			if *slot != nil && **slot != v {
				return got, 0, false
			}
			*slot = &v
			free = free || n+1+len(after) < len(parts)
			at = to
			continue
		}
		if at >= len(toks) {
			return got, 0, false
		}
		t := toks[at]
		v := text[t.start:t.end]
		switch part.Is {
		case partLit:
			if !lit(at, part.Text) {
				return got, 0, false
			}
		case partWord:
			if t.kind != tokWord {
				return got, 0, false
			}
		case partNum:
			if t.kind != tokNum || part.Text != "" && !slices.Contains(strings.Fields(part.Text), v) {
				return got, 0, false
			}
			got.nums = append(got.nums, t)
		case partAddr:
			if t.kind != tokAddr {
				return got, 0, false
			}
		case slotAddress:
			if t.kind != tokAddr || got.address != nil && *got.address != v {
				return got, 0, false
			}
			got.address = &v
		default:
			return got, 0, false
		}
		at++
	}
	if at < len(toks) {
		end = toks[at].start
	} else {
		end = len(text)
	}
	// Behind a name the genuine words may follow forged ones: then they, or the genuine address, are still to come.
	if free {
		for i := at; i < len(toks); i++ {
			if toks[i].kind == tokAddr && (got.address == nil || text[toks[i].start:toks[i].end] != *got.address) {
				got.more++
			}
			for _, d := range delimiters {
				if matchesAt(lit, i, d) {
					return got, 0, false
				}
			}
		}
	}
	return got, end, true
}

// quoted says whether text[start:end] stands between two quotes of a kind and holds none of them.
func quoted(text string, start, end int) bool {
	return start > 0 && end < len(text) && (text[start-1] == '\'' || text[start-1] == '"') && text[end] == text[start-1] &&
		strings.IndexByte(text[start:end], text[start-1]) < 0
}

func matchesAt(lit func(int, string) bool, i int, words []string) bool {
	for k, w := range words {
		if !lit(i+k, w) {
			return false
		}
	}
	return true
}

// span is a piece of a text that a label pointed at.
type span struct {
	start, end int
	is         string // a slot, or "" for the words that say what happened
}

// maxTail is how many tokens behind a name at the end of a template are kept to show where the name ends.
const maxTail = 6

// template makes the template of a text from the pieces pointed at: from the first token up to the last piece, or with whole up to the
// end of the text; numbers and addresses free, everything else as written; with anyNumber also the numbers in the words that say what
// happened. ok is false when a piece does not begin and end with a token, or where a name ends is not said.
func template(text string, spans []span, anyNumber, whole bool) ([]Part, bool) {
	toks := tokens(text)
	last := 0
	for _, s := range spans {
		last = max(last, s.end)
	}
	if whole {
		last = len(text)
	}
	var out []Part
	open := -1 // the part of the last name: words must stand behind it, or it ends the text
	i := 0
	for i < len(toks) {
		t := toks[i]
		if t.start >= last && (open < 0 || slices.ContainsFunc(out[open+1:], func(p Part) bool { return p.Is != partLit || strings.TrimSpace(p.Text) != "" })) {
			break
		}
		if k := slices.IndexFunc(spans, func(s span) bool { return s.is != "" && s.start == t.start }); k >= 0 {
			s := spans[k]
			for i < len(toks) && toks[i].start < s.end {
				i++
			}
			if toks[i-1].end != s.end || s.is == slotAddress && toks[i-1] != t {
				return nil, false
			}
			if s.is != slotAddress {
				if open >= 0 && len(out)-open <= 1 {
					return nil, false // two names with nothing between them
				}
				open = len(out)
			}
			out = append(out, Part{Is: s.is})
			continue
		}
		if slices.ContainsFunc(spans, func(s span) bool { return s.is != "" && s.start > t.start && s.start < t.end }) {
			return nil, false
		}
		says := slices.ContainsFunc(spans, func(s span) bool { return s.is == "" && t.start < s.end && t.end > s.start })
		lit := Part{Is: partLit, Text: text[t.start:t.end]}
		switch {
		case t.kind == tokSpace:
			lit.Text = " "
		case t.kind == tokNum && (!says || anyNumber):
			lit = Part{Is: partNum}
		case t.kind == tokAddr && !says:
			lit = Part{Is: partAddr}
		}
		// Behind the last piece only the words that end a name are kept, up to the first part that varies.
		if t.start >= last && open >= 0 && (lit.Is != partLit || len(out)-open > maxTail) {
			break
		}
		out = append(out, lit)
		i++
	}
	// The words behind a name must hold more than spaces, or the name must end the text.
	for n, p := range out {
		if p.Is != slotAccount && p.Is != slotObject {
			continue
		}
		solid, end := false, n+1
		for ; end < len(out) && out[end].Is == partLit; end++ {
			solid = solid || strings.TrimSpace(out[end].Text) != ""
		}
		if !solid && (end < len(out) || end > n+1 || i < len(toks)) {
			return nil, false
		}
	}
	return out, len(out) > 0
}

// merge makes one template of two that differ only in words or numbers outside the pointed pieces. keep are the words no merge
// frees: those that say what happened. With exact no word is free.
func merge(a, b []Part, keep []string, exact bool) ([]Part, bool) {
	if len(a) != len(b) || exact && !slices.Equal(a, b) {
		return nil, false
	}
	out := slices.Clone(a)
	for i := range a {
		x, y := a[i], b[i]
		switch {
		case x == y:
		case x.Is == partWord && y.Is == partLit && isWord(y.Text, keep):
		case y.Is == partWord && x.Is == partLit && isWord(x.Text, keep):
			out[i] = y
		case x.Is == partLit && y.Is == partLit && isWord(x.Text, keep) && isWord(y.Text, keep):
			out[i] = Part{Is: partWord}
		default:
			return nil, false
		}
	}
	return out, true
}

func isWord(s string, keep []string) bool {
	toks := tokens(s)
	return len(toks) == 1 && toks[0].kind == tokWord && !speaksOfFailure(s) &&
		!slices.ContainsFunc(keep, func(k string) bool { return strings.Contains(k, s) })
}
