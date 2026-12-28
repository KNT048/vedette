package learn

import (
	"context"
	"slices"
	"strings"

	"github.com/knt048/vedette/modules/logs/signature"
)

// maxLines is how many of a source's newest lines a reading is derived from and proven on.
const maxLines = 20000

// example is one labelled line a rule was made from.
type example struct {
	label Label
	p     *parsed
	rule  Rule
	spans []span // the pieces pointed at in the text of the template
}

// Derive makes rules from labels and proves them on lines, the newest lines of the same source. It takes a while on many lines: when
// ctx ends it gives up and returns no rule, and the caller asks ctx why.
func Derive(ctx context.Context, labels []Label, lines []string) (Reading, []Refused) {
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	source := newSource(lines)
	source.ctx = ctx
	var refused []Refused
	refuse := func(l Label, why Reason) {
		refused = append(refused, Refused{Line: l.Line, Type: l.Type, OK: l.OK, Reason: why})
	}

	var groups [][]*example
	for _, l := range labels {
		e, why := read(l)
		if why != "" {
			refuse(l, why)
			continue
		}
		k := slices.IndexFunc(groups, func(g []*example) bool { return join(g[0], e) })
		if k < 0 {
			groups = append(groups, []*example{e})
			continue
		}
		groups[k] = append(groups[k], e)
	}

	var out Reading
	for _, g := range groups {
		if ctx.Err() != nil {
			return Reading{}, nil
		}
		rule := g[0].rule
		source.conditions(&rule, g)
		source.alike(&rule, g)
		why := source.prove(&rule, g, labels)
		if why != "" {
			for _, e := range g {
				refuse(e.label, why)
			}
			continue
		}
		rule.Others = source.others(&rule, g[0].label.Says)
		if !slices.ContainsFunc(out.Rules, func(r Rule) bool { return same(r, rule) }) {
			out.Rules = append(out.Rules, rule)
		}
	}
	if ctx.Err() != nil { // a proof that was broken off proves nothing
		return Reading{}, nil
	}
	return out, refused
}

// same says whether two rules read the same lines the same way.
func same(a, b Rule) bool {
	return a.Type == b.Type && a.OK == b.OK && a.App == b.App && a.Form == b.Form && a.On == b.On && a.First == b.First && a.Columns == b.Columns &&
		slices.Equal(a.Where, b.Where) && slices.Equal(a.Text, b.Text) && slices.Equal(a.Account, b.Account) &&
		slices.Equal(a.Address, b.Address) && slices.Equal(a.Object, b.Object)
}

// read finds in a labelled line where each value stands, and makes a rule for this one line.
func read(l Label) (*example, Reason) {
	switch l.Type {
	case signature.EventSignin, signature.EventSignout, signature.EventAccountAdded:
	default:
		return nil, ReasonType
	}
	p, ok := parse(l.Line)
	if !ok {
		return nil, ReasonProgram
	}
	if l.Type == signature.EventSignin && (l.Account == "" || l.Address == "") || l.Type == signature.EventSignout && l.Account == "" ||
		l.Type == signature.EventAccountAdded && l.Object == "" {
		return nil, ReasonMissing
	}
	object := l.Object
	if l.Type != signature.EventAccountAdded {
		object = ""
	}
	if l.Account != "" && clean(l.Account, 64) != l.Account || object != "" && clean(object, 120) != object {
		return nil, ReasonValue
	}
	if a, ok := signature.ParseAddr(l.Address); l.Address != "" && (!ok || !signature.Countable(a)) {
		return nil, ReasonValue
	}
	if strings.TrimSpace(l.Says) == "" {
		return nil, ReasonNotFound
	}
	e := &example{label: l, p: p, rule: Rule{Type: l.Type, OK: l.Type == signature.EventSignin && l.OK, App: p.app, Form: p.form, Example: l.Line}}
	first, _ := p.get("#0") // "" for every form but a list
	e.rule.First = shape(first)

	// Where the values stand: a field that holds exactly the value, else a piece of one text.
	type wanted struct {
		value, slot string
		keys        *[]string
	}
	values := []wanted{{l.Account, slotAccount, &e.rule.Account}, {l.Address, slotAddress, &e.rule.Address}, {object, slotObject, &e.rule.Object}}
	var inText []wanted
	var used []string
	for _, w := range values {
		if w.value == "" {
			continue
		}
		if *w.keys = holding(p, w.value, w.slot); len(*w.keys) == 0 {
			inText = append(inText, w)
			continue
		}
		used = append(used, *w.keys...)
	}
	on, haveOn := "", false
	for _, w := range inText {
		key, ok := textOf(p, w.value, used)
		if !ok {
			return nil, ReasonNotFound
		}
		if haveOn && key != on {
			return nil, ReasonUnclear
		}
		on, haveOn = key, true
	}

	says, why := saidBy(p, withoutValues(l.Says, l.Account, l.Address, object), used, on, haveOn)
	if why != "" {
		return nil, why
	}
	e.rule.Where = says.where
	if says.inText {
		on, haveOn = says.on, true
	}
	if haveOn {
		text, _ := p.text(on)
		var spans []span
		for _, w := range inText {
			at := occurrences(text, w.value)
			if len(at) != 1 {
				return nil, ReasonUnclear
			}
			spans = append(spans, span{at[0], at[0] + len(w.value), w.slot})
		}
		if says.inText {
			at := -1
			for i := strings.Index(text, says.words); i >= 0; {
				if !slices.ContainsFunc(spans, func(s span) bool { return i < s.end && i+len(says.words) > s.start }) {
					at = i
					break
				}
				next := strings.Index(text[i+1:], says.words)
				if next < 0 {
					break
				}
				i += 1 + next
			}
			if at < 0 {
				return nil, ReasonUnclear
			}
			spans = append(spans, span{at, at + len(says.words), ""})
		}
		// A sign-out has no outcome a number could tell: a number in its words is a session's.
		if e.rule.Text, ok = template(text, spans, l.Type == signature.EventSignout); !ok {
			return nil, ReasonUnclear
		}
		e.rule.On, e.spans = on, spans
	}
	for _, keys := range [][]string{e.rule.Account, e.rule.Address, e.rule.Object} {
		if slices.ContainsFunc(keys, position) {
			e.rule.Columns = p.columns
		}
	}
	return e, ""
}

func position(key string) bool { return strings.HasPrefix(key, "#") }

// The names fields of accounts and of addresses tend to have. They only choose between fields that hold the same value.
var (
	accountNames = []string{"user", "usr", "account", "acct", "login", "who", "operator", "actor", "by", "name", "peer", "admin"}
	addressNames = []string{"src", "from", "addr", "ip", "client", "remote", "origin", "peer", "host"}
	objectNames  = []string{"item", "target", "new", "account", "user", "name", "object", "dst", "duser"}
)

// holding are the keys whose value is exactly this one. Of several those with a usual name for it are taken; they must agree in
// every line that is read.
func holding(p *parsed, value, slot string) []string {
	names, addr := accountNames, false
	switch slot {
	case slotAddress:
		names, addr = addressNames, true
	case slotObject:
		names = objectNames
	}
	want, _ := signature.ParseAddr(value)
	var all []string
	for _, f := range p.fields {
		v, ok := p.get(f.key)
		if !ok || slices.Contains(all, f.key) || position(f.key) && strings.Contains(f.val, "=") {
			continue
		}
		if v == value {
			all = append(all, f.key)
		} else if addr {
			if a, ok := signature.ParseAddr(v); ok && a == want {
				all = append(all, f.key)
			}
		}
	}
	usual := slices.DeleteFunc(slices.Clone(all), func(k string) bool {
		k = strings.ToLower(k)
		return !slices.ContainsFunc(names, func(n string) bool { return strings.Contains(k, n) })
	})
	if len(usual) > 0 {
		return usual
	}
	return all
}

// textOf is the text a value stands in as a piece of it: a field that holds more than the value, else the message.
func textOf(p *parsed, value string, used []string) (string, bool) {
	for _, f := range p.fields {
		if v, ok := p.get(f.key); ok && !position(f.key) && !slices.Contains(used, f.key) && len(occurrences(v, value)) == 1 {
			return f.key, true
		}
	}
	for _, f := range p.fields {
		if v, ok := p.get(f.key); ok && !slices.Contains(used, f.key) && len(occurrences(v, value)) == 1 {
			return f.key, true
		}
	}
	// Only a line of words has a message a template can run on.
	return "", p.form == formText && len(occurrences(p.msg, value)) > 0
}

// occurrences are the places a value stands in a text on its own: not glued to another word by a letter, a digit, "-" or ".".
func occurrences(text, value string) []int {
	var out []int
	glued := func(i, step int) bool {
		if i < 0 || i >= len(text) {
			return false
		}
		c := text[i]
		if c == '-' || c == '.' {
			j := i + step
			return j >= 0 && j < len(text) && wordByte(text[j])
		}
		return wordByte(c) || c == '_' || c >= 0x80
	}
	for i := 0; value != "" && i <= len(text)-len(value); i++ {
		if text[i:i+len(value)] == value && !glued(i-1, -1) && !glued(i+len(value), 1) {
			out = append(out, i)
		}
	}
	return out
}

// said is how the words that say what happened are part of the rule.
type said struct {
	where  []Condition
	inText bool
	on     string
	words  string
}

// withoutValues is the words of a label without the values in them: the longest piece between them, as words that hold the
// account or the address say nothing about what happened.
func withoutValues(words string, values ...string) string {
	pieces := []string{words}
	for _, v := range values {
		if v == "" {
			continue
		}
		var cut []string
		for _, piece := range pieces {
			at := occurrences(piece, v)
			from := 0
			for _, i := range at {
				cut = append(cut, piece[from:i])
				from = i + len(v)
			}
			cut = append(cut, piece[from:])
		}
		pieces = cut
	}
	if len(pieces) == 1 {
		return words
	}
	best := ""
	for _, piece := range pieces {
		// What leads to the value ("user=", "for '") goes with it.
		f := strings.Fields(strings.Trim(piece, ` '",;`))
		for len(f) > 0 && (strings.HasSuffix(f[len(f)-1], "=") || strings.HasSuffix(f[len(f)-1], ":")) {
			f = f[:len(f)-1]
		}
		if p := strings.Trim(strings.Join(f, " "), ` '",;`); len(p) > len(best) {
			best = p
		}
	}
	return best
}

// saidBy finds the words of a label: a field and its value, a field's whole value, a piece of a field, or a piece of the message.
func saidBy(p *parsed, words string, used []string, on string, haveOn bool) (said, Reason) {
	words = strings.TrimSpace(words)
	free := func(key string) (string, bool) {
		if slices.Contains(used, key) {
			return "", false
		}
		v, ok := p.get(key)
		return v, ok && v != "" && !masked(v)
	}
	if words == "" {
		return said{}, ReasonNotFound
	}
	condition := func(key, v string) (said, Reason) { return said{where: []Condition{{key, v}}}, "" }
	// Several "key=value" at once: each of them is a condition.
	if many := strings.Fields(words); len(many) > 1 {
		var where []Condition
		for _, w := range many {
			key, val, ok := strings.Cut(strings.Trim(w, `,;`), "=")
			if v, has := free(key); ok && has && v == strings.Trim(val, `"`) {
				where = append(where, Condition{key, v})
			}
		}
		if len(where) == len(many) {
			return said{where: where}, ""
		}
	}
	// "key=value", "key: value", "\"key\":\"value\"".
	trim := func(s string) string { return strings.Trim(strings.TrimSpace(s), `"'{},;`) }
	if i := strings.IndexAny(words, "=:"); i > 0 {
		key, val := trim(words[:i]), trim(words[i+1:])
		for _, f := range p.fields {
			if v, ok := free(f.key); ok && v == val && (f.key == key || strings.HasSuffix(f.key, "."+key)) {
				return condition(f.key, v)
			}
		}
	}
	for _, f := range p.fields {
		if v, ok := free(f.key); ok && (v == words || v == trim(words)) {
			return condition(f.key, v)
		}
	}
	// A piece of one field's value: of the field the values are in, when there is one.
	for _, f := range p.fields {
		v, ok := p.get(f.key)
		if !ok || haveOn && f.key != on || position(f.key) && strings.Contains(v, "=") || len(occurrences(v, words)) == 0 {
			continue
		}
		if !strings.ContainsAny(v, " \t") && !haveOn && !slices.Contains(used, f.key) {
			return condition(f.key, v)
		}
		if p.form != formText || strings.ContainsAny(v, " \t") || f.key == on && haveOn {
			return said{inText: true, on: f.key, words: words}, ""
		}
	}
	if p.form == formText && strings.Contains(p.msg, words) {
		if haveOn && on != "" {
			return said{}, ReasonUnclear
		}
		return said{inText: true, words: words}, ""
	}
	return said{}, ReasonNotFound
}

// join adds an example to a group when both ask for the same rule, and makes the group's template fit both.
func join(first, e *example) bool {
	a, b := &first.rule, &e.rule
	if a.Type != b.Type || a.OK != b.OK || a.App != b.App || a.Form != b.Form || a.On != b.On || a.First != b.First || a.Columns != b.Columns ||
		!slices.Equal(a.Where, b.Where) {
		return false
	}
	// The keys of two lines that name different fields for one value are not the same place.
	if !slices.Equal(a.Account, b.Account) && !overlap(a.Account, b.Account) || !slices.Equal(a.Address, b.Address) && !overlap(a.Address, b.Address) ||
		!slices.Equal(a.Object, b.Object) && !overlap(a.Object, b.Object) {
		return false
	}
	text, ok := merge(a.Text, b.Text, []string{first.label.Says, e.label.Says})
	if !ok && len(a.Text)+len(b.Text) > 0 {
		return false
	}
	a.Text = text
	// Two lines tell which of several fields it really is.
	a.Account, a.Address, a.Object = both(a.Account, b.Account), both(a.Address, b.Address), both(a.Object, b.Object)
	return true
}

func overlap(a, b []string) bool { return len(both(a, b)) > 0 }

func both(a, b []string) []string {
	var out []string
	for _, k := range a {
		if slices.Contains(b, k) {
			out = append(out, k)
		}
	}
	return out
}

// source is what the newest lines of a source show about its fields.
type source struct {
	ctx   context.Context // of the Derive: nil for Pack
	lines []string
	all   []*parsed // nil for a line that is never read
}

func newSource(lines []string) *source {
	s := &source{lines: lines, all: make([]*parsed, len(lines))}
	for i, l := range lines {
		if p, ok := parse(l); ok {
			s.all[i] = p
		}
	}
	return s
}

// values counts, for one program and form, the lines that have each key and the different values it has.
func (s *source) values(c *Rule, keep func(*parsed) bool) (n int, has map[string]int, distinct map[string]map[string]bool) {
	has, distinct = map[string]int{}, map[string]map[string]bool{}
	for _, p := range s.all {
		if p == nil || p.app != c.App || p.form != c.Form || !keep(p) {
			continue
		}
		n++
		seen := map[string]bool{}
		for _, f := range p.fields {
			if !seen[f.key] {
				seen[f.key] = true
				has[f.key]++
			}
			if distinct[f.key] == nil {
				distinct[f.key] = map[string]bool{}
			}
			if len(distinct[f.key]) <= 64 {
				distinct[f.key][f.val] = true
			}
		}
	}
	return n, has, distinct
}

func satisfies(p *parsed, where []Condition) bool {
	for _, w := range where {
		if v, ok := p.get(w.Key); !ok || v != w.Value {
			return false
		}
	}
	return true
}

// Bounds of a field that tells the kind of a line, and of one that tells how it ended.
const (
	maxKinds    = 32
	maxOutcomes = 8
)

// conditions adds to a rule the fields that tell its kind of line from others: a field nearly every line of the source has, with
// few values (a category), and for sign-ins and sign-outs a field that tells how something ended among the lines the rule would
// read, so that "result=3" is not read like "result=0".
func (s *source) conditions(c *Rule, g []*example) {
	taken := slices.Concat(c.Account, c.Address, c.Object, []string{c.On})
	for _, w := range c.Where {
		taken = append(taken, w.Key)
	}
	constant := func(key string) (string, bool) {
		v, ok := g[0].p.get(key)
		for _, e := range g[1:] {
			if other, has := e.p.get(key); !has || other != v {
				return "", false
			}
		}
		return v, ok && v != "" && len(v) <= 40 && !strings.ContainsAny(v, " \t") && !masked(v)
	}
	names := slices.Concat(accountNames, addressNames)
	add := func(n int, has map[string]int, distinct map[string]map[string]bool, outcome bool) {
		for _, f := range g[0].p.fields {
			d := len(distinct[f.key])
			v, ok := constant(f.key)
			if !ok || d < 2 || slices.Contains(taken, f.key) || position(f.key) && strings.Contains(v, "=") {
				continue
			}
			digits := strings.ContainsAny(v, "0123456789")
			if outcome {
				if d > maxOutcomes || !statusKey(f.key) && (!position(f.key) || digits) {
					continue
				}
			} else if d > maxKinds || digits || has[f.key]*5 < n*4 ||
				slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(f.key, name) }) {
				continue
			}
			c.Where = append(c.Where, Condition{f.key, v})
			taken = append(taken, f.key)
		}
	}
	n, has, distinct := s.values(c, func(*parsed) bool { return true })
	add(n, has, distinct, false)
	if c.Type == signature.EventAccountAdded {
		return
	}
	n, has, distinct = s.values(c, func(p *parsed) bool {
		if !satisfies(p, c.Where) {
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
	})
	add(n, has, distinct, true)
}

// alike notes what the lines of a rule's kind look like: the names all examples have, those of any line the rule reads that is
// near enough to them, and the examples' words outside fields.
func (s *source) alike(c *Rule, g []*example) {
	if c.Form != formText && c.Form != formColon && c.Form != formJSON && c.Form != formCEF {
		return
	}
	have := g[0].p.names()
	var known []string
	for _, e := range g {
		names := e.p.names()
		have = both(have, names)
		for _, n := range names {
			if !slices.Contains(known, n) {
				known = append(known, n)
			}
		}
		c.Stray = max(c.Stray, e.p.stray)
	}
	if len(have) == 0 {
		return
	}
	c.Have, c.Known = have, known
	all := slices.Clone(known)
	for _, p := range s.all {
		if p == nil {
			continue
		}
		if _, ok := c.read(p); ok {
			for _, n := range p.names() {
				if !slices.Contains(all, n) {
					all = append(all, n)
				}
			}
		}
	}
	slices.Sort(all)
	c.Known = all
	slices.Sort(c.Have)
}

// others are the values the field of the words has in other lines of the same kind: what a person is asked about.
func (s *source) others(c *Rule, says string) []string {
	var out []string
	for i, w := range c.Where {
		if !strings.Contains(says, w.Value) && !statusKey(w.Key) {
			continue
		}
		rest := slices.Delete(slices.Clone(c.Where), i, i+1)
		for _, p := range s.all {
			if p == nil || p.app != c.App || p.form != c.Form || !satisfies(p, rest) || len(out) >= 10 {
				continue
			}
			if v, ok := p.get(w.Key); ok && v != w.Value && v != "" && shortValue(v) {
				if pair := w.Key + "=" + v; !slices.Contains(out, pair) {
					out = append(out, pair)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func shortValue(v string) bool { return len(v) <= 40 && !strings.Contains(v, " ") && !masked(v) }
