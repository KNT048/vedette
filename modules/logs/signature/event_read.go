package signature

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Limits of the texts of an event, in characters.
const (
	maxAccountRunes = 64
	maxObjectRunes  = 120
)

// readEvent fills Event, Read and Inside of r: the rules of the kind's own file, then those of the programs that any machine may run; a
// kind without rules of its own gets the general reader and the session reader instead.
func (s *Set) readEvent(kind string, l *line, r *Result) []*eventRule {
	var used []*eventRule
	if l.spokenOver() {
		return nil
	}
	rd := s.events[kind]
	if l.env.App == "" && (rd == nil || !rd.file.NameFirst) {
		l = s.unwrapped(rd, l)
	}
	if rd != nil {
		if rd.skips(l) {
			r.Read = true
			return nil
		}
		used = rd.read(l, r)
	}
	if p := s.programs; p != nil && p != rd && !r.Read && l.env.App != "" && p.programs[strings.ToLower(l.env.App)] {
		used = p.read(l, r)
	}
	if rd == nil || len(rd.rules) == 0 {
		if generalKinds[kind] {
			generalRead(l, &r.Event)
		}
		if vpnKinds[kind] {
			sessionRead(l, &r.Event)
		}
	}
	if r.Event.Type != "" && (l.openEnd() || r.Event.General && l.cutText()) {
		if r.Event.General { // read by no format: which address is the device's is not known, nor what it said last
			r.Event.From = netip.Addr{}
			if r.Event.OK {
				r.Event = Event{}
				return used
			}
		}
		r.Event.Unsure |= UnsureCut
	}
	return used
}

// session says whether an event is about somebody who signs in or out: a line that a stranger can cause.
func session(typ string) bool {
	return typ == EventSignin || typ == EventSignout || typ == EventSession
}

// innerHeader is a header the syslog parser does not take as one, so that the line has no program: an ISO 8601 time (journald and
// current rsyslog), a BSD time with no priority or behind a relay's own header, and the tag GDM writes, which ends in "]".
var innerHeader = regexp.MustCompile(`^(?:(?:<\d{1,3}>)?(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ ` +
	`([A-Za-z][\w.\-]{0,47})\]?(?:\[\d{1,10}\])?: |(gdm-[a-z-]{1,40})\](?:\[\d{1,10}\])?: )`)

// unwrapped reads the program of such a header, only when the rules of programs or of the kind name it: every other line stays as it is.
func (s *Set) unwrapped(rd *eventReader, l *line) *line {
	m := innerHeader.FindStringSubmatch(l.text)
	if m == nil {
		return l
	}
	app := m[1] + m[2]
	known := s.programs != nil && s.programs.programs[strings.ToLower(app)]
	if !known && rd != nil {
		known = slices.ContainsFunc(rd.rules, func(c *eventRule) bool { return slices.Contains(c.apps, strings.ToLower(app)) })
	}
	if !known {
		return l
	}
	n := &line{full: l.full, env: l.env, text: l.text[len(m[0]):], beyond: l.beyond}
	n.env.App = app
	return n
}

func (rd *eventReader) skips(l *line) bool {
	for _, c := range rd.skip {
		if v, ok, dup := l.value(rd, c.ref); ok && !dup && slices.Contains(c.values, v) {
			return true
		}
	}
	return false
}

// read applies the first rule that fits, and returns it after the rules that marked the line. A line that a rule was passed over for,
// because a field stands in it twice, is not looked away from: it may be the refusal whose name wrote the second one.
func (rd *eventReader) read(l *line, r *Result) []*eventRule {
	var used []*eventRule
	isCopy := false
	for _, c := range rd.rules {
		m, ok := c.fits(rd, l)
		if !ok {
			continue
		}
		if (c.Type == ruleSkip || c.Type == ruleConn) && l.passed {
			return used
		}
		used = append(used, c)
		if c.Type == "" {
			isCopy = true
			continue
		}
		r.Read = true
		switch c.Type {
		case ruleSkip:
		case ruleConn:
			if !r.Inside.Dst.IsValid() {
				r.Inside = c.inside(rd, l, m)
			}
		default:
			r.Event, r.Partial = c.event(rd, l, m), c.Partial
			r.Event.Copy = r.Event.Copy || isCopy
			// Only of an event with a number (Windows) is it known which of its fields stand before a name (labelPlace, afterNames).
			if session(r.Event.Type) && len(rd.ids) == 0 && (l.openEnd() || c.inText && len(l.full) >= DeviceCut) {
				r.Event, r.Partial, r.Read = Event{}, false, false
			}
		}
		return used
	}
	return used
}

// fits says whether every condition of the rule holds, and gives what its pattern matched.
func (c *eventRule) fits(rd *eventReader, l *line) ([]string, bool) {
	if c.apps != nil && !slices.ContainsFunc(c.apps, func(a string) bool { return strings.EqualFold(a, l.env.App) }) {
		return nil, false
	}
	if c.Has != "" && !strings.Contains(l.full, c.Has) {
		return nil, false
	}
	// A field that the line writes twice, differently, decides nothing: a name that closes its quote can write one of them.
	for _, w := range c.when {
		if v, ok, dup := l.value(rd, w.ref); !ok || l.unclear(dup) || !slices.Contains(w.values, v) {
			return nil, false
		}
	}
	for _, n := range c.not {
		if v, ok, dup := l.value(rd, n.ref); ok && (l.unclear(dup) || slices.Contains(n.values, v)) {
			return nil, false
		}
	}
	for _, k := range c.like {
		if v, ok, dup := l.value(rd, k.ref); !ok || l.unclear(dup) || !k.re.MatchString(v) {
			return nil, false
		}
	}
	if c.pattern == nil {
		return nil, true
	}
	text := l.text
	if c.on != nil {
		v, ok, dup := l.value(rd, *c.on)
		if !ok || l.unclear(dup) {
			return nil, false
		}
		text = v
	}
	m := c.pattern.FindStringSubmatch(text)
	return m, m != nil
}

// unclear notes that a rule is passed over because of dup.
func (l *line) unclear(dup bool) bool {
	l.passed = l.passed || dup
	return dup
}

// taken is the value of one field of a rule: the group of the pattern, else the first reference of take that has one. dup: the line writes
// it twice, differently, and then it has none.
func (c *eventRule) taken(rd *eventReader, l *line, m []string, name string) (string, bool) {
	if c.pattern != nil {
		if i := c.pattern.SubexpIndex(name); i >= 0 && i < len(m) && !noValue(m[i]) {
			return m[i], false
		}
	}
	for _, f := range c.take {
		if f.name != name {
			continue
		}
		for _, alt := range f.alts {
			var parts []string
			for _, ref := range alt {
				v, ok, dup := l.value(rd, ref)
				if dup {
					return "", true
				}
				if ok && !noValue(v) {
					parts = append(parts, v)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " "), false
			}
		}
	}
	return "", false
}

// noValue says whether a device wrote one of the ways of writing nothing.
func noValue(v string) bool {
	switch v {
	case "", "-", "N/A", "::1", "127.0.0.1":
		return true
	}
	return false
}

func (c *eventRule) event(rd *eventReader, l *line, m []string) Event {
	e := Event{Type: c.Type, Class: c.Class, Action: c.Action, Admin: c.Admin, Weight: c.Weight, Form: c.Form, Copy: c.Copy}
	e.OK = c.OK != nil && *c.OK
	l.usedData = false
	account, dup := c.taken(rd, l, m, "account")
	if dup {
		e.Unsure |= UnsureAccount
	}
	for strings.Contains(account, `\\`) { // CORP\\anna in a text that escapes a backslash: no name has two of them
		account = strings.ReplaceAll(account, `\\`, `\`)
	}
	e.Account = plain(account, maxAccountRunes)
	from, dup := c.taken(rd, l, m, "from")
	if dup {
		e.Unsure |= UnsureFrom
	}
	if a, ok := ParseAddr(from); ok && Countable(a) {
		e.From = a
	}
	object, _ := c.taken(rd, l, m, "object")
	e.Object = plain(object, maxObjectRunes)
	group, _ := c.taken(rd, l, m, "group")
	e.Group = plain(group, maxAccountRunes)
	assigned, _ := c.taken(rd, l, m, "assigned")
	if a, ok := ParseAddr(assigned); ok && officeAddr(a) {
		e.Assigned = a
	}
	if l.cut && l.usedData {
		e.Unsure |= UnsureCut
	}
	if c.Change {
		changeType(&e)
	}
	return e
}

// officeAddr says whether an address can be one of the office network.
func officeAddr(a netip.Addr) bool { return LocalOK(a) || a.Is6() && a.IsPrivate() }

func (c *eventRule) inside(rd *eventReader, l *line, m []string) InsideConn {
	src, _ := c.taken(rd, l, m, "src")
	dst, _ := c.taken(rd, l, m, "dst")
	port, _ := c.taken(rd, l, m, "port")
	a, ok1 := ParseAddr(src)
	b, ok2 := ParseAddr(dst)
	if !ok1 || !ok2 {
		return InsideConn{}
	}
	return insideOf(a, b, port)
}

func insideOf(src, dst netip.Addr, port string) InsideConn {
	if !officeAddr(src) || !officeAddr(dst) || src == dst {
		return InsideConn{}
	}
	n, _ := strconv.ParseUint(port, 10, 16) // 0: not said
	return InsideConn{Src: src, Dst: dst, Port: uint16(n)}
}

// plain makes a text a stranger wrote fit to keep: valid UTF-8, one line, no control or format characters, at most most characters.
func plain(s string, most int) string {
	if s == "" {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 1 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] { // quoted as a whole
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	n := 0
	for i := range s {
		if n++; n > most {
			s = strings.TrimSpace(s[:i])
			break
		}
	}
	if noValue(s) {
		return ""
	}
	return s
}

// Reads says what the box reads from a kind of device.
func (s *Set) Reads(kind string) Reads {
	if s.events == nil {
		return ReadsNone
	}
	rd := s.events[kind]
	if rd == nil || len(rd.rules) == 0 {
		if generalKinds[kind] {
			return ReadsSignins
		}
		return ReadsNone
	}
	reads := ReadsNone
	for _, c := range rd.rules {
		switch c.Type {
		case "", ruleSkip, ruleConn:
		case EventSignin, EventSignout, EventSession:
			reads = ReadsSignins
		default:
			return ReadsChanges
		}
	}
	return reads
}
