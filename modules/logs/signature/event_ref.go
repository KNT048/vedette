package signature

import (
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/knt048/vedette/modules/logs/listen"
)

// The field references of the event rules, and the one line they are read from. A line is parsed once: the syslog header by Of, and each
// of the other forms (key=value pairs, JSON, CSV, CEF) the first time a rule asks, for the signature and the event together.

type refKind uint8

const (
	refKey refKind = iota
	refCSV
	refCEF
	refData
	refWin
	refID
	refApp
	refMsgID
	refSD
	refCut
	refFirst
)

type fieldRef struct {
	kind          refKind
	name, section string
	n             int
	part          string // of a key or a cef:key: "()" the text in its last parentheses, "|addr" the address in front of its port; "" all of it
}

const maxCSVField = 99

// parseRef reads a reference (EventRule says what each form means).
func parseRef(s string) (fieldRef, error) {
	bad := func() (fieldRef, error) { return fieldRef{}, fmt.Errorf("bad reference %q", s) }
	switch s {
	case "id":
		return fieldRef{kind: refID}, nil
	case "app":
		return fieldRef{kind: refApp}, nil
	case "msgid":
		return fieldRef{kind: refMsgID}, nil
	case "cut":
		return fieldRef{kind: refCut}, nil
	case "first":
		return fieldRef{kind: refFirst}, nil
	}
	part := ""
	for _, p := range []string{"()", "|addr"} {
		if name, ok := strings.CutSuffix(s, p); ok {
			s, part = name, p
			break
		}
	}
	if prefix, rest, ok := strings.Cut(s, ":"); ok {
		if rest == "" || len(rest) > 100 || part != "" && prefix != "cef" {
			return bad()
		}
		switch prefix {
		case "csv":
			n, err := strconv.Atoi(rest)
			if err != nil || n < 0 || n > maxCSVField {
				return bad()
			}
			return fieldRef{kind: refCSV, n: n}, nil
		case "cef":
			return fieldRef{kind: refCEF, name: rest, part: part}, nil
		case "data":
			return fieldRef{kind: refData, name: rest}, nil
		case "sd":
			return fieldRef{kind: refSD, name: rest}, nil
		case "win":
			section, label, ok := strings.Cut(rest, "/")
			if !ok || label == "" {
				return bad()
			}
			return fieldRef{kind: refWin, section: section, name: label}, nil
		}
		return bad()
	}
	if !validKey(s) {
		return bad()
	}
	return fieldRef{kind: refKey, name: s, part: part}, nil
}

type kvPair struct{ key, val string }

// line is one log line and what has been parsed of it.
type line struct {
	env  listen.Envelope
	full string // the whole line
	text string // the message; the whole line when the header left none (a structured line without a message)

	pairsRead, colonRead, jsonRead, csvRead, cefRead, sdRead, idRead bool

	pairs, colon []kvPair
	data, ext    map[string]string // JSON members; CEF extension
	dataDup      map[string]bool
	extDup       map[string]bool
	csv          []string
	csvPos       int
	cef          *listen.CEF
	sd           []kvPair
	id           string
	low          string
	torn         bool // a quoted value of a pair ends in the middle of a word: somebody closed the quote in it
	sdTorn       bool // the same, of the structured data of RFC 5424
	half         bool // the line ends inside a quoted value: the device or the listener cut it
	passed       bool // a rule was passed over because it is not known which text of a field is the device's
	cut          bool // the JSON object was cut or broken
	usedData     bool // an event was read from it
	beyond       bool // the line goes on past what was received
}

func newLine(raw string) *line {
	l := &line{full: raw, env: listen.ParseSyslog(raw)}
	if l.text = l.env.Msg; l.text == "" {
		l.text = raw
	}
	return l
}

// keyValues are the key=value pairs of the line, at most maxPairs: "key=value" and key="quoted value", split at spaces (at commas in a
// line that starts "date=YYYY-MM-DD,").
func (l *line) keyValues() []kvPair {
	if l.pairsRead {
		return l.pairs
	}
	l.pairsRead = true
	s := l.text
	if !strings.Contains(s, "=") {
		return nil
	}
	l.pairs = make([]kvPair, 0, min(strings.Count(s, "="), maxPairs))
	sep := byte(' ')
	if len(s) > 15 && strings.HasPrefix(s, "date=") && s[15] == ',' { // FortiGate's CSV format: date=2026-12-10,time=...
		sep = ','
	}
	for i := 0; i < len(s) && len(l.pairs) < maxPairs; {
		if s[i] == sep {
			i++
			continue
		}
		j := i
		for j < len(s) && isKeyByte(s[j]) {
			j++
		}
		if j == i || j >= len(s) || s[j] != '=' {
			for j < len(s) && s[j] != sep { // not a pair: skip the word
				if s[j] == ':' && j+1 < len(s) && s[j+1] == '"' { // key:"value": a name in it must not add a pair
					j = closingQuote(s, j+1)
				}
				j++
			}
			j = min(j, len(s))
			if j == i {
				j++
			}
			i = j
			continue
		}
		key := s[i:j]
		j++
		var val string
		if j < len(s) && s[j] == '"' {
			k := closingQuote(s, j)
			if k >= len(s) {
				l.half = true
				break
			}
			val = s[j+1 : k]
			l.torn = l.torn || !endsValue(s, k)
			j = k + 1
		} else {
			k := j
			for k < len(s) && s[k] != sep {
				k++
			}
			val, j = s[j:k], k
			l.torn = l.torn || strings.IndexByte(val, '"') >= 0
		}
		l.pairs = append(l.pairs, kvPair{key, val})
		i = j
	}
	return l.pairs
}

// openEnd says whether the line may have lost what the device wrote behind a name: a name that is long enough pushes the address and the
// outcome out of the line, after it wrote others in their place.
func (l *line) openEnd() bool { return l.beyond || l.half }

// DeviceCut is how long a line is that a device may have cut itself: many stop at 1,024 bytes, header and all or not. Nothing in such a line
// says so. The longest sentence about a sign-in seen from any maker has 693; lines in fields are longer (Check Point: 1,506), and are read.
const DeviceCut = 1000

// cutText says whether the line is a sentence, in no fields, that a device may have cut.
func (l *line) cutText() bool {
	return len(l.full) >= DeviceCut && l.header() == nil && len(l.fields()) == 0 && len(l.structured()) == 0 && len(l.members()) == 0
}

// closingQuote returns where the quoted text that starts at s[i] ends: its closing quote, or the end of s.
func closingQuote(s string, i int) int {
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return len(s)
}

// endsValue says whether the quote at s[i] can be the one a device closes a value with: the line goes on with something that parts two
// fields, or ends. One in the middle of text says that somebody wrote a quote into a value, and then nothing tells the device's fields
// from theirs.
func endsValue(s string, i int) bool {
	return i == len(s)-1 || strings.IndexByte(" \t,;]})>|", s[i+1]) >= 0
}

// colonPairs are the key:"value" pairs of the line (Check Point).
func (l *line) colonPairs() []kvPair {
	if l.colonRead {
		return l.colon
	}
	l.colonRead = true
	s := l.text
	if !strings.Contains(s, `:"`) {
		return nil
	}
	for i := 0; i < len(s) && len(l.colon) < maxPairs; i++ {
		if s[i] != '"' {
			continue
		}
		end := closingQuote(s, i)
		if end >= len(s) {
			l.half = true
			break
		}
		if i >= 2 && s[i-1] == ':' {
			k := i - 1
			for k > 0 && isKeyByte(s[k-1]) {
				k--
			}
			if k < i-1 && (k == 0 || strings.IndexByte(" [;{", s[k-1]) >= 0) {
				l.colon = append(l.colon, kvPair{s[k : i-1], s[i+1 : end]})
			}
		}
		l.torn = l.torn || !endsValue(s, end)
		i = end
	}
	return l.colon
}

// find returns the first value of key among the pairs, and whether a later one differs.
func find(pairs []kvPair, key string) (val string, ok, dup bool) {
	for _, p := range pairs {
		if p.key != key {
			continue
		}
		if !ok {
			val, ok = p.val, true
		} else if p.val != val {
			return val, true, true
		}
	}
	return val, ok, false
}

var unescape = strings.NewReplacer(`\"`, `"`, `\\`, `\`)

// colonForm says whether the line writes its fields as key:"value" (Check Point) and not as key=value. What stands first decides: the
// device writes its first field before any text of a stranger.
func (l *line) colonForm() bool {
	i, j := strings.Index(l.text, `:"`), strings.IndexByte(l.text, '=')
	return i >= 0 && (j < 0 || i < j)
}

// fields are the pairs of the line in the one form it is written in; a CEF or LEEF line has none, only its extension (cef:key).
func (l *line) fields() []kvPair {
	switch {
	case l.header() != nil:
		return nil
	case l.colonForm():
		return l.colonPairs()
	}
	return l.keyValues()
}

// key is the value of a field; dup says that it is not known which text is the device's: the line writes the field twice, differently, or
// a quoted value does not end where one can.
func (l *line) key(name string) (string, bool, bool) {
	v, ok, dup := find(l.fields(), name)
	if strings.IndexByte(v, '\\') >= 0 {
		v = unescape.Replace(v)
	}
	return v, ok, dup || ok && l.torn
}

// value reads a reference; dup says that it is not known which of its values is the device's.
func (l *line) value(rd *eventReader, r fieldRef) (v string, ok, dup bool) {
	v, ok, dup = l.whole(rd, r)
	switch r.part {
	case "()":
		i, j := strings.LastIndexByte(v, '('), strings.LastIndexByte(v, ')')
		if i < 0 || j < i {
			return "", false, dup
		}
		v = v[i+1 : j]
	case "|addr":
		v = beforePort(v)
	}
	return v, ok, dup
}

func (l *line) whole(rd *eventReader, r fieldRef) (v string, ok, dup bool) {
	switch r.kind {
	case refKey:
		return l.key(r.name)
	case refCSV:
		if l.header() != nil {
			return "", false, false
		}
		v, ok = l.field(r.n)
		return v, ok, false
	case refCEF:
		return l.cefValue(r.name)
	case refData:
		l.usedData = true
		v, ok = l.members()[r.name]
		return v, ok, l.dataDup[r.name]
	case refWin:
		return l.windows(r.section, r.name)
	case refID:
		v = l.eventID(rd)
		return v, v != "", false
	case refApp:
		return l.env.App, l.env.App != "", false
	case refMsgID:
		return l.env.MsgID, l.env.MsgID != "", false
	case refSD:
		return find(l.structured(), r.name)
	case refCut:
		return "yes", l.beyond, false
	case refFirst:
		if pairs := l.fields(); len(pairs) > 0 {
			return pairs[0].key, true, false
		}
	}
	return "", false, false
}

// beforePort returns the address of "address:port:interface" (SonicWall); a value that is an address as it is stays.
func beforePort(v string) string {
	if _, ok := ParseAddr(v); ok {
		return v
	}
	s := v
	for range 2 {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return v
		}
		s = s[:i]
	}
	return s
}

// field is the n-th field of the message read as CSV, parsed only as far as it is asked for.
func (l *line) field(n int) (string, bool) {
	s := l.text
	if !l.csvRead {
		l.csvRead, l.csv = true, make([]string, 0, 16)
	}
	for len(l.csv) <= n && l.csvPos <= len(s) {
		i := l.csvPos
		var f string
		if i < len(s) && s[i] == '"' {
			j := i + 1
			doubled := false
			for j < len(s) {
				if s[j] == '"' {
					if j+1 < len(s) && s[j+1] == '"' {
						doubled, j = true, j+2
						continue
					}
					break
				}
				j++
			}
			f = s[i+1 : min(j, len(s))]
			if doubled {
				f = strings.ReplaceAll(f, `""`, `"`)
			}
			i = min(j+1, len(s))
			if k := strings.IndexByte(s[i:], ','); k >= 0 {
				i += k
			} else {
				i = len(s)
			}
		} else {
			if k := strings.IndexByte(s[i:], ','); k >= 0 {
				f, i = s[i:i+k], i+k
			} else {
				f, i = s[i:], len(s)
			}
		}
		l.csv = append(l.csv, f)
		l.csvPos = i + 1
	}
	if n >= len(l.csv) {
		return "", false
	}
	return l.csv[n], true
}

// header is the CEF or LEEF header of the line. Nothing but a syslog header may stand before it: behind any other text it is what a
// stranger wrote.
func (l *line) header() *listen.CEF {
	if !l.cefRead {
		l.cefRead = true
		i := strings.Index(l.full, "CEF:")
		if i < 0 {
			i = strings.Index(l.full, "LEEF:")
		}
		if i >= 0 && onlyHeader(l.full[:i]) {
			l.cef, _ = listen.ParseCEF(l.full[i:])
		}
	}
	return l.cef
}

// maxHeaderNames is how many words that are no time a syslog header may have: a relay, the host, the program and its number.
const maxHeaderNames = 4

// onlyHeader says whether s can be a syslog header (or two, from a relay): a priority, times, a few names and at the end the program
// ("unifi:"). A program that goes on with a message ("sshd[7]: Invalid user ...") is no header.
func onlyHeader(s string) bool {
	if s == "" {
		return true
	}
	if last := s[len(s)-1]; last != ' ' && last != '>' {
		return false
	}
	names := 0
	words := strings.Fields(s)
	for i, w := range words {
		if k := strings.IndexByte(w, '>'); w[0] == '<' && k > 0 {
			w = w[k+1:]
		}
		switch {
		case w == "" || w == "-" || months[w] || strings.Trim(w, "0123456789:.+-/TZ") == "":
		case strings.ContainsAny(w, `"',;=|<>`) || w[len(w)-1] == ':' && i < len(words)-1 || names == maxHeaderNames:
			return false
		default:
			names++
		}
	}
	return true
}

var months = map[string]bool{"Jan": true, "Feb": true, "Mar": true, "Apr": true, "May": true, "Jun": true, "Jul": true, "Aug": true,
	"Sep": true, "Oct": true, "Nov": true, "Dec": true}

func (l *line) cefValue(name string) (string, bool, bool) {
	c := l.header()
	if c == nil {
		return "", false, false
	}
	switch name {
	case "name":
		return c.Name, c.Name != "", false
	case "id":
		return c.SigID, c.SigID != "", false
	}
	if l.ext == nil {
		l.ext, l.extDup = extension(c.Ext)
	}
	v, ok := l.ext[name]
	return v, ok, l.extDup[name]
}

// extension reads "key=value key=value" where a value may hold spaces: it goes on up to the next word that is followed by "=". A tab
// separates the pairs of LEEF.
func extension(s string) (map[string]string, map[string]bool) {
	out, dup := map[string]string{}, map[string]bool{}
	key, start := "", 0
	put := func(end int) {
		if key == "" {
			return
		}
		v := strings.TrimRight(s[start:end], " \t")
		if strings.IndexByte(v, '\\') >= 0 {
			v = strings.NewReplacer(`\=`, `=`, `\\`, `\`).Replace(v)
		}
		if old, seen := out[key]; !seen {
			out[key] = v
		} else if old != v {
			dup[key] = true
		}
	}
	for i, n := 0, 0; i < len(s) && n < maxPairs; i++ {
		if s[i] != '=' || i > 0 && s[i-1] == '\\' {
			continue
		}
		j := i
		for j > 0 && isKeyByte(s[j-1]) {
			j--
		}
		if j == i || j > 0 && s[j-1] != ' ' && s[j-1] != '\t' {
			continue
		}
		put(j)
		key, start = s[j:i], i+1
		n++
	}
	put(len(s))
	return out, dup
}

const maxMembers = 200

// members reads the named data of an event: a JSON object, the XML of Windows, or the structured data that NXLog writes the fields of a
// Windows event in.
func (l *line) members() map[string]string {
	if l.jsonRead {
		return l.data
	}
	l.jsonRead = true
	switch s := strings.TrimLeft(l.text, " \t"); {
	case s == "":
	case s[0] == '{':
		l.readJSON(s)
	case strings.HasPrefix(s, "<Event") || strings.HasPrefix(s, "<?xml"):
		l.readXML(s)
	default:
		if _, ok, _ := find(l.structured(), "EventID"); ok {
			for _, p := range l.structured() {
				l.member(p.key, p.val)
			}
		}
	}
	return l.data
}

// member keeps a named value, and notes a name that comes twice with two values.
func (l *line) member(name, val string) {
	if l.data == nil {
		l.data, l.dataDup = map[string]string{}, map[string]bool{}
	}
	if old, seen := l.data[name]; !seen {
		l.data[name] = val
	} else if old != val {
		l.dataDup[name] = true
	}
}

// readXML reads the event number, the channel, who cleared a log, the provider (as SourceName) and every <Data Name="x"> of a Windows event
// in XML. A name or a value of a stranger is escaped there: it cannot write an element.
func (l *line) readXML(s string) {
	for _, tag := range []string{"EventID", "Channel", "SubjectUserName"} {
		if i := strings.Index(s, "<"+tag); i >= 0 {
			if open := strings.IndexByte(s[i:], '>'); open >= 0 {
				if end := strings.Index(s[i+open:], "</"+tag+">"); end > 0 {
					l.member(tag, strings.TrimSpace(html.UnescapeString(s[i+open+1:i+open+end])))
				}
			}
		}
	}
	if _, rest, ok := strings.Cut(s, "<Provider Name="); ok {
		if v, _, ok := xmlQuoted(rest); ok {
			l.member("SourceName", v)
		}
	}
	for range maxMembers {
		_, rest, ok := strings.Cut(s, "<Data Name=")
		if !ok {
			break
		}
		name, rest, ok := xmlQuoted(rest)
		if !ok {
			break
		}
		s = rest
		if strings.HasPrefix(s, "/>") {
			continue
		}
		val, rest, ok := strings.Cut(strings.TrimPrefix(s, ">"), "</Data>")
		if !ok {
			break
		}
		l.member(name, html.UnescapeString(val))
		s = rest
	}
	l.cut = !strings.Contains(l.text, "</Event>")
}

// xmlQuoted reads the attribute value that s starts with, in either kind of quote.
func xmlQuoted(s string) (v, rest string, ok bool) {
	if s == "" || s[0] != '"' && s[0] != '\'' {
		return "", s, false
	}
	v, rest, ok = strings.Cut(s[1:], s[:1])
	return html.UnescapeString(v), rest, ok
}

// readJSON reads the message as a JSON object, one member after the other: what stands before a cut or an error counts.
func (l *line) readJSON(s string) {
	l.data, l.dataDup = map[string]string{}, map[string]bool{}
	i := skipSpace(s, 1)
	for n := 0; n < maxMembers; n++ {
		if i < len(s) && s[i] == '}' {
			return
		}
		name, next, ok := jsonString(s, i)
		if i = skipSpace(s, next); !ok || i >= len(s) || s[i] != ':' {
			break
		}
		i = skipSpace(s, i+1)
		var val string
		keep := true
		switch {
		case i >= len(s):
			ok = false
		case s[i] == '"':
			val, i, ok = jsonString(s, i)
		case s[i] == '{' || s[i] == '[': // a nested value is no field
			i, ok = skipNested(s, i)
			keep = false
		default:
			j := i
			for j < len(s) && s[j] != ',' && s[j] != '}' && s[j] != ' ' {
				j++
			}
			ok = j < len(s) // a number at the cut may be half a number
			val, i = s[i:j], j
			keep = val != "null"
		}
		if !ok {
			break
		}
		if keep {
			l.member(name, val)
		}
		i = skipSpace(s, i)
		if i < len(s) && s[i] == ',' {
			i = skipSpace(s, i+1)
			continue
		}
		if i < len(s) && s[i] == '}' {
			return
		}
		break
	}
	l.cut = true
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i
}

// jsonString reads the string that starts at s[i] and returns it and the index behind it.
func jsonString(s string, i int) (string, int, bool) {
	if i >= len(s) || s[i] != '"' {
		return "", i, false
	}
	j := closingQuote(s, i)
	if j >= len(s) {
		return "", len(s), false
	}
	v := s[i+1 : j]
	if strings.IndexByte(v, '\\') >= 0 {
		if err := json.Unmarshal([]byte(s[i:j+1]), &v); err != nil {
			return "", j + 1, false
		}
	}
	return v, j + 1, true
}

// skipNested returns the index behind the object or array that starts at s[i].
func skipNested(s string, i int) (int, bool) {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '"':
			i = closingQuote(s, i)
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth == 0 {
				return i + 1, true
			}
		}
	}
	return len(s), false
}

const maxWindowsValue = 256

// windows reads "Label: value" of the English text of a Windows event. A stranger writes the account and the workstation name, nothing else,
// so a label is taken by its place in the event's own order (labelPlace): what he writes into those two cannot move it.
func (l *line) windows(section, label string) (string, bool, bool) {
	s := l.text
	if m, has := l.members()["Message"]; has { // a member is whole, or it is not there
		l.usedData = true
		s = m
	} else if t := strings.TrimLeft(s, " \t"); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "<") {
		return "", false, false // JSON or XML: its fields are named, and a label here is what a value says
	} else if l.beyond && afterNames[label] {
		return "", false, false
	}
	from := 0
	if section != "" {
		// A section stands before the workstation name; one that stands only behind it was written by that name.
		i, n := labelAt(s, section+":")
		if ws, has := labelAt(s, "Workstation Name:"); n == 0 || has > 0 && i > ws {
			return "", false, false
		}
		from = i + len(section) + 1
	}
	i, dup := labelPlace(s[from:], section, label)
	if i < 0 {
		return "", false, dup
	}
	v := strings.TrimLeft(s[from+i+len(label)+1:], " \t")
	if j := strings.IndexAny(v, "\t\r\n"); j >= 0 {
		v = v[:j]
	}
	if j := strings.Index(v, "  "); j >= 0 {
		v = v[:j]
	}
	v = v[:min(len(v), maxWindowsValue)]
	// Some agents write each run of white space as one space: then only the next label says where a value ends.
	if strings.IndexByte(v, ':') >= 0 {
		for _, next := range windowsLabels {
			if j, n := labelAt(v, next); n > 0 {
				v = v[:j]
			}
		}
	}
	return strings.TrimRight(v, " "), true, false
}

// afterNames are the labels that stand behind a name the client writes. A line that goes on past what was received may show one that
// the name wrote and not the device's own, so none of them counts.
var afterNames = map[string]bool{"Source Network Address": true, "Source Port": true, "Client Address": true, "Client Port": true, "Error Code": true}

// windowsLabels are what may follow a value that the rules of data/events/windows.json take from the text of an event.
var windowsLabels = []string{"Security ID:", "Account Name:", "Account Domain:", "Domain Name:", "Logon ID:", "Logon GUID:", "Linked Logon ID:", "Network Account Name:",
	"Restricted Admin Mode:", "Virtual Account:", "New Logon:", "Account For Which Logon Failed:", "Failure Information:", "Process Information:", "Network Information:",
	"Source Network Address:", "Source Port:", "Client Address:", "Client Port:", "Additional Information:", "Service Information:", "Service Name:", "Service File Name:",
	"Source Workstation:", "Member:", "Group:", "Group Name:", "Group Domain:", "New Account:", "Target Account:", "Attributes:", "Task Name:", "Task Content:", "Error Code:",
	"Audit Policy Change:", "Category:", "Subcategory:", "Changes:", "Additional Trigger:", "Caller Computer Name:", "Detailed Authentication Information:", "Certificate Information:"}

// labelPlace says where the label of a value stands, -1 when nowhere. In a section the first one counts. Without one: the logon type stands
// before anything a stranger writes, an address is the last one that its port follows, the error code of an NTLM check comes after the
// workstation name, and any other label counts only when it stands once; dup: which one is the device's is not known.
func labelPlace(s, section, label string) (at int, dup bool) {
	first, n := labelAt(s, label+":")
	switch {
	case n == 0:
		return -1, false
	case section != "" || label == "Logon Type":
		return first, false
	case label == "Source Network Address":
		return beforeItsPort(s, label+":", "Source Port:")
	case label == "Client Address":
		return beforeItsPort(s, label+":", "Client Port:")
	case label == "Error Code":
		return strings.LastIndex(s, label+":"), false
	case n > 1:
		return -1, true
	}
	return first, false
}

// beforeItsPort returns where the last label stands whose value, one word, is followed by port.
func beforeItsPort(s, label, port string) (at int, dup bool) {
	for end := len(s); ; {
		i := strings.LastIndex(s[:end], label)
		if i < 0 {
			return -1, true
		}
		v := strings.TrimLeft(s[i+len(label):], " \t\r\n")
		if j := strings.IndexAny(v, " \t\r\n"); j >= 0 && strings.HasPrefix(strings.TrimLeft(v[j:], " \t\r\n"), port) {
			return i, false
		}
		end = i
	}
}

// labelAt returns where label first stands at the start of a word, and how often it does.
func labelAt(s, label string) (first, n int) {
	first = -1
	for i := 0; ; {
		j := strings.Index(s[i:], label)
		if j < 0 {
			return first, n
		}
		j += i
		if j == 0 || strings.IndexByte(" \t\r\n", s[j-1]) >= 0 {
			if n == 0 {
				first = j
			}
			n++
		}
		i = j + len(label)
	}
}

// structured reads the parameters of the RFC 5424 structured data.
func (l *line) structured() []kvPair {
	if l.sdRead {
		return l.sd
	}
	l.sdRead = true
	// A line that goes on past what was received may end inside its structured data: it is then no header the parser knows.
	if l.env.Format != listen.FormatRFC5424 && (!l.beyond || !starts5424(l.full)) {
		return nil
	}
	s := l.full
	for range 6 { // "<pri>1", timestamp, host, app, procid, msgid
		i := strings.IndexByte(s, ' ')
		if i < 0 {
			return nil
		}
		s = s[i+1:]
	}
	for len(s) > 0 && s[0] == '[' && len(l.sd) < maxPairs {
		i := 1
		for i < len(s) && s[i] != ' ' && s[i] != ']' { // the id of the element
			i++
		}
		for i < len(s) && s[i] == ' ' {
			i++
			j := i
			for j < len(s) && strings.IndexByte("= ]\"[", s[j]) < 0 {
				j++
			}
			if j+1 >= len(s) || s[j] != '=' || s[j+1] != '"' {
				break
			}
			k := closingQuote(s, j+1)
			if l.beyond && k >= len(s) {
				l.half = true
				return l.sd
			}
			v := s[j+2 : k]
			if strings.IndexByte(v, '\\') >= 0 {
				v = strings.NewReplacer(`\"`, `"`, `\]`, `]`, `\\`, `\`).Replace(v)
			}
			l.sd = append(l.sd, kvPair{s[i:j], v})
			i = min(k+1, len(s))
		}
		if i >= len(s) || s[i] != ']' {
			// Check Point writes key:"value"; there and no parameter at all.
			l.sdTorn = len(l.sd) > 0 && (i < len(s) || !l.beyond)
			break
		}
		s = s[i+1:]
	}
	// A name can also close the whole of it, with a "]" of its own: then the rest of what the device wrote stands in the message.
	l.sdTorn = l.sdTorn || len(l.sd) > 0 && strings.Contains(l.env.Msg, `"]`)
	return l.sd
}

// spokenOver says whether a value closed its quote in the structured data of the line: then what follows, the message too, may be a
// stranger's.
func (l *line) spokenOver() bool {
	l.structured()
	return l.sdTorn
}

// starts5424 says whether a line starts as RFC 5424 does: "<pri>1 ".
func starts5424(s string) bool {
	i := strings.IndexByte(s, '>')
	return i > 1 && i <= 4 && s[0] == '<' && strings.HasPrefix(s[i+1:], "1 ")
}

// eventID finds the number of the event: the ids of the file in order, then the opening sentence.
func (l *line) eventID(rd *eventReader) string {
	if l.idRead {
		return l.id
	}
	l.idRead = true
	for _, src := range rd.ids {
		if src.pattern != nil {
			if m := src.pattern.FindStringSubmatch(l.text); m != nil {
				l.id = m[src.pattern.SubexpIndex("id")]
			}
		} else if v, _, dup := l.value(rd, src.ref); !dup {
			l.id = v
		}
		if validID(l.id) {
			return l.id
		}
		l.id = ""
	}
	for _, o := range rd.openings {
		if strings.HasPrefix(l.text, o.sentence) {
			l.id = o.id
			break
		}
	}
	return l.id
}

// lower is the message in lower case, for the literal tests of the shared readers.
func (l *line) lower() string {
	if l.low == "" {
		l.low = strings.ToLower(l.text)
	}
	return l.low
}
