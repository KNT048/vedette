package learn

import (
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/knt048/vedette/modules/logs/listen"
	"github.com/knt048/vedette/modules/logs/signature"
)

// The forms a line can have. A rule reads only lines of the form it was learned from.
const (
	formText  = "text"  // prose, with or without key=value pairs
	formList  = "list"  // values between ";", "," or "|": by position; the form is "list" and the delimiter
	formColon = "colon" // a row of "key: value"
	formJSON  = "json"  // one JSON object
	formCEF   = "cef"   // CEF or LEEF
)

// maxLine is how much of a line is looked at, and maxFields how many fields of it.
const (
	maxLine   = 8192
	maxFields = 128
)

// field is one named value of a line.
type field struct {
	key, val string
	open     bool // unquoted and followed by words that belong to no field: where the value ends is not sure
}

// parsed is one line taken apart. Nothing in it was chosen by a rule.
type parsed struct {
	app, form, msg string
	fields         []field
	columns        int // of a list
	outside        []piece
	// long: the line is so long that its device may have cut it.
	long bool
}

// piece is something a line with named fields says outside them: a word, a quoted text, or a member of an array ("groups[]=staff").
type piece struct {
	at     int // where it stands in the message
	text   string
	member bool
}

// words are the pieces outside fields behind a place of the message.
func (p *parsed) words(from int) []piece {
	i := 0
	for i < len(p.outside) && p.outside[i].at < from {
		i++
	}
	return p.outside[i:]
}

// get returns the value of a key the line writes once, or several times the same. An empty, masked or unsure value is none.
func (p *parsed) get(key string) (string, bool) {
	v, found := "", false
	for _, f := range p.fields {
		if f.key != key {
			continue
		}
		if f.open || found && f.val != v {
			return "", false
		}
		v, found = f.val, true
	}
	return v, found
}

// names are the different keys of a line, but not the positions of a list.
func (p *parsed) names() []string {
	var out []string
	for _, f := range p.fields {
		if !position(f.key) && !slices.Contains(out, f.key) {
			out = append(out, f.key)
		}
	}
	return out
}

// text is what a template runs on: the message, or the value of one field.
func (p *parsed) text(on string) (string, bool) {
	if on == "" {
		return p.msg, true
	}
	return p.get(on)
}

// parse takes a line apart. ok is false for a line nothing is ever read from: a program that repeats what strangers send it, a web
// request, or a broken structure.
func parse(line string) (*parsed, bool) {
	if len(line) > maxLine || !utf8.ValidString(line) {
		return nil, false
	}
	env := listen.ParseSyslog(line)
	p := &parsed{app: strings.ToLower(env.App), form: formText, msg: env.Msg, long: len(line) >= signature.DeviceCut}
	if p.msg == "" {
		p.msg = line
	}
	p.msg = strings.TrimRight(p.msg, " \r\n\t")
	if echo(p.app) || webRequest.MatchString(unquotedText(p.msg)) {
		return nil, false
	}
	trimmed := strings.TrimLeft(p.msg, " ")
	if i := cefStart(line, env); i >= 0 {
		c, ok := listen.ParseCEF(line[i:])
		if !ok {
			return nil, false
		}
		p.form, p.app, p.msg = formCEF, "", line[i:]
		p.fields = []field{{key: "cef:name", val: c.Name}, {key: "cef:id", val: c.SigID}, {key: "cef:product", val: c.Product}, {key: "cef:severity", val: c.Severity}}
		p.extension(c.Ext)
		return p, true
	}
	if strings.HasPrefix(trimmed, "{") {
		p.form = formJSON
		return p, p.object(trimmed)
	}
	if endsQuoted(p.msg) {
		return nil, false
	}
	if d := delimiter(p.msg); d != 0 {
		return p, p.list(d)
	}
	return p, p.pairs()
}

// webRequest is a line of a web server or a proxy, which repeats what its clients ask for.
var webRequest = regexp.MustCompile(`HTTP/[0-9]`)

// cefStart is where a CEF or LEEF header begins, -1 when the line has none. It is the message itself, never a text inside it: a
// stranger who writes "CEF:0|..." as a name must not have it read as the device's header.
func cefStart(line string, env listen.Envelope) int {
	for _, mark := range []string{"CEF", "LEEF"} {
		// The syslog header takes "CEF" for the program when a host name stands before it.
		if env.App == mark || strings.HasPrefix(env.Msg, mark+":") {
			return strings.Index(line, mark+":")
		}
	}
	return -1
}

// echo says whether a program repeats what a client sent. The same list as the box's shared readers use.
func echo(app string) bool {
	switch app {
	case "sshd", "sshd-session", "sudo", "su", "nginx", "apache", "apache2", "httpd", "postfix", "dovecot", "exim", "squid", "named", "dnsmasq":
		return true
	}
	return strings.HasPrefix(app, "postfix/")
}

// unquotedText is the text without what stands in double quotes.
func unquotedText(s string) string {
	if strings.IndexByte(s, '"') < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '"' {
			b.WriteByte(s[i])
			continue
		}
		end := closing(s, i)
		b.WriteByte(' ')
		i = end
	}
	return b.String()
}

// closing is where the quoted text that starts at s[i] ends: its closing quote, or the end of s.
func closing(s string, i int) int {
	q := s[i]
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return len(s)
}

var unescape = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\=`, `=`)

// extension reads the "key=value key=value" of CEF, where a value may hold spaces and goes on up to the next key.
func (p *parsed) extension(s string) {
	key, start := "", 0
	add := func(end int) {
		if key != "" && len(p.fields) < maxFields {
			v := unescape.Replace(strings.TrimRight(s[start:end], " \t"))
			p.fields = append(p.fields, field{key: key, val: v})
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] != '=' {
			continue
		}
		k := i
		for k > 0 && keyByte(s[k-1]) {
			k--
		}
		if k == i || k > 0 && s[k-1] != ' ' && s[k-1] != '\t' {
			continue
		}
		add(max(k-1, start))
		key, start = s[k:i], i+1
	}
	add(len(s))
}

func keyByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// object flattens one JSON object: members of members as "a.b"; what stands in an array belongs to no field. Anything behind the object,
// a broken object or too many members make the line unreadable.
func (p *parsed) object(s string) bool {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var walk func(prefix string, depth int) bool
	walk = func(prefix string, depth int) bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		val := ""
		switch t := tok.(type) {
		case json.Delim:
			if depth > 4 {
				return false
			}
			for dec.More() {
				name := prefix
				if t == '{' {
					k, err := dec.Token()
					key, isKey := k.(string)
					if err != nil || !isKey {
						return false
					}
					if name != "" {
						name += "."
					}
					name += key
				} else {
					name = prefix + "[]"
				}
				if !walk(name, depth+1) {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		case string:
			val = t
		case json.Number:
			val = t.String()
		case bool:
			val = strconv.FormatBool(t)
		}
		if len(p.fields)+len(p.outside) >= maxFields {
			return false
		}
		if strings.Contains(prefix, "[]") {
			p.outside = append(p.outside, piece{text: prefix + "=" + val, member: true})
		} else {
			p.fields = append(p.fields, field{key: prefix, val: val})
		}
		return true
	}
	if !walk("", 0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// maxFirstDelimiter is how far into a message the first delimiter of a list stands: what a stranger writes comes later, so that a
// name full of commas does not make a list of a line.
const maxFirstDelimiter = 40

// delimiter is the character that separates the values of a list: at least three of it stand outside quotes between texts without
// a space around, the first of them early. Of several it is the one that comes first.
func delimiter(s string) byte {
	var count, first [256]int
	for i := 1; i+1 < len(s); i++ {
		switch d := s[i]; d {
		case '"':
			if s[i-1] == ';' || s[i-1] == ',' || s[i-1] == '|' || s[i-1] == '\t' || s[i-1] == '=' {
				i = closing(s, i)
			}
		case ';', ',', '|', '\t':
			if s[i-1] != ' ' && s[i+1] != ' ' {
				if count[d] == 0 {
					first[d] = i
				}
				count[d]++
			}
		}
	}
	best := byte(0)
	for _, d := range []byte{';', ',', '|', '\t'} {
		if count[d] >= 3 && first[d] <= maxFirstDelimiter && (best == 0 || first[d] < first[best]) {
			best = d
		}
	}
	return best
}

// list reads the values of a list as "#0", "#1", ..., and a value written "key=value" also under its key.
func (p *parsed) list(d byte) bool {
	p.form = formList + string(d)
	s := p.msg
	for i := 0; i <= len(s) && p.columns < maxFields; p.columns++ {
		var v string
		if i < len(s) && s[i] == '"' {
			end := closing(s, i)
			v = unescape.Replace(s[i+1 : min(end, len(s))])
			// A quote that closes inside a value was put there by whoever wrote the value.
			if end >= len(s) || end+1 < len(s) && s[end+1] != d {
				return false
			}
			i = end + 2
		} else {
			k := strings.IndexByte(s[i:], d)
			if k < 0 {
				k = len(s) - i
			}
			v, i = s[i:i+k], i+k+1
		}
		p.fields = append(p.fields, field{key: "#" + strconv.Itoa(p.columns), val: v})
		if key, val, ok := strings.Cut(v, "="); ok && key != "" && strings.IndexFunc(key, func(r rune) bool { return r > 127 || !keyByte(byte(r)) }) < 0 {
			p.fields = append(p.fields, field{key: key, val: strings.Trim(val, `"`)})
		}
	}
	return true
}

// endsQuoted says whether a text ends inside a quoted value, as a line that was cut does: what is left of the value is not what the
// device wrote. A single quote opens one only where a value begins, else it is an apostrophe.
func endsQuoted(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '"' && (s[i] != '\'' || i > 0 && strings.IndexByte(" \t=:([,;|", s[i-1]) < 0) {
			continue
		}
		if i = closing(s, i); i >= len(s) {
			return true
		}
	}
	return false
}

// ends says whether a quote at s[i] can close a quoted text: it is there, and a separator or nothing follows.
func ends(s string, i int) bool {
	return i < len(s) && (i+1 == len(s) || strings.IndexByte(" \t,;])}|", s[i+1]) >= 0)
}

// pairs reads the key=value fields of a message, and the "key: value" ones when the message is written as a row of them. false: a
// quoted text is not closed, or closes in the middle of a word, so that a stranger's words may pose as fields.
func (p *parsed) pairs() bool {
	s := p.msg
	colons := colonForm(s)
	if colons {
		p.form = formColon
	}
	last := -1 // the unquoted value read last, while only spaces have followed it
	for i := 0; i < len(s) && len(p.fields) < maxFields; {
		if s[i] == ' ' || s[i] == '\t' {
			i++
			continue
		}
		key, j := keyAt(s, i, colons)
		if key == "" {
			// A word that belongs to no field: the unquoted value before it may go on.
			if last >= 0 {
				p.fields[last].open = true
				last = -1
			}
			start := i
			if s[i] == '"' {
				end := closing(s, i)
				if !ends(s, end) {
					return false
				}
				i = end + 1
			} else {
				for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '"' {
					i++
				}
			}
			p.outside = append(p.outside, piece{at: start, text: s[start:i]})
			continue
		}
		f := field{key: key}
		last = -1
		if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			end := closing(s, j)
			if !ends(s, end) {
				return false
			}
			f.val = unescape.Replace(s[j+1 : end])
			i = end + 1
		} else {
			k := j
			for k < len(s) && s[k] != ' ' && s[k] != '\t' {
				k++
			}
			f.val, i = strings.TrimRight(s[j:k], ",;"), k
			last = len(p.fields)
		}
		p.fields = append(p.fields, f)
	}
	return true
}

// keyAt reads "key=" at s[i] (and "key: " when colons is set), and returns the key and where its value starts.
func keyAt(s string, i int, colons bool) (string, int) {
	j := i
	for j < len(s) && keyByte(s[j]) {
		j++
	}
	switch {
	case j == i || j >= len(s):
	case s[j] == '=':
		return s[i:j], j + 1
	case colons && s[j] == ':' && j+1 < len(s) && s[j+1] == ' ':
		return s[i:j], j + 2
	}
	return "", i
}

// colonForm says whether a message is a row of "key: value": it begins with a key and has three or more.
func colonForm(s string) bool {
	words := strings.Fields(unquotedText(s))
	keys := 0
	for i := 0; i < len(words); i++ {
		name, ok := strings.CutSuffix(words[i], ":")
		if ok && name != "" && strings.IndexFunc(name, func(r rune) bool { return r > 127 || !keyByte(byte(r)) }) < 0 {
			keys++
			i++ // its value
		} else if keys == 0 {
			return false
		}
	}
	return keys >= 3
}

// The kinds of token a template is made of.
const (
	tokWord  = iota // letters and the like
	tokNum          // a run that has a digit, or the name of a month or a day
	tokAddr         // an address
	tokPunct        // one other character
	tokSpace        // a run of spaces
)

type token struct {
	kind       int
	start, end int
}

// tokens cuts a text into words, numbers, addresses, single punctuation characters and spaces.
func tokens(s string) []token {
	out := make([]token, 0, len(s)/3+1)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == ' ' || r == '\t' {
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			out = append(out, token{tokSpace, i, j})
			i = j
			continue
		}
		if j := addrEnd(s, i); j > i {
			out = append(out, token{tokAddr, i, j})
			i = j
			continue
		}
		if !wordRune(r) {
			out = append(out, token{tokPunct, i, i + size})
			i += size
			continue
		}
		j, kind := i, tokWord
		for j < len(s) {
			r, size := utf8.DecodeRuneInString(s[j:])
			if !wordRune(r) {
				break
			}
			if r >= '0' && r <= '9' {
				kind = tokNum
			}
			j += size
		}
		if kind == tokWord && calendar(s[i:j]) {
			kind = tokNum
		}
		out = append(out, token{kind, i, j})
		i = j
	}
	return out
}

func wordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

// addrEnd is where the address that starts at s[i] ends, i when none does.
func addrEnd(s string, i int) int {
	if !addrByte(s[i]) || i > 0 && (addrByte(s[i-1]) && s[i-1] != ':' || keyByte(s[i-1]) && s[i-1] != '-' && s[i-1] != '.' && s[i-1] != '_') {
		return i
	}
	j := i
	for j < len(s) && j-i < 46 && addrByte(s[j]) {
		j++
	}
	run := s[i:j]
	if strings.Count(run, ".") >= 3 {
		run, _, _ = strings.Cut(run, ":") // "address:port"
	}
	run = strings.TrimRight(run, ".")
	if strings.HasSuffix(run, ":") && !strings.HasSuffix(run, "::") {
		run = strings.TrimSuffix(run, ":")
	}
	if strings.Count(run, ".") != 3 && strings.Count(run, ":") < 2 {
		return i
	}
	if _, err := netip.ParseAddr(run); err != nil || i+len(run) < len(s) && wordByte(s[i+len(run)]) {
		return i
	}
	return i + len(run)
}

func addrByte(c byte) bool {
	return c == '.' || c == ':' || c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func wordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
