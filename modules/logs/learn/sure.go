package learn

// What keeps a rule from reading a line that says something else than its examples did.
//
// When the words a rule asks for say by themselves how it ended ("accepted", "status=failed"), it is plain, and the rest of the line may
// differ a little, as it does after an update of the device: a few new fields, other words behind the sentence. When they do not ("login",
// a code), nothing in the line may be new: every field, word and number that could tell how it ended is one that an example had. What is
// not read then is a line of a new kind, which the device can be learned from again; what is read wrong is a sign-in that never was.

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Place is a place of a line and what may stand there: what stood there in the examples. It is kept as marks (mark), as a value could be
// the name of a person or of a computer.
type Place struct {
	// Key is a field, "#3" of a list, or "~0": the first word outside fields behind the template.
	Key string `json:"key"`
	// Num is 0 for the text there without its numbers, 1 for its first number, and so on.
	Num   int      `json:"num,omitempty"`
	Marks []string `json:"marks"`
}

// done says whether a rule tells that something succeeded: such a rule reads no line that speaks of a failure.
func (c *Rule) done() bool { return c.OK || c.Type == signature.EventAccountAdded }

// words splits a text into its words, in small letters: "loginResult", "login_result" and "LOGIN-RESULT" are login and result.
func words(s string) []string {
	var out []string
	start, lower := -1, false
	cut := func(end int) {
		if start >= 0 {
			out = append(out, strings.ToLower(s[start:end]))
		}
		start = -1
	}
	for i, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			cut(i)
			lower = false
			continue
		}
		if unicode.IsUpper(r) && lower {
			cut(i)
		}
		if start < 0 {
			start = i
		}
		lower = unicode.IsLower(r)
	}
	cut(len(s))
	return out
}

// hasWord says whether a list has one of the words, or two that stand in a row.
func hasWord(ws, list []string) bool {
	for i, w := range ws {
		if slices.Contains(list, w) || i > 0 && slices.Contains(list, ws[i-1]+" "+w) {
			return true
		}
	}
	return false
}

// Names of fields that say how something ended, and of those that never do. What is in neither list could.
var (
	resultNames = []string{"status", "result", "outcome", "success", "succeeded", "ok", "res", "rc", "ret", "retval", "code", "error", "errors", "err", "errno",
		"state", "verdict", "authenticated", "authorized", "granted", "allowed", "denied", "permitted", "accepted", "rejected", "passed", "failed"}
	// failureNames are fields that a line has when something failed, and that tell in words why.
	failureNames = []string{"reason", "cause", "failure", "failures", "fail"}
	// kindNames are fields that tell what a line is about.
	kindNames = []string{"action", "act", "event", "evt", "type", "subtype", "category", "cat", "operation", "op", "command", "cmd", "activity", "msg", "message",
		"desc", "description", "logdesc", "summary", "text", "logid", "msgid", "eventid", "messageid", "sigid", "signature", "module", "component", "facility"}
	freeNames = []string{"time", "date", "ts", "timestamp", "datetime", "epoch", "duration", "elapsed", "uptime", "seconds", "sec", "secs", "ms", "msec", "usec",
		"nsec", "pid", "tid", "ppid", "port", "spt", "dpt", "session", "sess", "sessionid", "sid", "uid", "gid", "userid", "seq", "sequence", "serial",
		"reqid", "requestid", "conn", "connid", "connectionid", "txn", "txid", "transactionid", "trace", "traceid", "correlationid",
		"bytes", "size", "len", "length", "sent", "rcvd", "packets", "mac", "host", "hostname", "computer", "workstation", "device", "dev", "devname",
		"devid", "machine", "node", "sensor", "group", "groups", "realm", "domain", "tenant", "org", "department", "vd", "vdom", "vsys", "zone", "vlan",
		"iface", "interface", "ifname", "os", "browser", "agent", "useragent", "ua", "version", "ver", "fw", "firmware", "build", "model", "product",
		"vendor", "policy", "policyid", "profile", "role", "roles", "url", "uri", "path", "country", "city", "region", "location", "lat", "lon", "geo",
		"lang", "language", "tz", "timezone", "fullname", "displayname", "email", "mail"}
)

// named says whether a word of a name, or the end of a longer one ("authstatus"), is in a list.
func named(name string, list []string) bool {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	before := ""
	return slices.ContainsFunc(words(name), func(w string) bool {
		pair := before + w // "request_id" is requestid
		before = w
		return slices.ContainsFunc(list, func(n string) bool { return w == n || pair == n || len(n) >= 4 && strings.HasSuffix(w, n) })
	})
}

// aboutPlaces are words of a name whose "code" is that of a country or a language, and whose "status" is a time.
var aboutPlaces = []string{"country", "region", "city", "postal", "zip", "area", "lang", "language", "locale", "geo", "time", "date", "timestamp"}

func tellsResult(name string) bool { return named(name, resultNames) && !named(name, aboutPlaces) }

func tellsNothing(name string) bool {
	return named(name, freeNames) && !tellsResult(name) && !named(name, failureNames) && !tellsKind(name)
}

func tellsKind(name string) bool { return strings.HasPrefix(name, "cef:") || named(name, kindNames) }

// Words of a line that says something was accepted, and of one that says an account was made. Single words, or two in a row.
var (
	acceptedWords = []string{"accept", "accepted", "accepts", "success", "successful", "successfully", "succeeded", "succeeds", "grant", "granted", "allow",
		"allowed", "permit", "permitted", "authenticated", "authorized", "authorised", "pass", "passed", "ok", "okay", "good", "approved", "welcome",
		"established", "opened", "loggedin", "loggedon", "logged in", "logged on", "signed in", "signed on"}
	addedWords = []string{"created", "added", "enrolled", "registered", "new", "made"}
	// aboutSignin are the words of a line that is about signing in, aboutAccount of one about an account.
	aboutSignin = []string{"login", "logins", "logon", "logons", "log in", "log on", "logged in", "logged on", "loggedin", "loggedon", "signin", "signon", "sign in",
		"sign on", "signed in", "signed on", "auth", "authentication", "authenticated", "authenticate", "password", "session", "access"}
	aboutAccount = []string{"user", "users", "username", "useradd", "account", "accounts", "admin", "administrator", "operator", "member", "principal"}
	// commonWords say nothing about how a sign-in ended: they stand in accepted and in refused ones.
	commonWords = []string{"login", "logins", "logon", "logons", "log", "in", "on", "signin", "signon", "sign", "auth", "authentication", "authenticate",
		"authenticating", "authorization", "session", "sessions", "user", "users", "username", "admin", "administrator", "account", "name", "connection",
		"connect", "connected", "connecting", "event", "evt", "action", "act", "type", "access", "request", "attempt", "attempted", "attempts", "try", "from",
		"for", "by", "via", "to", "at", "of", "with", "the", "a", "an", "web", "ssh", "gui", "console", "cli", "http", "https", "telnet", "vpn", "ssl",
		"sslvpn", "ipsec", "tunnel", "client", "server", "system", "security", "remote", "local", "password", "method", "operator", "management", "mgmt",
		"portal", "interface", "code", "id", "msg", "message", "status", "result", "outcome"}
)

// Words of a failure. A stem begins a word. The first two lists are never in a line that reports a success; the third can be, as in
// "2fa=disabled", and counts only where no example had it.
var (
	failedStems = []string{"fail", "invalid", "illegal", "refus", "reject", "wrong", "incorrect", "unsuccess", "mismatch", "unauthor", "unauthent"}
	failedWords = []string{"bad", "deny", "denied", "denies", "denial", "nok", "nak", "nack", "locked", "lockout", "blocked", "no such", "not found",
		"unknown user", "unknown username", "unknown account", "unknown login", "unknown name"}
	mayFail = []string{"error", "errors", "not", "expired", "disabled", "timeout", "timed out", "unable", "cannot", "can not", "could not", "aborted", "abort",
		"cancelled", "canceled", "exceeded", "disallowed", "forbidden", "suspended", "revoked", "prohibited", "deactivated", "too many", "never",
		// it is not over yet: a second factor is still to come
		"pending", "awaiting", "required", "requires", "challenge", "partial", "incomplete"}
	noFailure = []string{"no error", "no errors", "without error", "without errors", "0 error", "0 errors"}
	// wonWords are what a line about a refused sign-in does not say.
	wonWords = []string{"accepted", "success", "successful", "successfully", "succeeded", "succeeds", "granted", "loggedin", "loggedon", "logged in", "logged on",
		"signed in", "signed on"}
)

// speaksOfFailure says whether a text holds a word that a report of a success never has.
func speaksOfFailure(s string) bool {
	ws := words(s)
	return hasWord(ws, failedWords) || slices.ContainsFunc(ws, func(w string) bool {
		return w != "failover" && w != "failback" && w != "failsafe" &&
			slices.ContainsFunc(failedStems, func(stem string) bool { return strings.HasPrefix(w, stem) })
	})
}

// maySpeakOfFailure says whether a text holds a word that could mean a failure.
func maySpeakOfFailure(s string) bool {
	ws := words(s)
	return speaksOfFailure(s) || hasWord(ws, mayFail) && !hasWord(ws, noFailure)
}

// saying is how much the words a rule asks for say by themselves.
type saying struct {
	plain bool // both what the line is about and how it ended
	sure  bool // in words we know, or in a field that tells results; else only somebody pointed at them ("turned away")
	texts bool // only together with what the device says in a sentence of a field: that is asked as well
}

// says looks at what a rule made of an example asks for: the words that were pointed at, its conditions, its template, and the fields of the
// line that tell what it is about.
func (e *example) says(c *Rule) saying {
	p, asked := e.p, e.label.Says
	for _, w := range c.Where {
		asked += " | " + w.Value
	}
	asked += " | "
	for _, x := range c.Text {
		if x.Is == partLit {
			asked += x.Text
		} else {
			asked += " | "
		}
	}
	texts := ""
	own := slices.Concat(c.Account, c.Address, c.Object, []string{c.On})
	for _, f := range p.fields {
		switch {
		case slices.Contains(own, f.key):
		case position(f.key):
			if hasWord(words(f.val), aboutSignin) && !strings.ContainsAny(f.val, " \t") {
				asked += " | " + f.val
			}
		case !tellsKind(f.key):
		case strings.ContainsAny(f.val, " \t"):
			texts += " | " + f.val
		default:
			asked += " | " + f.val
		}
	}
	sentence := len(e.pointed) == 0 && len(c.Text) > 0 // that was pointed into, and is asked word by word: it says what it is about
	// That refused sign-ins begin otherwise ("Failed login of") does not make a success of all that "Login of" can go on with.
	points := e.contrast && !(sentence && c.done()) || slices.ContainsFunc(e.pointed, func(w Condition) bool { return tellsResult(w.Key) })
	look := func(asked string) (is, sure bool) {
		ws := words(asked)
		about := aboutSignin
		if c.Type == signature.EventAccountAdded {
			about = aboutAccount
		}
		switch {
		case c.done() && speaksOfFailure(asked):
			return false, false
		case c.Type != signature.EventSignout && !sentence && !hasWord(ws, about):
			return false, false
		case points:
			return true, true
		case c.OK:
			return hasWord(ws, acceptedWords), true
		case c.done():
			return hasWord(ws, addedWords) || hasWord(ws, acceptedWords), true
		case c.Type == signature.EventSignin && speaksOfFailure(asked):
			return true, true
		}
		// Refused, or signed out: words that are not the usual ones of any sign-in say it, as somebody pointed at them.
		return slices.ContainsFunc(words(e.label.Says), func(w string) bool {
			_, err := strconv.Atoi(w)
			return err != nil && !slices.Contains(commonWords, w)
		}), false
	}
	if is, sure := look(asked); is {
		return saying{plain: true, sure: sure}
	}
	is, sure := look(asked + texts)
	return saying{plain: is, sure: sure, texts: is}
}

// number is a number in a text, where it begins, and what stands before it, which says what it is.
type number struct {
	text, name string
	at         int
}

// told takes a text apart: without its numbers ("#"), addresses ("@") and the names of the event, and its numbers. name is what the text
// is called, for a number that no word stands before.
func told(name, v, account, object string) (string, []number) {
	switch {
	case v == "":
		return "", nil
	case v == account:
		return "\x01", nil
	case v == object:
		return "\x02", nil
	}
	who := map[int][2]string{} // where a name begins: what stands for it, and the name
	for _, x := range [][2]string{{"\x01", account}, {"\x02", object}} {
		if x[1] != "" {
			for _, at := range occurrences(v, x[1]) {
				who[at] = x
			}
		}
	}
	var b strings.Builder
	var nums []number
	skip := 0
	for _, t := range tokens(v) {
		if t.start < skip {
			continue
		}
		if x, ok := who[t.start]; ok {
			b.WriteString(x[0])
			skip = t.start + len(x[1])
			continue
		}
		text := v[t.start:t.end]
		switch t.kind {
		case tokAddr:
			b.WriteByte('@')
		case tokNum:
			b.WriteByte('#')
			nums = append(nums, number{text: text, name: name, at: t.start})
		case tokWord:
			b.WriteString(text)
			name = text
		case tokSpace:
			b.WriteByte(' ')
		default:
			b.WriteString(text)
		}
	}
	return b.String(), nums
}

// mark stands for a text where only its likeness counts, "" for none.
func mark(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// place is what stands at a key of a line, "" where the line has none. ok is false when it stands there twice, differently. A value that may
// go on behind it is compared as far as it is sure: the words behind it are compared too.
func (p *parsed) place(key string, behind []piece) (v string, ok bool) {
	if n, found := strings.CutPrefix(key, "~"); found {
		if i, err := strconv.Atoi(n); err == nil && i < len(behind) {
			return behind[i].text, true
		}
		return "", true
	}
	found := false
	for _, f := range p.fields {
		if f.key != key {
			continue
		}
		if found && f.val != v {
			return "", false
		}
		v, found = f.val, true
	}
	return v, true
}

// Bounds of what stands at one place.
const (
	maxCodes  = 8  // so many different numbers can be codes; more are ids or counts
	maxStates = 12 // the same for words
	maxValues = 16 // where the examples had more, nothing is asked
)

// wordsVary says whether the words of one place differ from line to line, so that they say nothing about how something ended. A sentence
// is always the device's own.
func wordsVary(seen map[string]int) bool {
	for v := range seen {
		if strings.ContainsAny(v, " \t") {
			return false
		}
	}
	return len(seen) > maxStates
}

// numbersVary says the same of a number, as of a port or a session: few lines have the same. Of a few lines, a short number is not
// known to vary.
func numbersVary(seen map[string]int) bool {
	n, least := 0, maxLine
	for v, k := range seen {
		n += k
		least = min(least, len(v))
	}
	switch {
	case len(seen)*5 < n*4: // it repeats
		return false
	case len(seen) > maxCodes:
		return true
	case len(seen) == 1:
		return least >= 5
	}
	return len(seen) >= 2 && least >= 4
}

// near is one line of a rule's kind, whatever it says about how it ended.
type near struct {
	p      *parsed
	event  signature.Event
	nums   []token // of the template
	behind []piece
}

func (c *Rule) near(p *parsed) (near, bool) {
	e, got, end, ok := c.loose(p)
	return near{p, e, got.nums, c.behind(p, end)}, ok
}

// num is what the template met as its n-th number.
func (x near) num(c *Rule, n int) string {
	text, _ := x.p.text(c.On)
	return text[x.nums[n].start:x.nums[n].end]
}

// outside is where in the message the word outside fields begins that a key of Place stands for; ok is false for any other place.
func (x near) outside(key string) (at int, ok bool) {
	n, ok := strings.CutPrefix(key, "~")
	i, err := strconv.Atoi(n)
	if !ok || err != nil || i >= len(x.behind) || x.behind[i].member {
		return 0, false
	}
	return x.behind[i].at, true
}

// behind are the words outside fields that the template did not read.
func (c *Rule) behind(p *parsed, end int) []piece {
	if c.On != "" {
		end = 0
	}
	return p.words(end)
}

// maxNear is how many lines of a rule's kind are compared, the newest.
const maxNear = 4000

// siblings are the lines of a rule's program and form that have the same named fields as its examples, whatever they say, and those of its
// sentence: what differs in them from line to line does so in the few lines of the rule too.
func (s *source) siblings(c *Rule, g []*example) []near {
	names := g[0].p.names()
	slices.Sort(names)
	var out []near
	for i := len(s.all) - 1; i >= 0 && len(out) < maxNear && !s.stopped(i); i-- {
		p := s.all[i]
		if p == nil || p.app != c.App || p.form != c.Form || c.Columns > 0 && p.columns != c.Columns {
			continue
		}
		have := p.names()
		slices.Sort(have)
		if !slices.Equal(have, names) {
			continue
		}
		x, ok := c.near(p)
		if !ok {
			if len(c.Text) > 0 {
				continue
			}
			x = near{p: p, behind: p.outside}
			x.event.Account, _ = c.value(p, c.Account, nil, false)
			x.event.Object, _ = c.value(p, c.Object, nil, false)
		}
		out = append(out, x)
	}
	return out
}

// asks notes what a line must have at each place that could tell what it is about or how it ended: what the examples had there. of says
// how much the words of the rule say by themselves.
func (s *source) asks(c *Rule, g []*example, of saying) {
	var made, like []near
	for _, e := range g {
		if x, ok := c.near(e.p); ok {
			made = append(made, x)
		}
	}
	for i := len(s.all) - 1; i >= 0 && len(like) < maxNear && !s.stopped(i); i-- {
		if s.all[i] == nil {
			continue
		}
		if x, ok := c.near(s.all[i]); ok {
			like = append(like, x)
		}
	}
	if len(made) == 0 {
		return
	}
	if len(like) == 0 { // the examples are not among the lines
		like = made
	}
	form := like
	if len(g[0].p.fields) > 0 {
		if form = s.siblings(c, g); len(form) == 0 {
			form = made
		}
	}
	// ask says whether a place of this name is asked about; known, that its name tells it and its values need not.
	ask := func(name string) (yes, known bool) {
		if tellsResult(name) {
			return !c.Plain || c.done() || !of.sure, true
		}
		return !c.Plain && !tellsNothing(name), false
	}
	// note is what the examples had at one place, each once; nil when nothing is asked there, as the values differ from line to line.
	note := func(known bool, vary func(map[string]int) bool, made, like []string) []string {
		count := map[string]int{}
		for _, v := range like {
			if v != "" {
				count[v]++
			}
		}
		had := slices.Clone(made)
		slices.Sort(had)
		if had = slices.Compact(had); len(had) > maxValues || !known && vary(count) {
			return nil
		}
		return had
	}

	taken := slices.Concat(c.Account, c.Address, c.Object, []string{c.On})
	for _, w := range c.Where {
		taken = append(taken, w.Key)
	}
	var keys []string
	most := 0
	for _, x := range made {
		for _, f := range x.p.fields {
			if !slices.Contains(taken, f.key) && !slices.Contains(keys, f.key) && (!position(f.key) || !strings.Contains(f.val, "=")) {
				keys = append(keys, f.key)
			}
		}
		most = max(most, len(x.behind))
		c.Behind = max(c.Behind, c.counted(x.behind))
	}
	for i := range most {
		keys = append(keys, "~"+strconv.Itoa(i))
	}
	keep := func(key string, num int, had []string) {
		if had == nil {
			return
		}
		at := Place{Key: key, Num: num, Marks: make([]string, len(had))}
		for i, v := range had {
			at.Marks[i] = mark(v)
		}
		c.Seen = append(c.Seen, at)
	}
	// dated says whether a number of an example is part of a date there.
	when := map[string]map[int]bool{}
	dated := func(text string, at int) bool {
		if when[text] == nil {
			when[text] = dates(text)
		}
		return when[text][at]
	}
	for _, key := range keys {
		// The texts at this place without their numbers, and the numbers.
		apart := func(lines []near) (texts []string, nums [][]number) {
			for _, x := range lines {
				v, _ := x.p.place(key, x.behind)
				t, n := told(placeName(key, x.behind), v, x.event.Account, x.event.Object)
				texts, nums = append(texts, t), append(nums, n)
			}
			return texts, nums
		}
		at := func(nums [][]number, n int) []string {
			out := make([]string, len(nums))
			for i, x := range nums {
				if n < len(x) {
					out[i] = x[n].text
				}
			}
			return out
		}
		texts, nums := apart(made)
		name := placeName(key, made[0].behind)
		yes, known := ask(name)
		if tellsKind(name) || position(key) && slices.ContainsFunc(texts, func(t string) bool { return hasWord(words(t), aboutSignin) }) {
			sentence := slices.ContainsFunc(texts, func(t string) bool { return strings.ContainsAny(t, " \t") })
			yes, known = !c.Plain || !sentence || of.texts, true
		}
		others, otherNums := apart(form)
		if yes {
			keep(key, 0, note(known, wordsVary, texts, others))
		} else if !c.Plain && !slices.ContainsFunc(texts, noValue) {
			c.Filled = append(c.Filled, key)
		}
		for n := range maxNumbers {
			i := slices.IndexFunc(nums, func(x []number) bool { return n < len(x) })
			if i < 0 {
				break
			}
			x := nums[i][n]
			text, _ := made[i].p.place(key, made[i].behind)
			if at, ok := made[i].outside(key); ok && dated(made[i].p.msg, at+x.at) || !ok && dated(text, x.at) {
				continue
			}
			yes, known := ask(x.name)
			if tellsKind(name) && texts[i] == "#" { // a number that tells the kind, unless it is each line's own
				yes = true
			}
			if yes {
				keep(key, n+1, note(known, numbersVary, at(nums, n), at(otherNums, n)))
			}
		}
	}

	n := -1
	for i, part := range c.Text {
		if part.Is != partNum {
			continue
		}
		n++
		yes, known := ask(wordBefore(c.Text, i))
		if !yes || slices.ContainsFunc(made, func(x near) bool {
			text, _ := x.p.text(c.On)
			return dated(text, x.nums[n].start)
		}) {
			continue
		}
		at := func(lines []near) []string {
			out := make([]string, len(lines))
			for i, x := range lines {
				out[i] = x.num(c, n)
			}
			return out
		}
		c.Text[i].Text = strings.Join(note(known, numbersVary, at(made), at(like)), " ")
	}
}

// placeName is what a place is called: the field, or the word outside fields before it.
func placeName(key string, behind []piece) string {
	n, outside := strings.CutPrefix(key, "~")
	if !outside {
		return key
	}
	if i, err := strconv.Atoi(n); err == nil && i > 0 && i <= len(behind) {
		return behind[i-1].text
	}
	return ""
}

// counted is how many words behind the template a line has: of a plain rule those of an array do not count.
func (c *Rule) counted(behind []piece) int {
	n := 0
	for _, x := range behind {
		if !c.Plain || !x.member {
			n++
		}
	}
	return n
}

// maxNumbers is how many numbers of one text are looked at.
const maxNumbers = 8

// wordBefore is the last word of a template before a part, "" when something that varies stands between them.
func wordBefore(parts []Part, i int) string {
	for i--; i >= 0 && parts[i].Is == partLit; i-- {
		if len(words(parts[i].Text)) > 0 {
			return parts[i].Text
		}
	}
	return ""
}

// asSeen says whether nothing in a line is new that could tell how it ended.
func (c *Rule) asSeen(p *parsed, e signature.Event, end int) bool {
	behind := c.behind(p, end)
	key, text := "", ""
	var nums []number
	for i, at := range c.Seen {
		if i == 0 || at.Key != key {
			v, ok := p.place(at.Key, behind)
			if !ok {
				return false
			}
			key = at.Key
			text, nums = told(placeName(key, behind), v, e.Account, e.Object)
		}
		v := text
		if at.Num > 0 {
			if v = ""; at.Num <= len(nums) {
				v = nums[at.Num-1].text
			}
		}
		if !slices.Contains(at.Marks, mark(v)) {
			return false
		}
	}
	if c.counted(behind) > c.Behind && (!c.Plain || len(c.Text) == 0) {
		return false
	}
	if c.Plain {
		return true
	}
	for _, key := range c.Filled {
		if v, ok := p.place(key, behind); !ok || noValue(v) {
			return false
		}
	}
	if len(c.Text) > 0 && (c.On != "" || len(p.fields) == 0) { // a sentence is read to its end
		if text, _ := p.text(c.On); end != len(text) {
			return false
		}
	}
	return true
}

// differs says what in a line of the rule's kind is not as the rule asks, "" for a line of another kind: one without its fields or its
// sentence, or that does not say who and from where.
func (c *Rule) differs(p *parsed) string {
	open := *c
	open.Where, open.Text = nil, slices.Clone(c.Text)
	for i, part := range open.Text {
		if part.Is == partNum {
			open.Text[i].Text = ""
		}
	}
	x, ok := open.near(p)
	if !ok {
		return ""
	}
	names := p.names()
	if slices.ContainsFunc(c.Have, func(n string) bool { return !slices.Contains(names, n) }) {
		return ""
	}
	out := ""
	add := func(key, v string) {
		if len(out)+len(key)+len(v) < 200 {
			out += key + "=" + v + ";"
		}
	}
	for _, w := range c.Where {
		if v, _ := p.get(w.Key); v != w.Value {
			add(w.Key, v)
		}
	}
	for _, at := range c.Seen {
		if v := standing(p, at, x.behind, x.event); !slices.Contains(at.Marks, mark(v)) {
			add(at.Key, v)
		}
	}
	n := -1
	for _, part := range c.Text {
		if part.Is != partNum {
			continue
		}
		if n++; part.Text != "" && !slices.Contains(strings.Fields(part.Text), x.num(c, n)) {
			add("#", x.num(c, n))
		}
	}
	if out == "" { // more words, more fields, or a word that speaks against the rule
		return "+"
	}
	return out
}

// standing is what stands at one place of a line: the text without its numbers, or one of them.
func standing(p *parsed, at Place, behind []piece, e signature.Event) string {
	v, _ := p.place(at.Key, behind)
	text, nums := told(placeName(at.Key, behind), v, e.Account, e.Object)
	switch {
	case at.Num == 0:
		return text
	case at.Num <= len(nums):
		return nums[at.Num-1].text
	}
	return ""
}

// against says whether a text speaks against what a rule says: of a failure where it reports a success, of a success where it reports a
// refusal. maybe: it does so unless an example had it at the same place.
func (c *Rule) against(text string) (surely, maybe bool) {
	switch {
	case c.done():
		return speaksOfFailure(text), maySpeakOfFailure(text)
	case c.Type == signature.EventSignin:
		return false, hasWord(words(text), wonWords)
	}
	return false, false
}

// contradicted looks for a word against the rule anywhere in a line but in the names and addresses a stranger chooses.
func (c *Rule) contradicted(p *parsed, e signature.Event, end int) bool {
	says := func(key, v string) bool {
		t, _ := told(key, v, e.Account, e.Object)
		surely, maybe := c.against(t)
		return surely || maybe && !slices.Contains(c.Despite, mark(key+"="+t))
	}
	own := slices.Concat(c.Account, c.Address, c.Object)
	for _, f := range p.fields {
		if slices.Contains(own, f.key) || position(f.key) && strings.Contains(f.val, "=") {
			continue
		}
		if says(f.key, f.val) {
			return true
		}
		if low := strings.ToLower(f.val); c.done() && (low == "false" || low == "no") && tellsResult(f.key) &&
			!named(f.key, []string{"error", "err", "failed", "denied", "rejected"}) {
			return true
		}
	}
	if len(c.Text) > 0 {
		text, _ := p.text(c.On)
		read, _ := told("", text[:end], e.Account, e.Object)
		if surely, _ := c.against(read); surely || (c.On != "" || len(p.fields) == 0) && says("~", text[end:]) {
			return true
		}
	}
	return slices.ContainsFunc(c.behind(p, end), func(x piece) bool { return says("~", x.text) })
}

// despite notes the words of the examples that could speak against the rule, and here do not.
func (c *Rule) despite(g []*example) {
	add := func(key, v string, e signature.Event) {
		t, _ := told(key, v, e.Account, e.Object)
		if surely, maybe := c.against(t); maybe && !surely && !slices.Contains(c.Despite, mark(key+"="+t)) {
			c.Despite = append(c.Despite, mark(key+"="+t))
		}
	}
	for _, x := range g {
		e, _, end, ok := c.loose(x.p)
		if !ok {
			continue
		}
		for _, f := range x.p.fields {
			add(f.key, f.val, e)
		}
		for _, w := range c.behind(x.p, end) {
			add("~", w.text, e)
		}
		if len(c.Text) > 0 {
			text, _ := x.p.text(c.On)
			add("~", text[end:], e)
		}
	}
}
