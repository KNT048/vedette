package learn

import (
	"slices"
	"strings"

	"github.com/knt048/vedette/modules/logs/signature"
)

// Where the name of an account stands, as devices write it: in a field called user, srcuser, TargetUserName, "Account Name:", login and
// the like, or in quotes or brackets behind such a word ("user 'anna'"). A field that is only called name is one when the line has no
// other: it can as well be that of a rule or of an event.
var (
	nameEnds  = []string{"user", "users", "username", "usernames", "userid", "usr", "usrname", "account", "accounts", "accountname", "accountid", "acct", "acctname"} // also behind a prefix: srcuser
	nameWords = []string{"login", "loginname", "loginid", "logon", "logonname", "logonid", "logname", "operator", "admin", "administrator", "member", "principal", "identity", "actor",
		"subject"}
	bareWords = []string{"who", "uid", "upn", "mail", "email", "by"} // not as the end of a longer name: session_uid
)

const (
	maxNames     = 12 // names of one line that are looked for
	maxNameWords = 4  // words of a name with no quotes around it
)

// NamesIn are the texts of a line that stand where the name of an account goes, as they are written there, all of each: a password is often
// typed there. A word every device writes (an outcome, "true") is none, nor is an address. A name in the middle of a sentence is not found.
func NamesIn(line string) []string {
	var out, only []string
	add := func(to *[]string, key, v string) {
		if _, isAddress := signature.ParseAddr(v); !isAddress && len(*to) < maxNames && !noValue(v) && !saysOutcome(key, v) && !slices.Contains(*to, v) {
			*to = append(*to, v)
		}
	}
	toNext := strings.Contains(line, "CEF:") || strings.Contains(line, "LEEF:") // there a value goes on up to the next field
	low := lowerASCII(line)
	before := "" // the word before, with nothing but one separator between
	for i := 0; i < len(low); {
		if !wordByte(low[i]) {
			if strings.IndexByte(" _.-", low[i]) < 0 || i > 0 && !wordByte(low[i-1]) {
				before = ""
			}
			i++
			continue
		}
		end := i
		for end < len(low) && wordByte(low[end]) {
			end++
		}
		word := low[i:end]
		strong := isNameWord(word)
		if strong { // "user_name", "user id"
			for _, more := range []string{"name", "id"} {
				if rest := low[end:]; len(rest) > len(more) && strings.IndexByte(" _.-", rest[0]) >= 0 && strings.HasPrefix(rest[1:], more) && (len(rest) == len(more)+1 || !wordByte(rest[len(more)+1])) {
					end += len(more) + 1
					break
				}
			}
		}
		bare := slices.Contains(bareWords, word) && (i == 0 || strings.IndexByte("_.-", low[i-1]) < 0)
		if !strong && !bare && word != "name" {
			before, i = word, end
			continue
		}
		isValue := i > 0 && (low[i-1] == '=' || low[i-1] == ':') // user=admin "logid=7"
		at, how := valueStart(line, end, strong && !isValue)
		if at < 0 {
			before, i = word, end
			continue
		}
		v, to := valueAt(line, at, toNext, how)
		key := low[i:end]
		switch {
		case strong || bare:
			if len(v) > 5 || !digits(v) || !strings.HasSuffix(key, "id") && !strings.HasSuffix(key, "s") { // a number of its own, or of how many
				add(&out, key, v)
			}
		default:
			if !slices.Contains(thingWords, before) {
				add(&only, key, v)
			}
			to = end // what stands behind "name" may be a key itself: <Data Name='TargetUserName'>
		}
		before, i = "", max(end, to)
	}
	if len(out) == 0 {
		return only
	}
	return out
}

// isNameWord says whether a word in small letters names a field for an account.
func isNameWord(word string) bool {
	return slices.Contains(nameWords, word) || slices.ContainsFunc(nameEnds, func(n string) bool { return strings.HasSuffix(word, n) })
}

// How a value is tied to its key.
const (
	byEqual  = "="
	byColon  = ":"
	bySpace  = "= " // a space stands between: the value may be missing
	byTag    = ">"
	byQuotes = "'"
)

// valueStart is where the value of a key begins that ends at a place, and how it is tied to it; -1 when none is.
func valueStart(line string, end int, quotes bool) (int, string) {
	i := end
	if i < len(line) && line[i] == '\\' {
		i++
	}
	if i < len(line) && (line[i] == '"' || line[i] == '\'') {
		i++
	} else if i > end {
		return -1, ""
	}
	if i < len(line) && line[i] == '>' {
		return i + 1, byTag
	}
	k := i
	for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
		k++
	}
	switch {
	case k >= len(line):
	case line[k] == '=' || line[k] == ':':
		how := line[k : k+1]
		at := k + 1
		for at < len(line) && (line[at] == ' ' || line[at] == '\t') {
			at++
		}
		if at > k+1 && k == i && how == byEqual { // not "user = anna"
			how = bySpace
		}
		return at, how
	case quotes && i == end && k > i && strings.IndexByte(`"'<[`, line[k]) >= 0:
		return k, byQuotes
	}
	return -1, ""
}

// isNext says whether what stands behind a key and a space is the next field, so that the key has no value: "ruser= rhost=192.0.2.7",
// "Login: user=<anna>". Behind a colon it can also be a name with a "=" in it.
func isNext(rest, how string) bool {
	key, at := keyAt(rest, 0, false)
	if len(key) < 2 || digits(key[:1]) {
		return false
	}
	return how == bySpace || isNameWord(lowerASCII(key)) || slices.Contains(bareWords, lowerASCII(key)) || strings.EqualFold(key, "name") || at >= len(rest) ||
		strings.IndexByte(" \"'<[(", rest[at]) >= 0 || addrEnd(rest, at) > at
}

// nextField is where the next field begins behind a value, at the separator before it, which is one of these; -1 when none follows.
func nextField(s, separators string) int {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(separators, s[i]) < 0 {
			continue
		}
		j := i + 1
		if j < len(s) && s[j] == '\\' {
			j++
		}
		if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			j++
		}
		k := j
		for k < len(s) && keyByte(s[k]) {
			k++
		}
		if k == j || s[j] < 'A' {
			continue
		}
		if k < len(s) && s[k] == '\\' {
			k++
		}
		if k < len(s) && (s[k] == '"' || s[k] == '\'') {
			k++
		}
		if k < len(s) && (s[k] == '=' || s[k] == ':') {
			return i
		}
	}
	return -1
}

// valueAt is the value that starts at a place of a line and where it ends; toNext: it goes on up to the next field, over spaces. how is what
// ties it to its key.
func valueAt(line string, i int, toNext bool, how string) (string, int) {
	if i >= len(line) {
		return "", i
	}
	rest := line[i:]
	upTo := func(mark string, skip int) (string, int) {
		if n := strings.Index(rest[skip:], mark); n >= 0 {
			return rest[skip : skip+n], i + skip + n + len(mark)
		}
		return rest[skip:], len(line)
	}
	if how == byTag { // <User>anna</User>
		if v, end := upTo("</", 0); end < len(line) && v != "" && v[0] != '<' {
			return v, end
		}
		return "", i
	}
	if (how == bySpace || how == byColon) && isNext(rest, how) {
		return "", i
	}
	switch rest[0] {
	case '\\':
		if len(rest) > 1 && (rest[1] == '"' || rest[1] == '\'') { // JSON inside a text
			return upTo(rest[:2], 2)
		}
	case '"', '\'':
		end := closing(line, i)
		return line[i+1 : end], min(end+1, len(line))
	case '<', '[', '(': // around the value when the device closes them; else the name begins with one
		if v, end := upTo(closers[rest[0]], 1); v != "" && len(v) < len(rest)-1 && nextField(v, " \t,;|") < 0 && (end == len(line) || !wordByte(line[end]) && line[end] < 0x80) {
			return v, end
		}
	case '{':
		in := strings.TrimLeft(rest[1:], " ")
		if in == "" || strings.IndexByte(`"'\`, in[0]) >= 0 || in[0] == '}' && (len(in) == 1 || strings.IndexByte(" \t,;}]", in[1]) >= 0) { // an object: its members are looked at
			return "", i + 1
		}
	}
	if toNext {
		next := nextField(rest, " \t")
		end := len(rest)
		if tab := strings.IndexByte(rest, '\t'); tab >= 0 {
			end = tab
		}
		if next >= 0 {
			end = min(end, next)
		}
		return strings.TrimSpace(rest[:end]), i + end
	}
	next := nextField(rest, " \t,;|")
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		end = len(rest)
	}
	if next >= 0 && next < end { // "user=anna,src=192.0.2.7": a separator ends the value only where another field, or nothing, follows
		end = next
	} else {
		// "user=Correct Horse Battery src=192.0.2.7": the words up to the next field, or up to a tab, are the name's too.
		tab := strings.IndexByte(rest, '\t')
		if tab >= 0 && (next < 0 || tab < next) {
			next = tab
		}
		if next > end && end > 0 && strings.IndexByte(",;|", rest[end-1]) < 0 && (next == tab && !strings.Contains(rest[:next], "=") || !deviceWords(rest[end:next])) {
			end = next
		}
	}
	v := strings.TrimRight(rest[:end], ",;|:")
	for v != "" && strings.IndexByte(`)]}>"'`, v[len(v)-1]) >= 0 && strings.IndexByte(v, openers[v[len(v)-1]]) < 0 {
		v = v[:len(v)-1]
	}
	return v, i + end
}

var (
	closers = map[byte]string{'<': ">", '[': "]", '(': ")"}
	openers = map[byte]byte{'>': '<', ']': '[', ')': '(', '}': '{'}
)

var (
	// flagWords are the values of a flag, levels and the words of an act: never a name.
	flagWords = []string{"true", "false", "yes", "no", "null", "none", "unknown", "enabled", "disabled", "open", "close", "closed", "start", "started", "stop", "stopped", "end",
		"ended", "add", "added", "create", "created", "delete", "deleted", "update", "updated", "change", "changed", "logout", "logoff", "signout", "off", "out", "logged", "signed",
		"disconnected", "command", "info", "notice", "warning", "debug", "alert"}
	// thingWords stand before a name that is not that of a person.
	thingWords = []string{"computer", "host", "device", "server", "machine", "node", "site", "tenant", "domain", "group", "role", "rule", "policy", "profile", "layer", "zone",
		"interface", "network", "service", "program", "process", "file", "folder", "share", "job", "task", "event", "package", "app", "application", "product", "log", "printer"}
	// typedWords are words of an outcome or of any sign-in that people also take for a password.
	typedWords = []string{"welcome", "pass", "good", "new", "password", "admin", "administrator", "operator", "user", "username", "account", "name"}
)

// saysOutcome says whether what stands in a field for a name is no name but an outcome, a flag or an act, in plain words of a device
// ("login=failed", "admin=true"), or nothing at all ("---"). "Welcome@1" and "password" are what people type.
func saysOutcome(key, v string) bool {
	if v = bare(v); v == "" || v == "0" || v == "1" || strings.Trim(v, v[:1]) == "" && !wordByte(v[0]) {
		return true
	}
	if strings.IndexFunc(v, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && !strings.ContainsRune(" _.-:", r)
	}) >= 0 {
		return false
	}
	says := false
	for _, w := range words(v) {
		if !ownWord(w) {
			return false
		}
		says = says || !slices.Contains(typedWords, w) || w == "pass" && strings.HasPrefix(key, "log")
	}
	return says
}

// ownWord says whether a word is one that devices write of a sign-in.
func ownWord(w string) bool {
	return slices.Contains(flagWords, w) || slices.Contains(commonWords, w) || slices.Contains(acceptedWords, w) || slices.Contains(mayFail, w) || speaksOfFailure(w)
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// deviceWords says whether the words behind a value are the device's own, not the rest of a name: there are many, or among them a word of a
// sign-in, a number that stands alone or an address.
func deviceWords(s string) bool {
	ws := strings.Fields(s)
	return len(ws) >= maxNameWords || slices.ContainsFunc(ws, func(w string) bool {
		_, isAddress := signature.ParseAddr(strings.Trim(w, "[](),;"))
		return isAddress || digits(strings.Trim(w, "[](),;:")) || strings.ContainsAny(w, "=\"[]()") || slices.ContainsFunc(words(w), func(w string) bool {
			return ownWord(w) && w != "a" && w != "an" // "Tran Van An"
		})
	})
}
