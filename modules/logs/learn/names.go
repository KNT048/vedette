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
	add := func(to *[]string, v string) {
		if _, isAddress := signature.ParseAddr(v); !isAddress && len(*to) < maxNames && !noValue(v) && !ownWords(v) && !slices.Contains(*to, v) {
			*to = append(*to, v)
		}
	}
	toNext := strings.Contains(line, "CEF:") || strings.Contains(line, "LEEF:") // there a value goes on up to the next field
	low := strings.ToLower(line)
	if len(low) != len(line) { // a letter whose small form is longer: the places would not be the same
		low = line
	}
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
		strong := slices.Contains(nameWords, word) || slices.ContainsFunc(nameEnds, func(n string) bool { return strings.HasSuffix(word, n) })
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
		at, how := valueStart(line, end, strong)
		if at < 0 {
			before, i = word, end
			continue
		}
		v, to := valueAt(line, at, toNext, how)
		key := low[i:end]
		switch {
		case how == byQuotes && startsField(v): // user=admin "logid=7"
		case strong || bare:
			if !digits(v) || !strings.HasSuffix(key, "id") && !strings.HasSuffix(key, "s") { // a number of its own, or of how many
				add(&out, v)
			}
		default:
			if !slices.Contains(thingWords, before) {
				add(&only, v)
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
		if at > k+1 && how == byEqual {
			how = bySpace
		}
		return at, how
	case quotes && i == end && k > i && strings.IndexByte(`"'<[`, line[k]) >= 0:
		return k, byQuotes
	}
	return -1, ""
}

// startsField says whether a text begins with "key=".
func startsField(s string) bool {
	key, _ := keyAt(s, 0, false)
	return key != "" && (s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z')
}

// nextField is where the next field begins behind a value, at the separator before it; -1 when none follows.
func nextField(s string) int {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(" \t,;|", s[i]) < 0 {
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
	if (how == bySpace || how == byColon) && startsField(rest) { // "ruser= rhost=192.0.2.7": the field is empty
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
	case '<':
		return upTo(">", 1)
	case '[':
		return upTo("]", 1)
	case '(':
		return upTo(")", 1)
	case '{':
		return "", i + 1
	}
	next := nextField(rest)
	if toNext {
		end := len(rest)
		if tab := strings.IndexByte(rest, '\t'); tab >= 0 {
			end = tab
		}
		if next >= 0 {
			end = min(end, next)
		}
		return strings.TrimSpace(rest[:end]), i + end
	}
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		end = len(rest)
	}
	if next >= 0 && next < end { // "user=anna,src=192.0.2.7": a separator ends the value only where another field, or nothing, follows
		end = next
	} else if next > end && end > 0 && how != byColon && strings.IndexByte(",;|", rest[end-1]) < 0 && !deviceWords(rest[end:next]) {
		end = next // "user=Correct Horse Battery src=192.0.2.7"
	}
	v := strings.TrimRight(rest[:end], ",;|:")
	for v != "" && strings.IndexByte(`)]}>"'`, v[len(v)-1]) >= 0 && strings.IndexByte(v, opener(v[len(v)-1])) < 0 {
		v = v[:len(v)-1]
	}
	return v, i + end
}

func opener(closer byte) byte {
	switch closer {
	case ')':
		return '('
	case ']':
		return '['
	case '}':
		return '{'
	case '>':
		return '<'
	}
	return 0
}

var (
	// plainWords are the values of a flag, levels and the words of an act: never a name.
	plainWords = []string{"true", "false", "yes", "no", "null", "none", "unknown", "enabled", "disabled", "0", "1", "open", "close", "closed", "start", "started", "stop",
		"stopped", "end", "ended", "new", "add", "added", "create", "created", "delete", "deleted", "update", "updated", "change", "changed", "logout", "logoff", "signout",
		"out", "off", "logged", "signed", "disconnected", "command", "info", "notice", "warning", "debug", "alert"}
	// thingWords stand before a name that is not that of a person.
	thingWords = []string{"computer", "host", "device", "server", "machine", "node", "site", "tenant", "domain", "group", "role", "rule", "policy", "profile", "layer", "zone",
		"interface", "network", "service", "program", "process", "file", "folder", "share", "job", "task", "event", "package", "app", "application", "product", "log", "printer"}
)

// ownWord says whether a word is one that devices write of a sign-in.
func ownWord(w string) bool {
	return slices.Contains(plainWords, w) || slices.Contains(commonWords, w) || slices.Contains(acceptedWords, w) || slices.Contains(mayFail, w) || speaksOfFailure(w)
}

// ownWords says whether a value is made of such words alone.
func ownWords(v string) bool {
	return !slices.ContainsFunc(words(v), func(w string) bool { return !ownWord(w) })
}

// deviceWords says whether the words behind a value are the device's own, not the rest of a name: there are many, or among them a word of a
// sign-in, a number that stands alone or an address.
func deviceWords(s string) bool {
	ws := strings.Fields(s)
	return len(ws) >= maxNameWords || slices.ContainsFunc(ws, func(w string) bool {
		_, isAddress := signature.ParseAddr(strings.Trim(w, "[](),;"))
		return isAddress || digits(strings.Trim(w, "[](),;:")) || strings.ContainsAny(w, "=\"[]()") || slices.ContainsFunc(words(w), ownWord)
	})
}
