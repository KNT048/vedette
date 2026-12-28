package logs

import (
	"regexp"
	"slices"
	"strings"
)

// Which command of a line a word belongs to. A rule that is switched on by the name of a tool looks for the name in the command it
// runs in, so that a word added elsewhere in a line cannot hide what another command does.

// separator is a place where one command ends. Where it stands inside quotes that close at closed, it separates nothing for what
// comes after them; closed is 0 outside quotes and in quotes that are not closed.
type separator struct{ at, closed int }

// separators are the ends of commands in a line, in order. A quote that is still open where a word stands is the script of a shell
// ("sh -c 'a; b'"), so what it separates counts for that word; a closed quote is an argument ("select 1; select 2").
func separators(s string) []separator {
	var out []separator
	type quote struct {
		c     byte
		first int // the first separator inside it
	}
	var open []quote
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\'') {
				i++
			}
		case '"', '\'':
			k := len(open) - 1
			for k >= 0 && open[k].c != c {
				k--
			}
			if k < 0 {
				open = append(open, quote{c, len(out)})
				continue
			}
			for j := open[k].first; j < len(out); j++ {
				if out[j].closed == 0 {
					out[j].closed = i
				}
			}
			open = open[:k]
		case ';', '\n':
			out = append(out, separator{at: i})
		case '|':
			if i == 0 || s[i-1] != '(' { // "(|(uid=a)(uid=b))" is a filter of LDAP
				out = append(out, separator{at: i})
			}
		case '&':
			// "a=1&b=2" is an address, "a & b" and "a&&b" are two commands.
			if i+1 >= len(s) || s[i+1] == ' ' || s[i+1] == '&' || i > 0 && (s[i-1] == ' ' || s[i-1] == '&') {
				out = append(out, separator{at: i})
			}
		}
	}
	return out
}

// commandStart is where the command starts in which position i stands.
func commandStart(seps []separator, i int) int {
	for k := len(seps) - 1; k >= 0; k-- {
		if s := seps[k]; s.at < i && (s.closed == 0 || s.closed >= i) {
			return s.at + 1
		}
	}
	return 0
}

// shellWord is a shell or an interpreter that is given something to run: what follows it is its command, not the tool's before it.
var shellWord = regexp.MustCompile("(?:^|[ \t/\\\\\"'=`(])(?:sh|bash|zsh|dash|ksh|ash|cmd|powershell|pwsh|python3?|perl|su)(?:\\.exe)?[\"']?[ \t]")

// scope is where the tools of a rule and the shells stand in a line, found once for all the places of its anchor.
type scope struct {
	seps   []separator
	tools  []int // where a word that names a tool ends, in order
	shells [][]int
}

func scopeOf(low string, seps []separator, tools []string) scope {
	s := scope{seps: seps, shells: shellWord.FindAllStringIndex(low, -1)}
	for _, t := range tools {
		for from := 0; ; {
			i := strings.Index(low[from:], t)
			if i < 0 {
				break
			}
			end := from + i + len(t)
			from = end
			// The name may run on ("powershell.exe", "mysqldump"): the rest of its word belongs to it.
			for t[len(t)-1] != ' ' && end < len(low) && low[end] != ' ' && low[end] != '\t' {
				end++
			}
			s.tools = append(s.tools, end)
		}
	}
	slices.Sort(s.tools)
	return s
}

// toolBefore says whether a tool is named before position i in the command that i stands in, with no shell after it.
func (s *scope) toolBefore(i int) bool {
	k, _ := slices.BinarySearch(s.tools, i+1)
	if k == 0 {
		return false
	}
	end := s.tools[k-1]
	if end <= commandStart(s.seps, i) {
		return false
	}
	// A name that ends in a space may be what a shell's name starts after.
	j, _ := slices.BinarySearchFunc(s.shells, end-1, func(m []int, at int) int { return m[0] - at })
	return j == len(s.shells) || s.shells[j][1] > i
}

// What reads a password from what is piped or written into it.
var (
	// shellTarget reads commands: a shell, also one that sudo starts. The capital "-S" of sudo, which reads a password, is not one.
	shellTarget = regexp.MustCompile(`^[ \t]*(?:\S*/)?(?:sudo(?:[ \t]+-[A-Za-z]+(?:[ \t]+[a-z_][a-z0-9_]*)??)*[ \t]+(?:-[A-Za-z]*[si]\b|(?:\S*/)?(?:su|bash|sh|zsh|dash|ksh)\b)|(?:su|bash|sh|zsh|dash|ksh)\b)`)
	// hereReader is a program that reads a password, at the start of the command that "<<<" feeds.
	hereReader = regexp.MustCompile(`(?:^[ \t]*|[=:"'(][ \t]*|\b[A-Za-z_]+=\S*[ \t]+|\b(?:sudo|doas|nohup|env)(?:[ \t]+-\S+)*[ \t]+|\bssh[ \t]+[^\s\-]\S*[ \t]+)(?:\S*/)?(?:chpasswd|passwd|smbpasswd|kinit|cryptsetup)\b` +
		`|\blogin\b[^<]*--pass(?:word|wd-on)-stdin|\bsudo(?:[ \t]+-\S+)*[ \t]+-[A-Za-z]*S\b`)
	// hereShell is a command that "<<<" feeds into a shell of another account.
	hereShell = regexp.MustCompile(`(?:^|[ \t=/"'(])(?:su|sudo(?:[ \t]+-\S+)*[ \t]+-[A-Za-z]*[si])(?:[ \t]+[^<]*)?$`)
)

// argumentBefore is the argument that ends at b, with what stands before the value found in it ("http:" of an address).
func argumentBefore(line string, a, b int) string {
	for a > 0 && !strings.ContainsRune(" \t\"'", rune(line[a-1])) {
		a--
	}
	return line[a:b]
}

// oneWord says that a value can be a password given to a shell's account: a command has spaces, or names a file or an address.
func oneWord(v string) bool {
	return !strings.ContainsAny(v, " \t/") && !strings.Contains(strings.ToLower(v), "$ifs") && !strings.Contains(strings.ToLower(v), "${ifs")
}

// pipedCommand leaves what echo or printf writes when it is what a shell is to run, and no password.
func pipedCommand(line string, a, b int) bool {
	if notAValue(line, a, b) || strings.Contains(argumentBefore(line, a, b), "://") {
		return true
	}
	_, next, ok := strings.Cut(line[b:], "|")
	return ok && shellTarget.MatchString(next) && !oneWord(line[a:b])
}

// hereCommand leaves the text of "<<<" unless the command it feeds reads a password; a shell of another account only one word of it.
func hereCommand(line string, a, b int) bool {
	i := strings.LastIndex(line[:a], "<<<")
	if i < 0 || strings.Contains(argumentBefore(line, a, b), "://") {
		return true
	}
	head := line[strings.LastIndexAny(line[:i], ";|&\n")+1 : i]
	if hereReader.MatchString(head) {
		return false
	}
	return !hereShell.MatchString(head) || !oneWord(line[a:b])
}

// A community is one word: what has spaces or an address after "-c" is a command.
func notACommunity(line string, a, b int) bool {
	v := strings.Trim(line[a:b], `"'`)
	return strings.ContainsAny(v, " \t") || strings.HasPrefix(v, "/") || strings.Contains(v, "://") || notAValue(line, a, b)
}

var (
	regValueName  = regexp.MustCompile(`(?i)[ \t]/v[ \t]+(?:"([^"]*)"|'([^']*)'|(\S+))`)
	itemValueName = regexp.MustCompile(`(?i)[ \t]-name[ \t]+(?:"([^"]*)"|'([^']*)'|(\S+))`)
)

// commandEnd is where the command that position i stands in ends.
func commandEnd(seps []separator, i int) int {
	for _, s := range seps {
		if s.at >= i && (s.closed == 0 || s.closed < i) {
			return s.at
		}
	}
	return -1
}

// valueOfSecret leaves the value of a setting ("reg add … /v Name /d value") whose name, anywhere in the same command, holds no
// secret. A number of a few digits is a switch or a count.
func valueOfSecret(name *regexp.Regexp) func(line string, a, b int) bool {
	return func(line string, a, b int) bool {
		if v := strings.Trim(line[a:b], `"'`); len(v) < 4 && strings.Trim(v, "0123456789") == "" || notAValue(line, a, b) {
			return true
		}
		seps := separators(line)
		end := commandEnd(seps, a)
		if end < 0 {
			end = len(line)
		}
		m := name.FindStringSubmatch(line[commandStart(seps, a):end])
		return m == nil || !secretName(strings.ToLower(m[1]+m[2]+m[3]))
	}
}

// variableNoSecret leaves "setx NAME value" whose name says something about a secret ("DB_PASSWORD_FILE") and holds none.
func variableNoSecret(line string, a, b int) bool {
	f := strings.Fields(line[:a])
	return notAValue(line, a, b) || len(f) == 0 || !secretName(strings.ToLower(strings.Trim(f[len(f)-1], `"'`)))
}
