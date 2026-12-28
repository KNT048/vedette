package logs

import (
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Secrets no rule of a fixed word finds: key blocks, what was piped into PowerShell's ConvertTo-SecureString, and the values auditd
// writes in hex.

// keyBlockRE is a private key from its header to its footer, or to the end of the line. It is at least as wide as the pattern of the
// scanner of the AI module, which reads the text after it was made plain (see plainForm).
var keyBlockRE = regexp.MustCompile(`(?is)-----BEGIN[A-Z0-9 ]*PRIVATE *KEY(?: +BLOCK)?-----.*?(?:-----END[A-Z0-9 ]*PRIVATE *KEY(?: +BLOCK)?-----|$)`)

func keyBlocks(line string, out []maskSpan) []maskSpan {
	text, at := plainForm(line)
	if !strings.Contains(text, "-----") {
		return out
	}
	for _, m := range keyBlockRE.FindAllStringIndex(text, -1) {
		a, b := m[0], m[1]
		if at != nil {
			a, b = int(at[a].start), int(at[b-1].end)
		}
		out = append(out, maskSpan{a, b})
	}
	return out
}

type origin struct{ start, end int32 }

// plainForm writes odd spaces, dashes and full-width letters as the plain ones and drops the characters that show nothing, and says
// per byte where it came from (nil: the line is plain already).
func plainForm(line string) (string, []origin) {
	i := 0
	for i < len(line) && line[i] < utf8.RuneSelf && (line[i] >= ' ') {
		i++
	}
	if i == len(line) {
		return line, nil
	}
	var b strings.Builder
	b.Grow(len(line))
	at := make([]origin, 0, len(line))
	for i := 0; i < len(line); {
		r, w := utf8.DecodeRuneInString(line[i:])
		from := origin{int32(i), int32(i + w)} //nolint:gosec // a line is far below 2 GiB
		i += w
		switch {
		case r == '\t' || r == '\r' || r == '\n' || unicode.IsSpace(r):
			r = ' '
		case r >= 0xFF01 && r <= 0xFF5E:
			r -= 0xFEE0
		case r >= 0x2010 && r <= 0x2015, r == 0x2212, r == 0xFE58, r == 0xFE63:
			r = '-'
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Mn, r), r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0:
			continue
		}
		n, _ := b.WriteRune(r)
		for range n {
			at = append(at, from)
		}
	}
	return b.String(), at
}

// keyRow hides the end of a line that is one full row of a key block: a program that logs a key over several lines writes its header on
// one line only. A full row is 64 (PEM, PuTTY, PGP), 70 (OpenSSH) or 76 (MIME) characters of base64 with capitals, small letters and
// digits.
func keyRow(line string, out []maskSpan) []maskSpan {
	end := len(strings.TrimRight(line, " \t\r\"',;)]}"))
	a := end
	for a > 0 && end-a < 2 && line[a-1] == '=' {
		a--
	}
	var upper, lower, digit bool
	for a > 0 && end-a <= 76 {
		c := line[a-1]
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		case c != '+' && c != '/':
			if fullRow(end-a) && upper && lower && digit && strings.IndexByte(" \t\"'=:>", c) >= 0 {
				out = append(out, maskSpan{a, end})
			}
			return out
		}
		a--
	}
	if fullRow(end-a) && upper && lower && digit {
		out = append(out, maskSpan{a, end})
	}
	return out
}

func fullRow(n int) bool { return n == 64 || n == 70 || n == 76 }

// pipedSecureString finds the quoted text piped into ConvertTo-SecureString, which stands before the command's name.
func pipedSecureString(line, low string, out []maskSpan) []maskSpan {
	for from := 0; ; {
		i := strings.Index(low[from:], "convertto-securestring")
		if i < 0 {
			return out
		}
		i += from
		from = i + 1
		head := strings.TrimRight(line[:i], " \t")
		if !strings.HasSuffix(head, "|") {
			continue
		}
		head = strings.TrimRight(head[:len(head)-1], " \t")
		if head == "" || head[len(head)-1] != '"' && head[len(head)-1] != '\'' {
			continue
		}
		if a := strings.LastIndexByte(head[:len(head)-1], head[len(head)-1]); a >= 0 && a+2 < len(head) {
			out = append(out, maskSpan{a + 1, len(head) - 1})
		}
	}
}

// auditValueRE is a field of an auditd record that holds what somebody typed or ran (on the lower-cased line).
var auditValueRE = regexp.MustCompile(`(?:^|[ \t'])(cmd|proctitle|data|exe|comm|acct|a[0-9]{1,4}(?:\[[0-9]{1,4}\])?)=("[^"]*"|[0-9a-f]+|\[masked\])`)

// auditRecords are what a line of auditd holds, as auditd writes it and as journald and audispd forward it.
var auditRecords = []string{"audit(", "audit[", "audit:", "audisp", "execve", "user_cmd", "proctitle", "user_tty", "type=tty"}

// auditFields runs the rules on what auditd wrote in hex, and on the arguments of a command put together (a flag and its value are
// two of them). A field that holds a secret is hidden whole; no decoded word is ever added to the line.
func auditFields(line, low string, out []maskSpan) []maskSpan {
	audit := false
	for _, w := range auditRecords {
		audit = audit || strings.Contains(low, w)
	}
	if !audit {
		return out
	}
	type arg struct {
		at   maskSpan // the value in the line, inside its quotes
		from int      // where it stands in the command
	}
	var args []arg
	var command strings.Builder
	for _, m := range auditValueRE.FindAllStringSubmatchIndex(low, -1) {
		name, at := low[m[2]:m[3]], maskSpan{m[4], m[5]}
		value, coded := "", false
		if line[at.start] == '"' {
			at = maskSpan{at.start + 1, at.end - 1}
			value = line[at.start:at.end]
		} else if raw, err := hex.DecodeString(line[at.start:at.end]); err == nil {
			value, coded = strings.NewReplacer("\x00", " ", "\r", " ", "\n", " ").Replace(string(raw)), true
		} else {
			value = line[at.start:at.end] // a number
		}
		if coded && len(secretSpans(value, lowerBytes(value))) > 0 {
			out = append(out, at)
		}
		if name[0] == 'a' && name != "acct" {
			if command.Len() > 0 {
				command.WriteByte(' ')
			}
			args = append(args, arg{at, command.Len()})
			// An argument is one word of the command: what it holds separates no commands for the arguments after it.
			if strings.ContainsAny(value, ";|&") && !strings.Contains(value, `"`) {
				value = `"` + value + `"`
			}
			command.WriteString(value)
		}
	}
	if len(args) == 0 {
		return out
	}
	whole := command.String()
	found := secretSpans(whole, lowerBytes(whole))
	for i, a := range args {
		end := len(whole)
		if i+1 < len(args) {
			end = args[i+1].from - 1
		}
		for _, s := range found {
			if s.start < end && s.end > a.from && a.at.end > a.at.start && !noSecret(low[a.at.start:a.at.end]) {
				out = append(out, a.at)
				break
			}
		}
	}
	return out
}
