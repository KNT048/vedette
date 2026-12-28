package linesql

import (
	"database/sql/driver"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// maxKind is how long a kind may be, maxScan how much of a line is read for it.
const (
	maxKind = 160
	maxScan = 4 << 10
)

// kindKeys name what kind of event a line is: their values stay (without numbers), every other value of key=value goes.
var kindKeys = set("action activity category cat class component event event_type eventtype facility level log_type logdesc" +
	" method module msg msg_id message op operation outcome program proto protocol reason result service severity status" +
	" subsys subtype type verb")

func kindFunc(args []driver.Value) (driver.Value, error) {
	s, ok := textOf(args[0])
	if !ok {
		return nil, nil
	}
	return kind(s), nil
}

// kind is the line without its numbers, hex runs, addresses, quoted values and times: lines of one kind give one text.
func kind(line string) string {
	if len(line) > maxScan {
		line = line[:maxScan]
	}
	k := kinder{out: make([]byte, 0, maxKind+32)}
	key, keep := "", false // the key before "=" or ":", and whether its value stays
	for i := 0; i < len(line) && len(k.out) < maxKind+16; {
		c := line[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			k.space()
			i++
		case c == '"' || c == '\'' && (i == 0 || !wordByte(line[i-1])):
			end := i + 1
			for end < len(line) && line[end] != c {
				if line[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end, len(line))
			inner := line[i+1 : end]
			after := skipSpaces(line, min(end+1, len(line)))
			switch {
			case after < len(line) && (line[after] == ':' || line[after] == '='): // a quoted key
				key = inner
				k.add(string(c) + digitless(inner) + string(c))
			case keep:
				k.add(string(c) + digitless(inner) + string(c))
			default:
				k.add(string(c) + "*" + string(c))
			}
			keep = false
			i = end + 1
		case c == '=' || c == ':':
			// "k=v" gives its value up; after "word: " text goes on, so only a kind key's value is read differently.
			keep = kindKeys[strings.ToLower(key)]
			k.out = append(k.out, c)
			i++
			if c == '=' && !keep && i < len(line) && line[i] != '"' && line[i] != '\'' {
				_, end := valueAt(line, i)
				if end > i {
					k.add("*")
					i = end
				}
			}
		case c == '[' && bracketed(line[i:]) > 0: // "[fe80::1]:8080" is one address
			i += bracketed(line[i:])
			k.add("*")
		case tokenByte(c):
			end := i
			for end < len(line) && tokenByte(line[end]) {
				end++
			}
			// A colon at the end is punctuation ("sshd[12]:", "user: bob"), inside it belongs to an address or a time.
			for end > i+1 && (line[end-1] == ':' || line[end-1] == '.') {
				end--
			}
			// "+07:00" belongs to the time before it.
			if line[i] >= '0' && line[i] <= '9' && end+1 < len(line) && line[end] == '+' && line[end+1] >= '0' && line[end+1] <= '9' {
				for end++; end < len(line) && tokenByte(line[end]); {
					end++
				}
			}
			tok := line[i:end]
			switch {
			case variable(tok):
				k.add("*")
			case isMonth(tok) && nextIsDigit(line, end):
				k.add("*")
			default:
				k.add(digitless(tok))
			}
			key = tok
			i = end
		default:
			k.out = append(k.out, c)
			i++
		}
	}
	s := strings.TrimSpace(string(k.out))
	if utf8.RuneCountInString(s) > maxKind {
		s = string([]rune(s)[:maxKind])
	}
	return strings.ToValidUTF8(s, "")
}

type kinder struct{ out []byte }

func (k *kinder) space() {
	if n := len(k.out); n > 0 && k.out[n-1] != ' ' {
		k.out = append(k.out, ' ')
	}
}

// add writes a word, and one "*" for a run of them ("Dec 4 10:00:00" and "Dec 14 09:12:01" are both "*").
func (k *kinder) add(s string) {
	if s == "*" {
		n := len(k.out)
		if n > 0 && k.out[n-1] == '*' {
			return
		}
		if n > 1 && k.out[n-1] == ' ' && k.out[n-2] == '*' {
			k.out = k.out[:n-1]
			return
		}
	}
	k.out = append(k.out, s...)
}

// tokenByte says whether c is part of a word, a number, an address or a time.
func tokenByte(c byte) bool { return wordByte(c) || c == ':' }

// variable says whether a token is a number, a time, an address or a hex run as a whole.
func variable(tok string) bool {
	digits, hex, plain := 0, 0, 0
	for i := 0; i < len(tok); i++ {
		switch c := tok[i]; {
		case c >= '0' && c <= '9':
			digits++
			hex++
		case c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F':
			hex++
		case c != '.' && c != ':' && c != '-' && c != '_':
			plain++
		}
	}
	switch {
	case digits == 0:
		return strings.Count(tok, ":") >= 2 && (plain == 0 || isAddress(tok)) // a MAC address of letters only
	case tok[0] >= '0' && tok[0] <= '9' && (digits*2 >= len(tok) || plain == 0):
		return true // a number, a date, a time, an address, "10s", "2026-12-24T10:00:00Z"
	case plain == 0 && hex >= 6:
		return true // a hex run, a MAC address, a UUID
	}
	return strings.ContainsAny(tok, ".:") && isAddress(tok)
}

// bracketed is the length of an address in brackets at the start of s, with its port, or 0.
func bracketed(s string) int {
	n := strings.IndexByte(s[:min(len(s), 64)], ']')
	if n < 0 || strings.IndexByte(s[:n], ':') < 0 || !isAddress(s[1:n]) {
		return 0
	}
	n++
	if n < len(s) && s[n] == ':' {
		for n++; n < len(s) && s[n] >= '0' && s[n] <= '9'; {
			n++
		}
	}
	return n
}

func isAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(s)
	return err == nil
}

// digitless is s with each run of digits (and the dots and colons between them) as one "*".
func digitless(s string) string {
	if !strings.ContainsAny(s, "0123456789") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < '0' || c > '9' {
			b = append(b, c)
			continue
		}
		for i+1 < len(s) && (s[i+1] >= '0' && s[i+1] <= '9' ||
			(s[i+1] == '.' || s[i+1] == ':') && i+2 < len(s) && s[i+2] >= '0' && s[i+2] <= '9') {
			i++
		}
		b = append(b, '*')
	}
	return string(b)
}

var months = set("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec Mon Tue Wed Thu Fri Sat Sun")

func isMonth(tok string) bool { return months[tok] }

func nextIsDigit(s string, p int) bool {
	p = skipSpaces(s, p)
	if p < len(s) && s[p] >= '0' && s[p] <= '9' {
		return true
	}
	// "Thu Dec 24": the weekday before a month.
	return p+3 <= len(s) && months[s[p:p+3]] && nextIsDigit(s, p+3)
}
