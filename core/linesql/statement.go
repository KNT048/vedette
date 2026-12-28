package linesql

import (
	"strconv"
	"strings"
)

// oneSelect returns the one statement of s without what follows it, or a StatementError. It must begin with SELECT or WITH; comments
// and one semicolon at the end are fine. The engine's driver would run every statement of a string one after the other, so this is
// decided here; the authorizer still refuses everything that does not read.
func oneSelect(s string) (string, error) {
	switch {
	case len(s) > MaxStatement:
		return "", &StatementError{"the statement is longer than " + strconv.Itoa(MaxStatement) + " bytes"}
	case strings.ContainsRune(s, 0):
		return "", &StatementError{"the statement holds a NUL byte"}
	}
	first, end, semicolon := "", len(s), false
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
			continue
		case strings.HasPrefix(s[i:], "--"):
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				i += n + 1
			} else {
				i = len(s)
			}
			continue
		case strings.HasPrefix(s[i:], "/*"):
			if n := strings.Index(s[i+2:], "*/"); n >= 0 {
				i += n + 4
			} else {
				i = len(s)
			}
			continue
		}
		if semicolon {
			return "", &StatementError{"exactly one statement is allowed, and more follows the semicolon"}
		}
		if first == "" {
			n := 0
			for i+n < len(s) && isLetter(s[i+n]) {
				n++
			}
			if first = strings.ToUpper(s[i : i+n]); first != "SELECT" && first != "WITH" {
				return "", &StatementError{"the statement must begin with SELECT or WITH"}
			}
			i += n
			continue
		}
		switch c {
		case ';':
			semicolon, end = true, i
			i++
		case '\'', '"', '`', '[':
			closing := c
			if c == '[' {
				closing = ']'
			}
			// A doubled quote inside is read as the end and a new start, which is the same for finding a semicolon.
			if n := strings.IndexByte(s[i+1:], closing); n >= 0 {
				i += n + 2
			} else {
				i = len(s) // not closed: the engine says so
			}
		default:
			i++
		}
	}
	if first == "" {
		return "", &StatementError{"there is no statement: begin with SELECT or WITH"}
	}
	return s[:end], nil
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
