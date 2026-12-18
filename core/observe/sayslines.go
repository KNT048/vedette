package observe

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SaysLines cleans a text a device states about itself and keeps it whole or by whole lines: many systems state their product and
// version on the first line and add support, copyright and build lines after it (Cisco IOS: about 240 bytes in four lines). Control
// characters and runs of white space become one space; lines are joined by one space. The leading whole lines are kept while the
// cleaned result stays shorter than MaxSaysText; the result is cut only when its first line alone does not fit, and a cut text is
// neither kept nor read (a version past the cut would be lost). A text cut at the end of a line lost no part of a token, so it is
// not cut.
func SaysLines(raw string) (text string, cut bool) {
	raw = strings.ToValidUTF8(raw, "")
	var out []string
	size := 0
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' }) {
		l := cleanLine(line)
		if l == "" {
			continue
		}
		add := len(l)
		if len(out) > 0 {
			add++
		}
		if size+add >= MaxSaysText {
			if len(out) == 0 {
				return "", true
			}
			break
		}
		out = append(out, l)
		size += add
	}
	return strings.Join(out, " "), false
}

// cleanLine turns every control, format and space character into one space and trims the line.
func cleanLine(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}
