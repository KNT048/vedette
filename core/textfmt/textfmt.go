// Package textfmt holds the small number formatting every mail, summary and page text shares, so a count reads the same everywhere.
package textfmt

import (
	"strconv"
	"strings"
)

// GroupDigits writes n with a comma between thousands (140,000). Use it for every count a person reads in a message; leave ids,
// years, ports, versions and CVE numbers as plain numbers.
func GroupDigits(n int) string {
	s := strconv.Itoa(n)
	if n < 0 {
		return s
	}
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	return b.String()
}
