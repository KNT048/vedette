package signature

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// FuzzEvent: whatever a line says, reading it ends, and the texts of its event are plain, on one line and cut.
func FuzzEvent(f *testing.F) {
	set := shippedEvents(f)
	for _, rd := range set.events {
		for _, s := range rd.file.Samples {
			f.Add(rd.file.Kinds[0], s.Line)
		}
	}
	for _, line := range []string{`<134>1 2026-12-15T00:01:02Z h a 1 m [x@1 a="\"] b`, `{"Message":"Subject: Account Name:`, `CEF:0|a|b|c|d|e|1|k= k=\`, `1,2,"`, `src=::::X1`, `a:"`, `x="`} {
		for _, kind := range []string{"fortigate", "paloalto", "cef-leef", "watchguard", "windows"} {
			f.Add(kind, line)
		}
	}
	rule := `{"type":"settings_changed","take":{"account":["sd:a","data:a","win:Subject/a","cef:a","csv:2","a"],"object":["b()+src|addr+cef:name+msgid+data:o+win:/o"],"from":["a"]}}`
	all := mustEvents(f, map[string]string{"r.json": `{"id":"r","title":"R","source":"s","kinds":["zyxel"],"rules":[` + rule + `],"samples":[{"line":"a=x","event":{"type":"settings_changed","account":"x"}}]}`})
	check := func(t *testing.T, r Result) {
		e := r.Event
		for _, c := range []struct {
			s   string
			max int
		}{{e.Account, maxAccountRunes}, {e.Object, maxObjectRunes}, {e.Group, maxAccountRunes}} {
			if !utf8.ValidString(c.s) || utf8.RuneCountInString(c.s) > c.max || strings.ContainsFunc(c.s, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }) {
				t.Fatalf("not plain: %q", c.s)
			}
		}
		if e.From.IsValid() && !Countable(e.From) || e.Assigned.IsValid() && !officeAddr(e.Assigned) {
			t.Fatalf("addresses: %+v", e)
		}
	}
	f.Fuzz(func(t *testing.T, kind, line string) {
		check(t, set.Of(kind, line))
		check(t, all.Of("zyxel", line))
	})
}
