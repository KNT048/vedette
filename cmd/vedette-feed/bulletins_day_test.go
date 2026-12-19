package main

import (
	"strings"
	"testing"
)

// Older RouterOS changelogs write their day with the month's short name and a time ("2026-Aug-14 11:33"); newer ones "2026-10-22".
// Both read as YYYY-MM-DD; anything else is no day.
func TestChangelogDayReadsBothForms(t *testing.T) {
	for in, want := range map[string]string{"2026-10-22": "2026-10-22", "2026-Aug-14": "2026-08-14", "2025-Dec-01": "2025-12-01"} {
		if got, ok := changelogDay(in); !ok || got != want {
			t.Errorf("changelogDay(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"2026-13-01", "2026-Foo-14", "14-Aug-2026", "2026-02-30", ""} {
		if got, ok := changelogDay(in); ok {
			t.Errorf("changelogDay(%q) = %q; want no day", in, got)
		}
	}
}

// The built-in changelog source's header matches both forms of a release's first line, and only that release's.
func TestBuiltInChangelogHeaderReadsOlderReleases(t *testing.T) {
	srcs, err := loadBulletinSources("")
	if err != nil {
		t.Fatal(err)
	}
	var header string
	for _, s := range srcs {
		if s.Index.Header != "" {
			header = s.Index.Header
		}
	}
	if header == "" {
		t.Fatal("no changelog source in the built-in sources")
	}
	re, err := changelogHeader(header, "7.24")
	if err != nil {
		t.Fatal(err)
	}
	for line, day := range map[string]string{
		"What's new in 7.24 (2026-Aug-14 11:33):":  "2026-08-14",
		"What's new in 7.24 (2026-08-14):":         "2026-08-14",
		"What's new in 7.24  (2026-Jan-13 12:15):": "2026-01-13",
	} {
		m := re.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("%q: no match", line)
			continue
		}
		if got, ok := changelogDay(m[1]); !ok || got != day {
			t.Errorf("%q: day %q, %v; want %q", line, got, ok, day)
		}
	}
	for _, line := range []string{"What's new in 7.24.1 (2026-Aug-14 11:33):", "What's new in 7.24 (2026-Aug-14 11:33) extra", "What's new in 7.24:"} {
		if re.MatchString(strings.TrimSpace(line)) {
			t.Errorf("%q: matched", line)
		}
	}
}
