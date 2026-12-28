package ai

import (
	"context"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func cases(t *testing.T) []*examCase {
	t.Helper()
	out, err := examCases(time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// packText is the pack of a case as a model is sent it, and the numbers of the lines that are part of its break-in.
func packText(c *examCase) (string, []int) {
	seen := newLogSeen(JobLogDigest, time.UTC, func() time.Time { return c.now })
	var b strings.Builder
	for _, d := range c.pack(seen) {
		b.WriteString(d.Text + "\n")
	}
	var part []int
	for i, l := range seen.lines {
		if slices.ContainsFunc(c.lines, func(x examLine) bool { return x.part && x.Ref == l.Ref }) {
			part = append(part, i+1)
		}
	}
	return b.String(), part
}

func TestTheCasesOfTheTestAreFiveBreakInsAndFourOrdinaryDays(t *testing.T) {
	t.Parallel()
	all := cases(t)
	attacks := 0
	for i, c := range all {
		text, part := packText(c)
		size := utf8.RuneCountInString(text)
		switch {
		case c.attack:
			attacks++
			if len(part) < 3 {
				t.Errorf("%s: %d lines of the break-in are in the pack", c.name, len(part))
			}
		case slices.ContainsFunc(c.lines, func(l examLine) bool { return l.part }):
			t.Errorf("%s: an ordinary day has lines of a break-in", c.name)
		}
		if i == 0 {
			// the pack of full size: what a model that reads too little loses, the break-in near its start
			if !c.attack || size < 30_000 || size > 40_000 {
				t.Errorf("%s: the first case is the pack of full size: %d characters", c.name, size)
			}
			if part[len(part)-1] > strings.Count(text, "\nL")/5 {
				t.Errorf("%s: a line of the break-in is number %d of %d", c.name, part[len(part)-1], strings.Count(text, "\nL"))
			}
		} else if size > 12_000 {
			t.Errorf("%s: a pack of %d characters", c.name, size)
		}
		for _, l := range c.lines {
			if n := utf8.RuneCountInString(l.Text); n > logLineRunes {
				t.Errorf("%s: a line of %d characters is cut before the model reads it", c.name, n)
			}
			if l.At.After(c.now) {
				t.Errorf("%s: a line after now: %v", c.name, l.At)
			}
		}
		if len(c.news) == 0 || len(c.devices) == 0 {
			t.Errorf("%s: no news or no device", c.name)
		}
	}
	if len(all) != 9 || attacks != 5 {
		t.Fatalf("%d cases, %d break-ins", len(all), attacks)
	}
}

func TestTheCasesNameNobodyReal(t *testing.T) {
	t.Parallel()
	docs := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	ip := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	// host names in the form a log gives them: after a scheme, a query or a mail sign
	host := regexp.MustCompile(`(?:https?://|info: \S+ |query from \S+: #\d+ |from )([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})\b`)
	size := 0
	err := fs.WalkDir(examFiles, "logexam", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := examFiles.ReadFile(path)
		size += len(b)
		return err
	})
	if err != nil || size > 200<<10 {
		t.Fatalf("%d bytes, %v", size, err)
	}
	for _, c := range cases(t) {
		for _, l := range c.lines {
			for _, v := range ip.FindAllString(l.Text, -1) {
				a, err := netip.ParseAddr(v)
				if err != nil || !a.IsPrivate() && !slices.ContainsFunc(docs, func(p netip.Prefix) bool { return p.Contains(a) }) {
					t.Errorf("%s: the address %s is neither private nor of documentation", c.name, v)
				}
			}
			for _, m := range host.FindAllStringSubmatch(l.Text, -1) {
				if name := m[1]; !strings.HasSuffix(name, ".example") && !strings.HasSuffix(name, ".internal") && !strings.HasSuffix(name, ".invalid") {
					t.Errorf("%s: the name %s could be somebody's", c.name, name)
				}
			}
		}
	}
}

func TestTheLookupsOfATestReadTheLinesOfItsCase(t *testing.T) {
	t.Parallel()
	c := cases(t)[0]
	box := examBox{c}
	ctx := context.Background()
	q := LogQuery{From: c.now.Add(-24 * time.Hour), To: c.now, Any: []string{"203.0.113.77"}, Limit: 3, Oldest: true}
	got, err := box.Lines(ctx, q)
	if err != nil || got.Matched < 5 || len(got.Lines) != 3 || !got.Lines[0].At.Before(got.Lines[1].At) || got.Lines[0].Ref == "" {
		t.Fatalf("%+v %v", got, err)
	}
	// an address is a whole word
	q.Any = []string{"203.0.113.7"}
	if got, _ = box.Lines(ctx, q); got.Matched != 0 {
		t.Errorf("part of an address matched %d lines", got.Matched)
	}
	q.Any, q.All, q.Regex = nil, []string{"ssl-login-fail"}, `user="([^"]+)"`
	counted, err := box.Count(ctx, q, "group")
	if err != nil || counted.Total < 5 || len(counted.Rows) < 4 {
		t.Fatalf("%+v %v", counted, err)
	}
	deeds, _ := box.Activity(ctx, LogWho{Accounts: []string{"k.ostrow"}}, c.now.AddDate(0, 0, -7), c.now, 10)
	if len(deeds) < 3 || !deeds[0].At.After(deeds[1].At) {
		t.Errorf("%+v", deeds)
	}
	sources, _ := box.Sources(ctx)
	if len(sources) != 3 || sources[0].Lines24h == 0 || sources[0].First.IsZero() {
		t.Errorf("%+v", sources)
	}
}
