package bulletinfacts

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

const good = `{
  "schema": "vedette.bulletins.v1",
  "version": "2026.12.19.1",
  "facts": [
    {"source": "mikrotik-changelog", "url": "https://upgrade.example.com/ros/7.25.3/CHANGELOG", "date": "2026-12-07", "cve": "CVE-2026-90001", "product": "example|router", "fixed": "7.25.3"},
    {"source": "mikrotik-notices", "url": "https://example.com/supportsec/cve-2026-90001/", "date": "2026-12-01", "cve": "CVE-2026-90001", "product": "example|router", "fixed": "7.25.3", "from": "7.25.1"},
    {"source": "mikrotik-notices", "url": "https://example.com/supportsec/cve-2026-123456/", "date": "2026-11-01", "cve": "CVE-2026-123456", "product": "example|router", "fixed": "7.24.6"},
    {"source": "example-vendor", "url": "https://example.com/security/advisory/SA_26_03", "date": "2026-03-19", "cve": "CVE-2026-90002", "product": "synology|diskstation manager", "fixed": "7.2.1-69057-11"}
  ]
}
`

func TestParseReadsAGoodFile(t *testing.T) {
	t.Parallel()
	f, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != "2026.12.19.1" || len(f.Facts) != 4 || f.Facts[1].From != "7.25.1" {
		t.Fatalf("read %+v", f)
	}
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Parse(b)
	if err != nil || len(g.Facts) != 4 || g.Facts[3] != f.Facts[3] {
		t.Fatalf("round trip: %v %+v", err, g)
	}
	if VersionOf(b) != "2026.12.19.1" || VersionOf([]byte(`{"version":"1"}`)) != "" {
		t.Fatal("VersionOf")
	}
}

func TestParseRefusesEveryFault(t *testing.T) {
	t.Parallel()
	first := `{"source": "mikrotik-changelog", "url": "https://upgrade.example.com/ros/7.25.3/CHANGELOG", "date": "2026-12-07", "cve": "CVE-2026-90001", "product": "example|router", "fixed": "7.25.3"}`
	cases := map[string]string{
		"unknown field":   strings.Replace(good, `"schema"`, `"extra": 1, "schema"`, 1),
		"unknown in fact": strings.Replace(good, `"fixed": "7.25.3"}`, `"fixed": "7.25.3", "kev": true}`, 1),
		"trailing":        good + "{}",
		"schema":          strings.Replace(good, "vedette.bulletins.v1", "vedette.bulletins.v2", 1),
		"version":         strings.Replace(good, "2026.12.19.1", "2026-12-19", 1),
		"no list":         `{"schema": "vedette.bulletins.v1", "version": "2026.12.19.1"}`,
		"order":           reorder(good, first),
		"repeat":          strings.Replace(good, first, first+",\n    "+first, 1),
		"http":            strings.Replace(good, "https://upgrade", "http://upgrade", 1),
		"fragment":        strings.Replace(good, "CHANGELOG\"", "CHANGELOG#x\"", 1),
		"space in url":    strings.Replace(good, "CHANGELOG\"", "CHANGE LOG\"", 1),
		"date":            strings.Replace(good, "2026-12-07", "2026-02-30", 1),
		"cve":             strings.Replace(good, `"cve": "CVE-2026-90001", "product": "example|router", "fixed": "7.25.3"}`, `"cve": "cve-2026-90001", "product": "example|router", "fixed": "7.25.3"}`, 1),
		"product case":    strings.Replace(good, `"example|router", "fixed": "7.25.3"}`, `"Example|Router", "fixed": "7.25.3"}`, 1),
		"product form":    strings.Replace(good, `"example|router", "fixed": "7.25.3"}`, `"router", "fixed": "7.25.3"}`, 1),
		"fixed space":     strings.Replace(good, `"fixed": "7.24.6"`, `"fixed": "7.24.6 or later"`, 1),
		"fixed empty":     strings.Replace(good, `"fixed": "7.24.6"`, `"fixed": ""`, 1),
		"from is fixed":   strings.Replace(good, `"from": "7.25.1"`, `"from": "7.25.3"`, 1),
		"source":          strings.Replace(good, `"source": "example-vendor"`, `"source": "Example Vendor"`, 1),
		"too large":       good + strings.Repeat(" ", MaxBytes),
	}
	for name, data := range cases {
		if _, err := Parse([]byte(data)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: read, want ErrInvalid (err %v)", name, err)
		}
	}
}

// reorder moves the first fact to the end, out of Less order.
func reorder(s, first string) string {
	s = strings.Replace(s, first+",\n    ", "", 1)
	return strings.Replace(s, "\"7.2.1-69057-11\"}", "\"7.2.1-69057-11\"},\n    "+first, 1)
}

func TestParseCapsTheFacts(t *testing.T) {
	t.Parallel()
	facts := make([]Fact, MaxFacts+1)
	for i := range facts {
		facts[i] = Fact{Source: "s", URL: "https://example.com/a", Date: "2026-01-01", CVE: "CVE-2026-" + strconv.Itoa(10000+i), Product: "a|b", Fixed: "1.0"}
	}
	if _, err := Encode(Facts{Schema: Schema, Version: "2026.01.01.1", Facts: facts}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("encoded %d facts: %v", len(facts), err)
	}
	if _, err := Encode(Facts{Schema: Schema, Version: "2026.01.01.1", Facts: facts[:MaxFacts]}); err != nil {
		t.Fatalf("the cap itself: %v", err)
	}
}

func TestStatementAndVersions(t *testing.T) {
	t.Parallel()
	st, err := Statement("2026.12.19.2", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	want := "vedette bulletin facts v1\nversion 2026.12.19.2\n2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 bulletins.json\n"
	if string(st) != want {
		t.Fatalf("statement %q", st)
	}
	if _, err := Statement("2026.12.19", nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("a bad version was signed")
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"2026.12.19.2", "2026.12.19.1", true}, {"2026.12.19.10", "2026.12.19.9", true}, {"2026.12.19.1", "2026.12.19.1", false}, {"2026.01.01.1", "", true}, {"2025.12.31.9", "2026.01.01.1", false}} {
		if got := NewerVersion(c.a, c.b); got != c.want {
			t.Errorf("NewerVersion(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestReleaseReadsInTheProductsScheme(t *testing.T) {
	t.Parallel()
	ros, dsm := productid.Key("MikroTik", "RouterOS"), "synology|diskstation manager"
	for _, c := range []struct {
		key, text string
		ok        bool
		line      string
	}{
		{ros, "7.25.3", true, "7.25"},
		{ros, "7.25", true, "7.25"},
		{ros, "6.49.21", true, "6.49"},
		{ros, "7.26beta5", false, ""},
		{ros, "7", false, ""},
		{ros, "v7.25", false, ""},
		{dsm, "7.2.1-69057-11", true, "7.2.1"},
		{dsm, "7.2.2-72806", true, "7.2.2"},
		{dsm, "7.2.1", false, ""}, // a line's start is no release
		{"nobody|nothing", "1.0", false, ""},
	} {
		v, ok := Release(c.key, c.text)
		if ok != c.ok || ok && v.Train != c.line {
			t.Errorf("Release(%q, %q) = %+v, %v", c.key, c.text, v, ok)
		}
	}
	a, _ := Release(ros, "7.25.1")
	b, _ := Release(ros, "7.25.3")
	c, _ := Release(ros, "7.24.6")
	if !SameLine(a, b) || SameLine(a, c) {
		t.Fatal("SameLine")
	}
	if n, ok := versionscheme.Compare(a, b); !ok || n >= 0 {
		t.Fatal("7.25.1 is not before 7.25.3")
	}
	d, _ := Release(ros, "7.25")
	if n, _ := versionscheme.Compare(d, a); n >= 0 {
		t.Fatal("7.25 is not before 7.25.1")
	}
}
