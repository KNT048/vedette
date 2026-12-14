package openjdkfacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func sample() Facts {
	return Facts{Schema: Schema, Version: "2026.12.14.1", Advisories: []Advisory{
		{Date: "2025-01-21", Trains: map[string]string{"8": "8u431", "17": "17.0.13"}, CVEs: []CVE{{CVE: "CVE-2025-1001", Affected: []string{"8", "17"}}}},
		{Date: "2026-11-17", Trains: map[string]string{"8": "8u512", "11": "11.0.33", "17": "17.0.21.0.3", "27": "27"},
			CVEs: []CVE{{CVE: "CVE-2026-9001", Affected: []string{"17"}}, {CVE: "CVE-2026-10001", Affected: []string{"8", "11", "27"}}}},
	}}
}

func TestEncodeParse_RoundTrip(t *testing.T) {
	t.Parallel()
	b, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Advisories) != 2 || f.Advisories[1].Trains["17"] != "17.0.21.0.3" || f.Advisories[1].CVEs[1].CVE != "CVE-2026-10001" {
		t.Fatalf("read back %+v", f)
	}
	again, _ := Encode(f)
	if !bytes.Equal(b, again) {
		t.Fatal("encoding is not deterministic")
	}
	if got := f.Advisories[1].SortedTrains(); strings.Join(got, ",") != "8,11,17,27" {
		t.Fatalf("trains in order: %v", got)
	}
}

// A file reads whole or not at all: every fault refuses it.
func TestParse_RefusesAnyFault(t *testing.T) {
	t.Parallel()
	good, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	edit := func(fn func(*Facts)) []byte {
		f := sample()
		fn(&f)
		b, err := jsonOf(f)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := map[string][]byte{
		"unknown top-level field": bytes.Replace(good, []byte(`"schema"`), []byte(`"extra": 1, "schema"`), 1),
		"unknown nested field":    bytes.Replace(good, []byte(`"affected"`), []byte(`"score": "9.8", "affected"`), 1),
		"trailing data":           append(append([]byte{}, good...), []byte(`{}`)...),
		"oversized":               append(append([]byte{}, good...), bytes.Repeat([]byte(" "), MaxBytes)...),
		"another schema":          edit(func(f *Facts) { f.Schema = "vedette.openjdk.v2" }),
		"bad version":             edit(func(f *Facts) { f.Version = "latest" }),
		"date out of order":       edit(func(f *Facts) { f.Advisories[0].Date = "2026-12-01" }),
		"same date twice":         edit(func(f *Facts) { f.Advisories[0].Date = f.Advisories[1].Date }),
		"not a date":              edit(func(f *Facts) { f.Advisories[0].Date = "2025-02-30" }),
		"release of another train": edit(func(f *Facts) {
			f.Advisories[1].Trains["11"] = "17.0.20"
		}),
		"train not a number":    edit(func(f *Facts) { f.Advisories[1].Trains["x"] = "8u1" }),
		"release not readable":  edit(func(f *Facts) { f.Advisories[1].Trains["17"] = "17.0.21-ea" }),
		"no train":              edit(func(f *Facts) { f.Advisories[0].Trains = map[string]string{} }),
		"CVE in two advisories": edit(func(f *Facts) { f.Advisories[1].CVEs[0].CVE = "CVE-2025-1001" }),
		"CVE id not readable":   edit(func(f *Facts) { f.Advisories[0].CVEs[0].CVE = "cve-2025-1001" }),
		"CVEs out of order": edit(func(f *Facts) {
			f.Advisories[1].CVEs[0], f.Advisories[1].CVEs[1] = f.Advisories[1].CVEs[1], f.Advisories[1].CVEs[0]
		}),
		"affects no train":       edit(func(f *Facts) { f.Advisories[0].CVEs[0].Affected = nil }),
		"affects an unnamed one": edit(func(f *Facts) { f.Advisories[0].CVEs[0].Affected = []string{"8", "21"} }),
		"affected out of order":  edit(func(f *Facts) { f.Advisories[0].CVEs[0].Affected = []string{"17", "8"} }),
		"affected twice":         edit(func(f *Facts) { f.Advisories[0].CVEs[0].Affected = []string{"8", "8"} }),
	}
	for name, b := range cases {
		if _, err := Parse(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: read, want refused (err %v)", name, err)
		}
	}
	if _, err := Encode(Facts{Schema: Schema, Version: "x"}); err == nil {
		t.Error("Encode wrote a file that does not read back")
	}
}

func TestStatement_BindsVersionAndBytes(t *testing.T) {
	t.Parallel()
	a, _ := Statement("2026.12.14.1", []byte("x"))
	b, _ := Statement("2026.12.14.2", []byte("x"))
	c, _ := Statement("2026.12.14.1", []byte("y"))
	if bytes.Equal(a, b) || bytes.Equal(a, c) || !bytes.HasPrefix(a, []byte(StatementHeader+"\nversion 2026.12.14.1\n")) ||
		!bytes.HasSuffix(a, []byte(" "+File+"\n")) {
		t.Fatalf("statements %q %q %q", a, b, c)
	}
	if _, err := Statement("1\nversion 9", nil); err == nil {
		t.Fatal("a version with a newline made a statement")
	}
	if got := VersionOf([]byte(`{"version":"2026.12.14.3","x":1}`)); got != "2026.12.14.3" {
		t.Fatalf("VersionOf = %q", got)
	}
	if got := VersionOf([]byte(`{"version":"../x"}`)); got != "" {
		t.Fatalf("VersionOf read a bad version: %q", got)
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"17.0.21.0.3": "17", "8u504": "8", "27": "27", "7u211": "7", "17.0.21-ea": "", "08": "", "1.8.0_491": ""} {
		if got := TrainOf(in); got != want {
			t.Errorf("TrainOf(%q) = %q, want %q", in, got, want)
		}
	}
	if CompareCVE("CVE-2026-21933", "CVE-2026-114938") >= 0 || CompareCVE("CVE-2025-99999", "CVE-2026-1000") >= 0 {
		t.Error("CVE ids are not ordered by year, then number")
	}
	if !NewerVersion("2026.12.14.10", "2026.12.14.9") || NewerVersion("2026.12.13.9", "2026.12.14.1") || !NewerVersion("2026.01.01.1", "") ||
		NewerVersion("2026.12.14.1", "2026.12.14.1") {
		t.Error("NewerVersion")
	}
	if Ref("2026-11-17") != "https://openjdk.org/groups/vulnerability/advisories/2026-11-17" {
		t.Error("Ref")
	}
}

// jsonOf writes f as Encode does, without reading it back.
func jsonOf(f Facts) ([]byte, error) { return json.MarshalIndent(f, "", "  ") }
