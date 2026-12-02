package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/modules/findings"
)

// The shared vectors of the feed repository pin the relay and the aggregator together: every item gets the relay's verdict (expect),
// including the ones where encoding/json alone knowingly differs (go_expect: a key in another letter case).
func TestDecodeItem_SharedVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "item-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name             string          `json:"name"`
			Expect           string          `json:"expect"`
			Reason           string          `json:"reason"`
			AggregatorExpect string          `json:"aggregator_expect"`
			AggregatorReason string          `json:"aggregator_reason"`
			Item             json.RawMessage `json:"item"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 100 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		_, err := decodeItem(v.Item, false)
		expect, reason := v.Expect, v.Reason
		if v.AggregatorExpect != "" { // the aggregator is stricter than the relay: a scheme it knows, bounds in canonical form
			expect, reason = v.AggregatorExpect, v.AggregatorReason
		}
		checkVerdict(t, v.Name, expect, reason, err)
	}
}

func checkVerdict(t *testing.T, name, expect, reason string, err error) {
	t.Helper()
	switch {
	case expect == "accept" && err != nil:
		t.Errorf("%s: rejected (%v), want accepted", name, err)
	case expect == "reject" && err == nil:
		t.Errorf("%s: accepted, want rejected", name)
	case expect == "reject" && reason != "" && err.Error() != reason:
		t.Errorf("%s: reason %q, want %q", name, err.Error(), reason)
	}
}

// A quote a person checked is the maintainer's alone: refused from a box's submission (as the relay refuses it), read from the
// maintainer's own files.
func TestDecodeItem_PersonOnlyFromTheMaintainer(t *testing.T) {
	t.Parallel()
	it := testItem()
	it.QuoteCheck = communityfeed.QuotePerson
	raw := json.RawMessage(itemJSON(t, it))
	if _, err := decodeItem(raw, false); err == nil || err.Error() != "quote_check" {
		t.Errorf("from a box: %v, want quote_check", err)
	}
	if _, err := decodeItem(raw, true); err != nil {
		t.Errorf("from the maintainer: %v", err)
	}
	it.Basis = "guess"
	if _, err := decodeItem(json.RawMessage(itemJSON(t, it)), false); err == nil || err.Error() != "basis" {
		t.Errorf("an earlier failing field: %v, want basis", err) // the relay reports the first field that fails
	}
}

func TestReadSubmissions_StrictAndNeverFatal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := itemJSON(t, testItem())
	wrongCase := strings.Replace(good, `"cve":`, `"CVE":`, 1)
	unknown := strings.Replace(good, `"line":`, `"hostname":"pc-01","line":`, 1)
	twice := strings.Replace(good, `"line":"5.3"`, `"line":"5.3","line":"5.4"`, 1)
	files := map[string]string{
		"2026/11/28/ok.json":            submissionJSON(contribA, good, wrongCase, unknown, twice),
		"2026/11/28/top-unknown.json":   `{"schema":"vedette.research.v1","contributor":"` + contribA + `","box_version":"0.1.12","items":[` + good + `],"ip":"10.0.0.1"}`,
		"2026/11/28/top-case.json":      `{"Schema":"vedette.research.v1","contributor":"` + contribA + `","box_version":"0.1.12","items":[` + good + `]}`,
		"2026/11/28/trailing.json":      submissionJSON(contribA, good) + `{}`,
		"2026/11/28/not-json.json":      `{"schema":`,
		"2026/11/28/bad-contrib.json":   submissionJSON("c-NOTVALID", good),
		"2026/11/28/huge.json":          submissionJSON(contribA, good) + strings.Repeat(" ", maxSubmissionFile),
		"2026/11/28/deep.json":          strings.Repeat("[", 100) + strings.Repeat("]", 100),
		"2026/11/28/ignored.txt":        "not a submission",
		"2026/11/28/schema-other.json":  strings.Replace(submissionJSON(contribA, good), "vedette.research.v1", "vedette.research.v2", 1),
		"2026/11/28/items-object.json":  `{"schema":"vedette.research.v1","contributor":"` + contribA + `","box_version":"0.1.12","items":{"a":1}}`,
		"2026/11/28/item-array-in.json": submissionJSON(contribA, `[1,2]`),
	}
	for name, body := range files {
		writeText(t, filepath.Join(dir, name), body)
	}
	subs, err := readSubmissions(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if subs.files != 11 {
		t.Errorf("files = %d, want 11 (the .txt is not read)", subs.files)
	}
	if len(subs.items) != 1 || subs.items[0].month != "2026-11" || subs.items[0].contributor != contribA {
		t.Fatalf("items = %+v, want the one good item of ok.json; rejected %+v", subs.items, subs.rejected)
	}
	reasons := map[string]string{}
	for _, r := range subs.rejected {
		reasons[r.file+"#"+itoa(r.index)] = r.reason
	}
	want := map[string]string{
		"2026/11/28/ok.json#1":            `unknown field "CVE"`,
		"2026/11/28/ok.json#2":            `unknown field "hostname"`,
		"2026/11/28/ok.json#3":            `field "line" given twice`,
		"2026/11/28/top-unknown.json#-1":  `unknown field "ip"`,
		"2026/11/28/top-case.json#-1":     `unknown field "Schema"`,
		"2026/11/28/trailing.json#-1":     "data after the JSON value",
		"2026/11/28/bad-contrib.json#-1":  "contributor",
		"2026/11/28/schema-other.json#-1": "schema",
		"2026/11/28/deep.json#-1":         "nested too deep",
		"2026/11/28/item-array-in.json#0": "a value of the wrong type",
	}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("%s: reason %q, want %q", k, reasons[k], v)
		}
	}
	for _, k := range []string{"2026/11/28/not-json.json#-1", "2026/11/28/huge.json#-1", "2026/11/28/items-object.json#-1"} {
		if reasons[k] == "" {
			t.Errorf("%s: not rejected", k)
		}
	}
	if subs.badFiles != 9 {
		t.Errorf("bad files = %d, want 9", subs.badFiles)
	}
}

// A file the relay wrote before the feed took items only may carry the CVEs a box could not settle ("questions"): its items are
// read as usual and the questions never are, whatever they hold; a file of questions only reads nothing and is no error. Any other
// unknown top-level key still refuses the file, and a file with neither items nor questions is still refused.
func TestReadSubmissions_AnOlderFilesQuestionsAreIgnored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := itemJSON(t, testItem())
	head := `{"schema":"vedette.research.v1","contributor":"` + contribA + `","box_version":"0.1.12",`
	question := `{"cve":"CVE-2024-3400","product":{"cpe":"cpe:2.3:o:paloaltonetworks:pan-os"},"line":"10.2","line_rule":1,"cause":"vendor_silent","record_modified":"2026-11-20T10:15:00Z","asked_at":"2026-11-30"}`
	files := map[string]string{
		"2026/12/01/items-and-questions.json": head + `"items":[` + good + `],"questions":[` + question + `]}`,
		"2026/12/01/questions-only.json":      head + `"items":[],"questions":[` + question + `]}`,
		"2026/12/01/questions-any-shape.json": head + `"items":[` + good + `],"questions":{"installed_version":"10.2.9"}}`,
		"2026/12/01/empty.json":               head + `"items":[]}`,
		"2026/12/01/other-key.json":           head + `"items":[` + good + `],"asked":[]}`,
	}
	for name, body := range files {
		writeText(t, filepath.Join(dir, name), body)
	}
	subs, err := readSubmissions(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs.items) != 2 {
		t.Errorf("items = %d, want the item of each file that carries questions beside it", len(subs.items))
	}
	reasons := map[string]string{}
	for _, r := range subs.rejected {
		reasons[r.file] = r.reason
	}
	want := map[string]string{"2026/12/01/empty.json": "items: none", "2026/12/01/other-key.json": `unknown field "asked"`}
	if len(reasons) != len(want) || subs.badFiles != len(want) {
		t.Errorf("rejected %v (%d bad files), want only %v", reasons, subs.badFiles, want)
	}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("%s: reason %q, want %q", k, reasons[k], v)
		}
	}
}

// The canonical form of a version bound in each scheme (communityfeed.CanonicalVersion), from the shared vectors: a canonical form is
// its own canonical form, and in the generic scheme it is the same place in the box's own order of versions as what it was written
// from (findings.CompareVersions): canonicalising never moves a bound.
func TestCanonicalVersion_SharedVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "version-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name      string  `json:"name"`
			Scheme    string  `json:"scheme"`
			In        string  `json:"in"`
			Canonical *string `json:"canonical"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		got, ok := communityfeed.CanonicalVersion(v.Scheme, v.In)
		switch {
		case v.Canonical == nil && ok:
			t.Errorf("%s: %s %q is canonical as %q, want not canonical", v.Name, v.Scheme, v.In, got)
			continue
		case v.Canonical == nil:
			continue
		case !ok || got != *v.Canonical:
			t.Errorf("%s: %s %q = %q, %v; want %q", v.Name, v.Scheme, v.In, got, ok, *v.Canonical)
			continue
		}
		if again, ok := communityfeed.CanonicalVersion(v.Scheme, got); !ok || again != got {
			t.Errorf("%s: the canonical %q is not its own canonical form (%q, %v)", v.Name, got, again, ok)
		}
		if v.Scheme != communityfeed.SchemeDotted {
			continue
		}
		if _, ok := findings.CompareVersions(got, got); !ok {
			t.Errorf("%s: the box cannot order the canonical %q", v.Name, got)
		}
		if c, ok := findings.CompareVersions(v.In, got); ok && c != 0 {
			t.Errorf("%s: %q and its canonical %q are %d apart in the box's order", v.Name, v.In, got, c)
		}
	}
}
