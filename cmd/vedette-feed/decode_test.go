package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
			Name   string          `json:"name"`
			Expect string          `json:"expect"`
			Reason string          `json:"reason"`
			Item   json.RawMessage `json:"item"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 100 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		_, err := decodeItem(v.Item)
		switch {
		case v.Expect == "accept" && err != nil:
			t.Errorf("%s: rejected (%v), want accepted", v.Name, err)
		case v.Expect == "reject" && err == nil:
			t.Errorf("%s: accepted, want rejected", v.Name)
		case v.Expect == "reject" && v.Reason != "" && err.Error() != v.Reason:
			t.Errorf("%s: reason %q, want %q", v.Name, err.Error(), v.Reason)
		}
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
	subs, err := readSubmissions(dir)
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
