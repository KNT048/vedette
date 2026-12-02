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

// The shared vectors of the feed repository pin the relay and the aggregator together: every claim gets the relay's verdict (expect),
// including the ones where encoding/json alone knowingly differs (go_expect: a key in another letter case), and the aggregator's where
// it is stricter than the relay (aggregator_expect: a scheme it knows, bounds in canonical form, bounds the quote names).
func TestDecodeClaim_SharedVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "claim-vectors.json"))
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
			Claim            json.RawMessage `json:"claim"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 100 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		_, err := decodeClaim(v.Claim)
		expect, reason := v.Expect, v.Reason
		if v.AggregatorExpect != "" {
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

// Every bound of a claim is named by its quote (communityfeed.NamesBound), from the vectors: the real cases a box met (Java's three
// trains, Junos's lines and models, Git's list of fixes, an edition written as a bound, a severity score).
func TestNamesBound_Vectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "names-bound-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name         string `json:"name"`
			Scheme       string `json:"scheme"`
			Quote        string `json:"quote"`
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Named        bool   `json:"named"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 20 {
		t.Fatalf("only %d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		c := testItem()
		c.Status, c.Scheme, c.Quote, c.Introduced, c.Fixed, c.LastAffected = communityfeed.StatusAffected, v.Scheme, v.Quote, v.Introduced, v.Fixed, v.LastAffected
		if got := communityfeed.NamesBound(c); got != v.Named {
			t.Errorf("%s: named %v, want %v", v.Name, got, v.Named)
		}
	}
}

func TestReadSubmissions_StrictAndNeverFatal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := itemJSON(t, testItem())
	wrongCase := strings.Replace(good, `"cve":`, `"CVE":`, 1)
	unknown := strings.Replace(good, `"scheme":`, `"hostname":"pc-01","scheme":`, 1)
	twice := strings.Replace(good, `"scope":"range"`, `"scope":"range","scope":"default"`, 1)
	line := strings.Replace(good, `"scheme":`, `"line":"5.3","scheme":`, 1)
	unnamed := strings.Replace(good, `"introduced":"4.3p30"`, `"introduced":"4.3p31"`, 1)
	head := `{"schema":"vedette.research.v2","contributor":"` + contribA + `","box_version":"0.1.12",`
	files := map[string]string{
		"2026/11/28/ok.json":             submissionJSON(contribA, good, wrongCase, unknown, twice, line, unnamed),
		"2026/11/28/top-unknown.json":    head + `"claims":[` + good + `],"ip":"10.0.0.1"}`,
		"2026/11/28/top-case.json":       `{"schema":"vedette.research.v2","Contributor":"` + contribA + `","box_version":"0.1.12","claims":[` + good + `]}`,
		"2026/11/28/trailing.json":       submissionJSON(contribA, good) + `{}`,
		"2026/11/28/not-json.json":       `{"schema":`,
		"2026/11/28/bad-contrib.json":    submissionJSON("c-NOTVALID", good),
		"2026/11/28/huge.json":           submissionJSON(contribA, good) + strings.Repeat(" ", maxSubmissionFile),
		"2026/11/28/deep.json":           strings.Repeat("[", 100) + strings.Repeat("]", 100),
		"2026/11/28/ignored.txt":         "not a submission",
		"2026/11/28/schema-v1.json":      `{"schema":"vedette.research.v1","contributor":"` + contribA + `","box_version":"0.1.12","items":[]}`,
		"2026/11/28/claims-object.json":  head + `"claims":{"a":1}}`,
		"2026/11/28/claim-array-in.json": submissionJSON(contribA, `[1,2]`),
		"2026/11/28/questions.json":      head + `"claims":[` + good + `],"questions":[]}`,
		"2026/11/28/none.json":           head + `"claims":[]}`,
	}
	for name, body := range files {
		writeText(t, filepath.Join(dir, name), body)
	}
	subs, err := readSubmissions(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if subs.files != 13 {
		t.Errorf("files = %d, want 13 (the .txt is not read)", subs.files)
	}
	if len(subs.claims) != 1 || subs.claims[0].month != "2026-11" || subs.claims[0].contributor != contribA {
		t.Fatalf("claims = %+v, want the one good claim of ok.json; rejected %+v", subs.claims, subs.rejected)
	}
	reasons := map[string]string{}
	for _, r := range subs.rejected {
		reasons[r.file+"#"+itoa(r.index)] = r.reason
	}
	want := map[string]string{
		"2026/11/28/ok.json#1":             `unknown field "CVE"`,
		"2026/11/28/ok.json#2":             `unknown field "hostname"`,
		"2026/11/28/ok.json#3":             `field "scope" given twice`,
		"2026/11/28/ok.json#4":             `unknown field "line"`,
		"2026/11/28/ok.json#5":             errNotNamed,
		"2026/11/28/top-unknown.json#-1":   `unknown field "ip"`,
		"2026/11/28/top-case.json#-1":      `unknown field "Contributor"`,
		"2026/11/28/trailing.json#-1":      "data after the JSON value",
		"2026/11/28/bad-contrib.json#-1":   "contributor",
		"2026/11/28/schema-v1.json#-1":     "schema",
		"2026/11/28/deep.json#-1":          "nested too deep",
		"2026/11/28/claim-array-in.json#0": "a value of the wrong type",
		"2026/11/28/questions.json#-1":     `unknown field "questions"`,
		"2026/11/28/none.json#-1":          "claims: none",
	}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("%s: reason %q, want %q", k, reasons[k], v)
		}
	}
	for _, k := range []string{"2026/11/28/not-json.json#-1", "2026/11/28/huge.json#-1", "2026/11/28/claims-object.json#-1"} {
		if reasons[k] == "" {
			t.Errorf("%s: not rejected", k)
		}
	}
	if subs.badFiles != 11 {
		t.Errorf("bad files = %d, want 11", subs.badFiles)
	}
}

// The maintainer's directory holds withdrawals only: a file of claims there is refused as a whole.
func TestReadSubmissions_TheMaintainerSendsNoClaims(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, "own.json"), submissionJSON(contribA, itemJSON(t, testItem())))
	subs, err := readSubmissions(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs.claims) != 0 || subs.badFiles != 1 || len(subs.rejected) != 1 || subs.rejected[0].reason != errMaintainerClaims {
		t.Errorf("claims %d, bad files %d, rejected %+v", len(subs.claims), subs.badFiles, subs.rejected)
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
