package ai

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTheAnswerOfALookIsReadStrictly(t *testing.T) {
	t.Parallel()
	const good = `{"call":"now","what":"break_in","sentence":"Somebody got in.","lines":[" L3","L12"],"innocent":"","not_checked":[]}`
	a, err := parseWatchAnswer(good)
	if err != nil || a.Call != callNow || a.Lines[0] != "L3" || !noticedIncident(a.What) {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := parseWatchAnswer(`{"call":"no","what":"nothing","sentence":"","lines":[],"innocent":"","not_checked":[]}`); err != nil {
		t.Errorf("a look that calls nobody needs no line: %v", err)
	}
	long := strings.Replace(good, "Somebody got in.", strings.Repeat("x", 400), 1)
	if a, err := parseWatchAnswer(long); err != nil || len(a.Sentence) != watchSentenceRunes {
		t.Errorf("a long sentence is cut, not refused: %d %v", len(a.Sentence), err)
	}
	for name, bad := range map[string]string{
		"a call without a line": strings.Replace(good, `[" L3","L12"]`, `[]`, 1),
		"words for a line":      strings.Replace(good, "L12", "line 12", 1),
		"eleven lines":          strings.Replace(good, `" L3"`, `"L1","L2","L3","L4","L5","L6","L7","L8","L9","L10"`, 1),
		"an unknown call":       strings.Replace(good, `"now"`, `"later"`, 1),
		"an unknown kind":       strings.Replace(good, "break_in", "ransomware", 1),
		"a field of its own":    strings.Replace(good, `"innocent"`, `"level":"critical","innocent"`, 1),
		"words":                 "Nobody is needed.",
	} {
		if _, err := parseWatchAnswer(bad); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if !json.Valid(logWatchAnswer.Schema) {
		t.Error("the schema is not JSON")
	}
}
