package ai

import (
	"encoding/json"
	"slices"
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
	// Seen from a real model: two sentences of more than the box keeps. What a person reads ends with the first, never inside a word.
	const first = "Nothing new beyond the open incidents: 192.0.2.181 looked up the four listed names in the same second as many other names, and the lines read show no connection to them."
	long := strings.Replace(good, "Somebody got in.", first+" Still open for whoever handles them: the trap touched by 192.0.2.50 yesterday and the listed address 192.0.2.114 reached again at noon.", 1)
	if a, err := parseWatchAnswer(long); err != nil || judgeWatch(a, sentLines(false)).Says != first {
		t.Errorf("a long answer is cut at the end of a sentence, not refused: %q %v", judgeWatch(a, sentLines(false)).Says, err)
	}
	many := strings.Replace(good, `" L3"`, `"L1","L2","L3","L4","L5","L6","L7","L8","L9","L10","L11"`, 1)
	if a, err := parseWatchAnswer(many); err != nil || len(a.Lines) != watchLines || a.Lines[9] != "L10" {
		t.Errorf("more lines than a finding holds are cut, not refused: %v %v", a.Lines, err)
	}
	// Seen from a real model: a list in words, as one text.
	words := strings.NewReplacer(`[" L3","L12"]`, `"L3, L12"`, `"not_checked":[]`, `"not_checked":"Whether the tunnel is still up; who owns 203.0.113.77 (not on the threat feed);"`).Replace(good)
	if a, err := parseWatchAnswer(words); err != nil || !slices.Equal(a.Lines, []string{"L3", "L12"}) ||
		!slices.Equal(a.NotChecked, []string{"Whether the tunnel is still up", "who owns 203.0.113.77 (not on the threat feed)"}) {
		t.Errorf("a list written as one text: %q %q %v", a.Lines, a.NotChecked, err)
	}
	for name, bad := range map[string]string{
		"a call without a line": strings.Replace(good, `[" L3","L12"]`, `[]`, 1),
		"words for a line":      strings.Replace(good, "L12", "line 12", 1),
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
