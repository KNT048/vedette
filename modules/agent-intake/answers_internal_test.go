package agentintake

import (
	"strings"
	"testing"
)

// Every answer of the first report has its own code, the list of every one fits intake_osquery_nodes.reported (CHECK length <= 64),
// and a list stored with the answers' names before the codes still reads.
func TestFirstReportAnswersFitTheColumn(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	var all []string
	for _, a := range answers {
		c := answerCodes[a]
		if c == "" || seen[c] || strings.Contains(c, ",") {
			t.Fatalf("answer %q has code %q (empty, shared or with a comma)", a, c)
		}
		seen[c] = true
		all = append(all, c)
	}
	if len(answerCodes) != len(answers) {
		t.Fatalf("%d codes for %d answers", len(answerCodes), len(answers))
	}
	for _, q := range firstReport {
		if answerCodes[q] == "" {
			t.Fatalf("the query answer %q has no code", q)
		}
	}
	if l := len(strings.Join(all, ",")); l > 64 {
		t.Fatalf("every answer stored is %d characters, the column allows 64", l)
	}
	for _, a := range answers {
		if !hasAnswer(strings.Join(answers[:len(answers)-1], ","), a) && a != "hostname" {
			t.Errorf("a list stored with the names does not read %q", a)
		}
		if !hasAnswer(strings.Join(all, ","), a) {
			t.Errorf("the list of codes does not read %q", a)
		}
	}
	if hasAnswer("os", "packages") || hasAnswer("", "os_version") {
		t.Error("an answer read from a list without it")
	}
}
