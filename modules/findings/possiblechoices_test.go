package findings

import (
	"encoding/json"
	"strings"
	"testing"
)

// The possible list carries a platform question's answers with what each decides, so the page shows the consequence before the
// click; no other question carries any.
func TestPossibleRow_APlatformQuestionCarriesItsAnswers(t *testing.T) {
	t.Parallel()
	answers := []UncheckedAnswer{
		{Label: "Alpine Linux 3.23", Platform: &PlatformAnswer{Is: "Alpine Linux 3.23"}, Outcome: AnswerOutcomeAffected, Says: "Affected: Vedette opens a finding of CVE-2026-123158 on OpenSSH."},
		{Label: "Another system", Platform: &PlatformAnswer{Not: []string{"alpine"}}, Outcome: AnswerOutcomeNotAffected, Says: "Not affected: …", Chosen: true,
			Evidence: "The device states JUNOS 15.1R7.9 over SNMP."},
	}
	item := func(kind QuestionKind, attr string) PossibleItem {
		return PossibleItem{CVE: "CVE-2026-123158", State: PossibleOpen, Question: Question{ID: "q1", Kind: kind, AssetID: "a1", SoftwareID: "s1", CVE: "CVE-2026-123158",
			Detail: QuestionDetail{Answers: answers, Attribute: attr}}}
	}
	for _, c := range []struct {
		name string
		it   PossibleItem
		want int
	}{
		{"platform", item(QuestionPlatform, ""), 2},
		{"not_comparable of attribute platform", item(QuestionNotComparable, AttrPlatform), 2},
		{"not_comparable of another attribute", item(QuestionNotComparable, "edition"), 0},
		{"no_range_data", item(QuestionNoRangeData, ""), 0},
	} {
		r := possibleRow(c.it, refs{}, ReadState{})
		if len(r.Choices) != c.want {
			t.Fatalf("%s: %d choices, want %d", c.name, len(r.Choices), c.want)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(b), `"choices"`); has != (c.want > 0) {
			t.Fatalf("%s: choices in the JSON %v: %s", c.name, has, b)
		}
		if c.want > 0 && (!strings.Contains(string(b), `"chosen":true`) || !strings.Contains(string(b), `"evidence":"The device states JUNOS 15.1R7.9 over SNMP."`) ||
			!strings.Contains(string(b), `"platform":{"not":["alpine"]}`) || strings.Contains(string(b), `"os"`)) {
			t.Fatalf("%s: the answers read %s", c.name, b)
		}
	}
}
