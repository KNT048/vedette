package findings

import (
	"testing"
	"time"
)

func TestInferredReading_TheTrainComesFromTheQuote(t *testing.T) {
	const quote = "Row: microsoft officeltsc2024: affected from 16.0.0 before 16.0.17932.21216 [cna]"
	id := func(v string) CheckID { return CheckID{Product: "microsoft|office", Line: v, Version: v} }
	for _, c := range []struct {
		name, line, quote, version, want string
	}{
		{"product as line", "officeltsc2024", quote, "16.0.17932.20496", StatementAffected},
		{"range start as line", "16.0.0", quote, "16.0.17932.20496", StatementAffected},
		{"no line", "", quote, "16.0.17932.20496", StatementAffected},
		{"train as line", "16.0.17932", quote, "16.0.17932.20496", StatementAffected},
		{"at the fix", "officeltsc2024", quote, "16.0.17932.21216", StatementUnsure},
		{"past the fix", "officeltsc2024", quote, "16.0.17932.21300", StatementUnsure},
		{"another train", "officeltsc2024", quote, "16.0.14334.20496", StatementUnsure},
		{"a link as the fix", "officeltsc2024", "microsoft officeltsc2024: affected from 16.0.0 before https://aka.ms/OfficeSecurityReleases", "16.0.17932.20496", StatementUnsure},
		{"a range start written another way", "x", "other product: 7.2.3 and later before 7.2.9", "7.2.1", StatementUnsure},
		{"a range start on the train", "x", "other product: from 7.2.3 before 7.2.9", "7.2.4", StatementAffected},
		{"before a range start on the train", "x", "other product: from 7.2.3 before 7.2.9", "7.2.1", StatementUnsure},
		{"one-number train", "x", "other product: before 16.4", "16.2", StatementUnsure},
	} {
		v := ProposeVerdict{Status: StatementAffected, Line: c.line, Quote: c.quote, InferredFrom: "microsoft officeltsc2024", Reason: "r"}
		st := readingOfAnswer("CVE-2026-124194", id(c.version), v, nil, c.quote, nil, ProposeAnswer{Model: "m", Profile: "p"}, "system", time.Now())
		if st.Status != c.want {
			t.Errorf("%s: status %q, want %q (line %q)", c.name, st.Status, c.want, st.StatedLine)
		}
	}
	// another release of the train is read from the same reading, with no new research
	v := ProposeVerdict{Status: StatementAffected, Line: "officeltsc2024", Quote: quote, InferredFrom: "microsoft officeltsc2024", Reason: "r"}
	st := readingOfAnswer("CVE-2026-124194", id("16.0.17932.20496"), v, nil, quote, nil, ProposeAnswer{Model: "m", Profile: "p"}, "system", time.Now())
	st.QuoteFound = true
	if r := readingFor([]LineStatement{st}, "CVE-2026-124194", id("16.0.17932.21000")); r.applied == nil || r.applied.verdictFor(id("16.0.17932.21000")) != VerdictAffected {
		t.Error("a later release of the train before the fix is not read from the stored reading")
	}
	if r := readingFor([]LineStatement{st}, "CVE-2026-124194", id("16.0.17932.21216")); r.applied != nil {
		t.Error("the fixed release is read as affected")
	}
}

// A stored reading heals only when the words of the line were the one reason it was kept unsure, never over another rule's decision.
func TestHeal_OnlyWhatTheLineWordsHeldBack(t *testing.T) {
	const v = "16.0.17932.20496"
	id := CheckID{Product: "microsoft|office", Line: v, Version: v}
	base := func() LineStatement {
		return LineStatement{CVE: "CVE-2026-124194", Product: id.Product, Line: v, StatedLine: "officeltsc2024", Status: StatementUnsure, Basis: BasisInferred, QuoteFound: true,
			Quote:  "Row: microsoft officeltsc2024: affected from 16.0.0 before 16.0.17932.21216 [cna]",
			Reason: "An inference from microsoft officeltsc2024" + inferredNoLine + "the same release line", Research: &LineResearch{Detail: ResearchDetail{Verdict: StatementAffected}}}
	}
	for _, c := range []struct {
		name string
		edit func(*LineStatement)
		want string
	}{
		{"the line's words", func(*LineStatement) {}, StatementAffected},
		{"a row of the product's own", func(s *LineStatement) {
			s.Reason = "The record has a row of this product on line 16.0.17932, so another product's line decides nothing: x"
		}, StatementUnsure},
		{"a page about another CVE", func(s *LineStatement) {
			s.Reason = "The page the AI read names neither CVE-2026-124194 nor an advisory"
		}, StatementUnsure},
		{"read from a page", func(s *LineStatement) { s.URL = "https://vendor.example/a" }, StatementUnsure},
		{"a quote not found", func(s *LineStatement) { s.QuoteFound = false }, StatementUnsure},
		{"unsure by the AI", func(s *LineStatement) { s.Research.Detail.Verdict = StatementUnsure }, StatementUnsure},
	} {
		st := base()
		c.edit(&st)
		if st.heal(); st.Status != c.want {
			t.Errorf("%s: %q, want %q", c.name, st.Status, c.want)
		}
	}
	// it never stands as the older answer of a finding: it opened none
	old, now := base(), base()
	old.heal()
	now.Reason, now.AskedAt = "The record does not say.", time.Now()
	if r := readingFor([]LineStatement{now, old}, old.CVE, id); r.held != nil {
		t.Error("a healed reading holds a finding against the newer answer")
	}
	// the product's own rows of the question, or a list of them that was cut, leave it unsure
	for rows, want := range map[string]bool{"cpe:2.3:a:microsoft:office:2016:*:*:*:*:*:*:*": false, "cpe:2.3:a:microsoft:office:*:*:*:*:*:*:*:* [16.0, 16.0.17932.100)": true} {
		if got := (Question{Detail: QuestionDetail{Undecided: &Undecided{Ranges: []string{rows}}}}).ownRowsOnLine("16.0.17932"); got != want {
			t.Errorf("%s: %v, want %v", rows, got, want)
		}
	}
	if !(Question{Detail: QuestionDetail{Undecided: &Undecided{Ranges: make([]string, undecidedRows)}}}).ownRowsOnLine("16.0.17932") {
		t.Error("a cut list of rows was taken as whole")
	}
}
