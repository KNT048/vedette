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
