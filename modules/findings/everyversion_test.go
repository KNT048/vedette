package findings

import (
	"slices"
	"testing"
	"time"
)

// INV-4f: on a line without a version Vedette can read, a CVE whose rows list every version of the product as affected opens no
// finding: it is asked about on the line (Unchecked, undecided every_version), never dropped. A version typed on the line decides it
// as any version does, and a person's "affected" (it runs here) makes the finding.

func everyQNAP() Vuln { return qnapVuln(Affected{CPE: qnapCPE}) }

// everyRows is the unchecked rows of res that ask whether the CVE's every-version rows hold on the line.
func everyRows(res MatchResult) []Unchecked {
	return slices.DeleteFunc(slices.Clone(res.Unchecked), func(u Unchecked) bool { return !u.every })
}

func TestEveryVersion_ALineWithoutAReadableVersionOpensNoFinding(t *testing.T) {
	t.Parallel()
	for _, ver := range []string{"", "15.2(4)M3", "R7000-V1.0.11.100_10.2.100"} {
		res := MatchAsset(nas(ver), []Vuln{everyQNAP()}, nil, t0)
		if len(res.New) != 0 || len(res.Existing) != 0 {
			t.Errorf("version %q: findings %+v %+v, want none", ver, res.New, res.Existing)
		}
		us := everyRows(res)
		if len(us) != 1 || us[0].CVE != "CVE-2022-27593" || us[0].SoftwareID != "s-1" {
			t.Fatalf("version %q: unchecked %+v, want the CVE asked about on the line", ver, res.Unchecked)
		}
		if us[0].undecided == nil || us[0].undecided.Reason != UndecidedEveryVersion {
			t.Errorf("version %q: undecided %+v, want %s", ver, us[0].undecided, UndecidedEveryVersion)
		}
		qs := questionsOfMatch(res)
		if len(qs) != 1 || qs[0].CVE != "CVE-2022-27593" || qs[0].Detail.Undecided == nil || qs[0].Detail.Undecided.Reason != UndecidedEveryVersion {
			t.Errorf("version %q: questions %+v, want one per-CVE question of the every-version CVE", ver, qs)
		}
		if len(qs) == 1 && checkable(qs[0]) { // the vendor's advisory cannot say whether the product runs here
			t.Errorf("version %q: the question is checkable: %+v", ver, qs[0])
		}
		if len(qs) == 1 { // what decides it is the person's word or the version, whether a version was given or not
			if c := PossibleCause(PossibleItem{Question: qs[0], State: PossibleOpen}, ReadState{}); c != CauseVersionNeeded {
				t.Errorf("version %q: cause %q, want %s", ver, c, CauseVersionNeeded)
			}
		}
	}
}

// A finding the matcher opened on such a line before is no longer a finding: it is listed as name-only (the gate decides), and the
// CVE is asked about.
func TestEveryVersion_AnEarlierFindingIsNameOnlyNow(t *testing.T) {
	t.Parallel()
	res := MatchAsset(nas(""), []Vuln{everyQNAP()}, map[string]bool{"CVE-2022-27593": true}, t0)
	if len(res.Existing) != 0 || len(res.NameOnly) != 1 || len(everyRows(res)) != 1 {
		t.Fatalf("%+v: want no finding, one name-only and the question", res)
	}
}

// The version typed on the line decides it as any version does: inside every version, a finding.
func TestEveryVersion_TypingAVersionMakesTheFinding(t *testing.T) {
	t.Parallel()
	res := MatchAsset(nas("6.1.1"), []Vuln{everyQNAP()}, nil, t0)
	if len(res.New) != 1 || res.New[0].Basis != BasisVersion || len(everyRows(res)) != 0 {
		t.Fatalf("%+v: want one version finding and no question", res)
	}
}

// An old exploited CVE is not dropped by the age rule on such a line: still asked about.
func TestEveryVersion_AnOldCVEIsStillAsked(t *testing.T) {
	t.Parallel()
	v := everyQNAP()
	old := t0.AddDate(-2, 0, 0)
	v.Published, v.DateAdded = old, old
	res := MatchAsset(nas(""), []Vuln{v}, nil, t0)
	if len(res.New) != 0 || len(everyRows(res)) != 1 {
		t.Fatalf("%+v: want no finding and the question", res)
	}
}

// Every line without a version is asked about, not only the first; a line with a version inside the range has the finding and the
// versionless line beside it is still asked about.
func TestEveryVersion_EachLineIsAskedAbout(t *testing.T) {
	t.Parallel()
	bare := func(id string) Software {
		return Software{ID: id, Display: "Photo Station", Vendor: "QNAP", Product: "Photo Station", KevKeys: []string{"qnap|photo station"}}
	}
	two := Asset{ID: "a-1", Name: "nas01", Software: []Software{bare("s-1"), bare("s-2")}}
	res := MatchAsset(two, []Vuln{everyQNAP()}, nil, t0)
	if us := everyRows(res); len(res.New) != 0 || len(us) != 2 {
		t.Fatalf("two versionless lines: %+v", res)
	}
	versioned := bare("s-1")
	versioned.Version = "6.1.1"
	mixed := Asset{ID: "a-1", Name: "nas01", Software: []Software{versioned, bare("s-2")}}
	res = MatchAsset(mixed, []Vuln{everyQNAP()}, nil, t0)
	us := everyRows(res)
	if len(res.New) != 1 || res.New[0].SoftwareID != "s-1" || len(res.New[0].Lines) != 0 || len(us) != 1 || us[0].SoftwareID != "s-2" {
		t.Fatalf("a versioned line and a versionless one: new %+v, unchecked %+v", res.New, res.Unchecked)
	}
}

// Stored: no finding, one question; a person's "affected" (it runs here) makes a finding confirmed by them, which the next match
// keeps open.
func TestEveryVersion_ConfirmingItRunsHereMakesTheFinding(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a := nas("")
	a.Software[0].SeenAt = t0
	vulns := []Vuln{everyQNAP()}
	if res, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil || len(res.Created) != 0 {
		t.Fatalf("%+v %v: want no finding", res, err)
	}
	qs, err := e.svc.Questions(t.Context(), "a-1")
	if err != nil || len(qs) != 1 || qs[0].CVE != "CVE-2022-27593" || qs[0].Detail.Undecided == nil || qs[0].Detail.Undecided.Reason != UndecidedEveryVersion {
		t.Fatalf("questions %+v %v", qs, err)
	}
	if _, err := e.svc.AnswerQuestion(t.Context(), qs[0].ID, AnswerAffected, "Photo Station is installed on this NAS", "anna@example.com"); err != nil {
		t.Fatal(err)
	}
	if f := e.only(t); f.State != StateOpen || f.Verified != VerifiedPerson {
		t.Fatalf("after the answer: %+v", f)
	}
	e.advance(time.Hour)
	if _, err := e.svc.UpsertFromMatch(t.Context(), a, vulns); err != nil {
		t.Fatal(err)
	}
	if f := e.only(t); f.State != StateOpen || f.Verified != VerifiedPerson {
		t.Fatalf("after the next match: %+v, want open and confirmed by the person", f)
	}
}

// A product the AI chose for a line (no person confirmed it) whose rows list every version, the line having no version: asked about
// like any such line, labelled with the AI's choice, never a finding and never dropped.
func TestEveryVersion_AnAIChosenProductIsAskedWithItsLabel(t *testing.T) {
	t.Parallel()
	sw := Software{ID: "s-1", Display: "Widget Studio (x64)", Vendor: "Acme Software, Inc.", Product: "Widget Studio (x64)", Source: "agent",
		AIProduct: &AIProduct{Vendor: "acme", Product: "widget_studio", Title: "Acme Widget Studio", Publisher: "acme", Name: "widget studio",
			Kev: "acme|widget studio"}}
	a := Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro", Software: []Software{sw}}
	v := Vuln{CVE: "CVE-2026-90010", Vendor: "Acme", Product: "Widget Studio", NVDAnswered: true, Origin: RangeNVD, Published: t0,
		Affected: []Affected{{CPE: "cpe:2.3:a:acme:widget_studio:*:*:*:*:*:*:*:*"}}}
	res := MatchAsset(a, []Vuln{v}, nil, t0)
	us := everyRows(res)
	if len(res.New) != 0 || len(us) != 1 || us[0].SoftwareID != "s-1" {
		t.Fatalf("new %+v, unchecked %+v: want no finding and the CVE asked about on the line", res.New, res.Unchecked)
	}
	qs := questionsOfMatch(res)
	if len(qs) != 1 || qs[0].Detail.Identity == nil || qs[0].Detail.Identity.Title != "Acme Widget Studio" {
		t.Fatalf("questions %+v: want the question labelled with the AI's choice", qs)
	}
}
