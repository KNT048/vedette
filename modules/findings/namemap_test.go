package findings

import (
	"testing"

	"github.com/knt048/vedette/core/namemap"
)

func placed(fit string) []namemap.Entry {
	return []namemap.Entry{{Hash: namemap.Hash("acme software", "widget studio player"), Kind: "cpe", Vendor: "acme", Product: "widget_studio", Fit: fit,
		Model: "claude-haiku"}}
}

// A name the feed run placed is found by its hash after the box's own naming, labelled as such, and the box's AI is not asked about it.
func TestNameMap_AnswersBeforeTheAI(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	if n := e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitExact)); n != 1 {
		t.Fatalf("the map holds %d names", n)
	}
	if n := sharedWidgetFindings(t, e); n != 2 {
		t.Fatalf("%d findings from the placed name, want one per PC", n)
	}
	v, err := e.svc.View(t.Context(), widgetFindingID(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if got := v.JSON().Identity; got == nil || got.Method != "ai_listed" || got.Reason != "" {
		t.Errorf("view identity %+v", got)
	}
	runIdentify(t, e)
	if len(fi.sent) != 0 {
		t.Errorf("the box's AI was asked %d times about a placed name", len(fi.sent))
	}
	// withdrawn by a later file: gone at once, ended as a withdrawal of shared data
	e.svc.SetIdentityFeed(t.Context(), "", nil)
	e.svc.SetNameMap(t.Context(), "2026.12.30.1", nil)
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'handled' AND via = 'shared_research_withdrawn'`); n != 2 {
		t.Errorf("%d findings closed as withdrawn, want 2", n)
	}
}

// A part of a product's family opens nothing, and still needs no AI call.
func TestNameMap_FamilyOpensNothing(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitFamily))
	runIdentify(t, e)
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 || len(fi.sent) != 0 {
		t.Errorf("%d findings, %d AI calls", n, len(fi.sent))
	}
}

// A person's "Not this product" wins over the placed name, and the box's own AI answer that names a product stands over it.
func TestNameMap_APersonAndTheBoxsOwnAnswerWin(t *testing.T) {
	t.Parallel()
	e, _, _ := identityWorld(t)
	e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitExact))
	if err := e.svc.RejectIdentity(t.Context(), widgetFindingID(t, e), "ana@example.com"); err != nil {
		t.Fatal(err)
	}
	if n := widgetFindings(t, e, cveWidgetIn); n != 0 {
		t.Errorf("%d findings open after Not this product", n)
	}

	e, _, _ = identityWorld(t)
	runIdentify(t, e)
	e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitFamily))
	if n := widgetFindings(t, e, cveWidgetIn); n != 2 || sharedWidgetFindings(t, e) != 0 {
		t.Errorf("%d findings: the box's own product must stand", n)
	}
}

// A withdrawn placed name ends its findings as withdrawn also when the box's own AI had answered "none" for the program: the
// placed name stood over that answer.
func TestNameMap_WithdrawnOverAnOwnNoneCloses(t *testing.T) {
	t.Parallel()
	e, _, fi := identityWorld(t)
	fi.choose = choose("none")
	runIdentify(t, e)
	e.svc.SetIdentityFeed(t.Context(), "", nil)
	e.svc.SetNameMap(t.Context(), "2026.12.29.1", placed(namemap.FitExact))
	if n := widgetFindings(t, e, cveWidgetIn); n != 2 {
		t.Fatalf("%d findings from the placed name over the box's none", n)
	}
	e.svc.SetNameMap(t.Context(), "2026.12.30.1", nil)
	if n := e.count(`SELECT count(*) FROM fnd_finding WHERE cve = '` + cveWidgetIn + `' AND state = 'handled' AND via = 'shared_research_withdrawn'`); n != 2 {
		t.Errorf("%d findings closed as withdrawn, want 2", n)
	}
}
