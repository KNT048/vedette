package feeds

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// wordInv is fakeInv with the findings' word on the CVE (FindingsWord).
type wordInv struct {
	*fakeInv
	words map[string]Word
	err   error
	asked []string
}

func (w *wordInv) FindingsWord(_ context.Context, _ string, ids []string) (map[string]Word, error) {
	w.asked = append(w.asked, ids...)
	if w.err != nil {
		return nil, w.err
	}
	out := map[string]Word{}
	for _, id := range ids {
		if x, ok := w.words[id]; ok {
			out[id] = x
		}
	}
	return out, nil
}

// KF-CVEPAGE: a device matched by its vendor's name alone (maybe) is listed by what the findings decided for it: checked with nothing
// open, it leaves the list and is counted as checked (its own lines decided the CVE); with an open finding it is a yes; with a question,
// or not checked, it stays a maybe. A device matched by its product keeps its answer, and a failed read answers by name as before.
func TestCVEPage_AVendorMatchReadsTheFindingsWord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.loadKEV()
	e.inv.matches["synology|diskstation manager"] = []MatchedAsset{
		{ID: "a-yes", Display: "NAS", How: HaveYes},
		{ID: "a-clear", Display: "Camera", How: HaveMaybe},
		{ID: "a-found", Display: "NVR", How: HaveMaybe},
		{ID: "a-asked", Display: "Doorbell", How: HaveMaybe},
		{ID: "a-unknown", Display: "Switch", How: HaveMaybe},
	}
	w := &wordInv{fakeInv: e.inv, words: map[string]Word{"a-yes": WordClear, "a-clear": WordClear, "a-found": WordFinding, "a-asked": WordQuestion}}
	e.svc.Inventory = w
	_, b := e.get("/feeds/cve/CVE-2026-10001")
	got := map[string]string{}
	for i := range at(b, "matched").([]any) {
		got[at(b, "matched", i, "id").(string)] = at(b, "matched", i, "how").(string)
	}
	want := map[string]string{"a-yes": "yes", "a-found": "yes", "a-asked": "maybe", "a-unknown": "maybe"}
	if len(got) != len(want) || got["a-yes"] != "yes" || got["a-found"] != "yes" || got["a-asked"] != "maybe" || got["a-unknown"] != "maybe" {
		t.Fatalf("matched %v, want %v", got, want)
	}
	if at(b, "not_affected") != 1.0 {
		t.Fatalf("not_affected %v, want the checked camera counted", at(b, "not_affected"))
	}
	if slices.Contains(w.asked, "a-yes") {
		t.Fatalf("asked about %v: a product match keeps its answer", w.asked)
	}
	w.err = errors.New("findings busy")
	if _, b := e.get("/feeds/cve/CVE-2026-10001"); len(at(b, "matched").([]any)) != 5 {
		t.Fatalf("a failed read must answer by name: %v", b["matched"])
	}
}
