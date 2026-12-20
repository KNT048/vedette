package findings

import (
	"testing"
)

// phoneBothWorld is phoneWorld where the identification of software can also place the phone's line: the catalogue offers
// grandstream:desk_phone (no CVE of it in the feeds) and the AI chooses it when asked. The catalogue holds no CVE of the phone's NVD
// name either (silent: the line stays silent after the first-match link), unless keep says so.
func phoneBothWorld(t *testing.T, keepPhoneCVE bool) (*env, *fakeFirst) {
	t.Helper()
	e, _, ff := phoneWorld(t)
	if !keepPhoneCVE {
		e.feeds.vulns = e.feeds.vulns[1:]
	}
	ff.products = []CatalogueName{{Vendor: "grandstream", Product: "desk_phone", CVEs: 1}}
	ff.choose = choose("grandstream:desk_phone")
	return e, ff
}

func rematchAll(t *testing.T, e *env) {
	t.Helper()
	e.svc.stamps.clear()
	if _, err := e.svc.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// One AI answer per line: once the first-match check linked a line, the identification of software reads that link and asks
// nothing about the line, on a later pass and in a run that started before the link (the two jobs start side by side).
func TestFirstOnce_AFirstMatchLinkIsTheLinesIdentification(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, true)
	stale, staleDevices := e.svc.covers.unlinked()
	if len(stale) != 1 {
		t.Fatalf("lines the identification may ask about before any answer: %+v, want the phone's", stale)
	}
	if n := runFirst(t, e); n != 1 {
		t.Fatalf("%d lines linked, want 1", n)
	}
	if _, err := e.svc.identify(t.Context(), stale, staleDevices); err != nil {
		t.Fatal(err)
	}
	if len(ff.sent) != 0 {
		t.Fatalf("an identification run that started before the link asked %v: the link is the line's answer", ff.asked())
	}
	rematchAll(t, e)
	if asks, _ := e.svc.covers.unlinked(); len(asks) != 0 {
		t.Errorf("lines left for the identification after the link: %+v, want none", asks)
	}
	runIdentify(t, e)
	if len(ff.sent) != 0 || len(ff.sentF) != 1 {
		t.Errorf("%d identification calls and %d first-match calls, want 0 and 1", len(ff.sent), len(ff.sentF))
	}
}

// The other way round: a line the identification placed is not asked by the first-match check, also by a run that started before
// the placement; the device page says what the AI chose for the silent line, once.
func TestFirstOnce_AnIdentificationIsTheFirstMatchAnswer(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, false)
	stale, staleDevices := e.svc.covers.firsts()
	if len(stale) != 1 {
		t.Fatalf("silent lines before any answer: %+v, want the phone's", stale)
	}
	if n := runIdentify(t, e); n != 1 {
		t.Fatalf("%d names placed, want 1", n)
	}
	if _, err := e.svc.firstMatch(t.Context(), stale, staleDevices); err != nil {
		t.Fatal(err)
	}
	rematchAll(t, e)
	runFirst(t, e)
	if len(ff.sentF) != 0 || len(ff.sent) != 1 {
		t.Fatalf("%d first-match calls and %d identification calls, want 0 and 1", len(ff.sentF), len(ff.sent))
	}
	got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01")
	if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != "grandstream:desk_phone" || got[0].At == nil {
		t.Errorf("the device page: %+v %v, want the one line linked to the product the identification chose", got, err)
	}
}

// While one job asks about a line, the other leaves it: the first call wins and its answer is read by the other job.
func TestFirstOnce_ALineOneJobAsksAboutNowIsLeftByTheOther(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, false)
	asks, _ := e.svc.covers.unlinked()
	if len(asks) != 1 {
		t.Fatalf("unlinked %+v", asks)
	}
	key := asks[0].key
	if got := e.svc.aiLines.take(AskKindFirstMatch, []nameKey{key}); !got[0] {
		t.Fatal("a free name was not taken")
	}
	runIdentify(t, e)
	if len(ff.sent) != 0 {
		t.Errorf("the identification asked %v about a line the first-match check asks about now", ff.asked())
	}
	e.svc.aiLines.leave(AskKindFirstMatch, []nameKey{key})
	if got := e.svc.aiLines.take(AskKindSoftware, []nameKey{key}); !got[0] {
		t.Fatal("a name left was not taken")
	}
	runFirst(t, e)
	if len(ff.sentF) != 0 {
		t.Errorf("the first-match check asked about a line the identification asks about now")
	}
	e.svc.aiLines.leave(AskKindSoftware, []nameKey{key})
	runIdentify(t, e)
	runFirst(t, e)
	if len(ff.sent)+len(ff.sentF) != 1 {
		t.Errorf("%d identification and %d first-match calls once both are free, want one call in all", len(ff.sent), len(ff.sentF))
	}
}

// The device page keeps saying what the AI linked after later passes, and a new release line of the linked product is exactly one
// more call: a first-match question for the new version, none by the identification.
func TestFirstOnce_TheLinkStaysOnThePageAndANewVersionIsOneCall(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, false)
	runFirst(t, e)
	for range 2 {
		rematchAll(t, e)
		runIdentify(t, e)
		runFirst(t, e)
	}
	got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01")
	if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != "grandstream:gxp1610_firmware" {
		t.Fatalf("the device page after two more passes: %+v %v, want the link the first-match check made", got, err)
	}
	if len(ff.sent) != 0 || len(ff.sentF) != 1 {
		t.Fatalf("%d identification and %d first-match calls, want 0 and 1", len(ff.sent), len(ff.sentF))
	}
	a := e.inv.match["phone-02"]
	a.Software[0].Version = "1.0.5.10"
	e.inv.match["phone-02"] = a
	for range 2 {
		rematchAll(t, e)
		runIdentify(t, e)
		runFirst(t, e)
	}
	if items := ff.items(); len(ff.sent) != 0 || len(items) != 2 || items[1].Version != "1.0.5.10" {
		t.Errorf("after the new version: %d identification calls, first-match items %+v, want 0 and one more for 1.0.5.10", len(ff.sent), items)
	}
}
