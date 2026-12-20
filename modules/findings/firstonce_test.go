package findings

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// phoneBothWorld is phoneWorld where the identification of software can also place the phone's line: the catalogue offers product
// (vendor:product; no CVE of it in the feeds) and the AI chooses it when asked. The catalogue holds no CVE of the phone's NVD name either
// (the line stays silent after the first-match link), unless keepPhoneCVE says so.
func phoneBothWorld(t *testing.T, keepPhoneCVE bool, product string) (*env, *fakeFirst) {
	t.Helper()
	e, _, ff := phoneWorld(t)
	if !keepPhoneCVE {
		e.feeds.vulns = e.feeds.vulns[1:]
	}
	v, p, _ := strings.Cut(product, ":")
	ff.products = []CatalogueName{{Vendor: v, Product: p, CVEs: 1}}
	ff.choose = choose(product)
	return e, ff
}

const deskPhone = "grandstream:desk_phone" // a catalogue product NVD's CPE dictionary does not have

// productOf is the product line i of device id is matched under (the match's own read of the AI's answers).
func productOf(t *testing.T, e *env, id string, i int) *AIProduct {
	t.Helper()
	a := e.inv.match[id]
	if err := e.svc.withAIProducts(t.Context(), &a); err != nil {
		t.Fatal(err)
	}
	return a.Software[i].AIProduct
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
	e, ff := phoneBothWorld(t, true, deskPhone)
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
	e, ff := phoneBothWorld(t, false, "grandstream:gac2500_firmware")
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
	if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != "grandstream:gac2500_firmware" || got[0].At == nil {
		t.Errorf("the device page: %+v %v, want the one line linked to the product the identification chose", got, err)
	}
}

// While one job asks about a line, the other leaves it: the first call wins and its answer is read by the other job.
func TestFirstOnce_ALineOneJobAsksAboutNowIsLeftByTheOther(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, false, deskPhone)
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
	e, ff := phoneBothWorld(t, false, deskPhone)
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

// The reported case on another path: a line of the same name the first-match check is not for (an agent's program list) still gets
// its identification, but that later answer never takes the link away from the line the first-match check linked: the older answer
// is the line's. The device page names the product the match uses, and a new version of the linked line is one first-match call.
func TestFirstOnce_ALaterIdentificationOfTheSameNameKeepsTheLink(t *testing.T) {
	t.Parallel()
	e, ff := phoneBothWorld(t, false, deskPhone)
	e.inv.assets["pc-01"] = AssetView{ID: "pc-01", Name: "pc-01", Hostname: ptr("pc-01"), IP: "192.0.2.30", Kind: "workstation", Approved: true}
	e.inv.match["pc-01"] = Asset{ID: "pc-01", Name: "pc-01", OS: "Microsoft Windows 11 Pro 10.0.26100.4061", Software: []Software{{ID: "sw-pc-01",
		Display: "Grandstream Desk Phone Firmware", Vendor: "Grandstream", Product: "Desk Phone Firmware", Version: "2.1.0", Source: "agent"}}}
	rematchAll(t, e)
	if n := runFirst(t, e); n != 1 {
		t.Fatalf("%d lines linked, want 1", n)
	}
	e.advance(time.Hour)
	rematchAll(t, e)
	if asks, _ := e.svc.covers.unlinked(); len(asks) != 1 {
		t.Fatalf("lines left for the identification: %+v, want the agent's line of the name", asks)
	}
	if n := runIdentify(t, e); n != 1 || len(ff.sent) != 1 {
		t.Fatalf("%d names placed in %d calls, want the agent's line placed in 1", n, len(ff.sent))
	}
	rematchAll(t, e)
	if p := productOf(t, e, "phone-01", 0); p == nil || !p.Linked || p.Product != "gxp1610_firmware" {
		t.Errorf("the linked phone is matched under %+v, want its link", p)
	}
	if p := productOf(t, e, "pc-01", 0); p == nil || p.Linked || p.Product != "desk_phone" {
		t.Errorf("the agent's line is matched under %+v, want the identification's product", p)
	}
	got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01")
	if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != "grandstream:gxp1610_firmware" {
		t.Errorf("the device page: %+v %v, want the link the match uses", got, err)
	}
	a := e.inv.match["phone-02"]
	a.Software[0].Version = "1.0.5.10"
	e.inv.match["phone-02"] = a
	rematchAll(t, e)
	runIdentify(t, e)
	runFirst(t, e)
	if items := ff.items(); len(ff.sent) != 1 || len(items) != 2 || items[1].Version != "1.0.5.10" {
		t.Errorf("after the new version: %d identification calls, first-match items %+v, want still 1 and one more for 1.0.5.10", len(ff.sent), items)
	}
}

// A box that stored both answers for a line (before one job read the other's) uses the older one, at the next match and with no
// migration: the match and the device page agree on it.
func TestFirstOnce_ABoxWithBothAnswersKeepsTheOlder(t *testing.T) {
	t.Parallel()
	for _, linkFirst := range []bool{true, false} {
		e, _ := phoneBothWorld(t, false, deskPhone)
		sw := e.inv.match["phone-01"].Software[0]
		pub, name, _ := IdentityKey(sw)
		linkAt, idAt := e.svc.now(), e.svc.now().Add(time.Hour)
		if !linkFirst {
			linkAt, idAt = idAt, linkAt
		}
		if err := e.svc.storeFirst(t.Context(), []firstRow{{key: firstKey{product: productKey(sw), line: "1.0.4.152"}, outcome: FirstLinked,
			vendor: "grandstream", name: "gxp1610_firmware", at: linkAt}}); err != nil {
			t.Fatal(err)
		}
		if err := e.svc.storeIdentities(t.Context(), []identityRow{{Publisher: pub, Name: name, Kind: "ai", Choice: ChoiceProduct, Fit: MatchExact,
			Vendor: "grandstream", Product: "gac2500_firmware", By: SystemUser, At: idAt}}); err != nil {
			t.Fatal(err)
		}
		rematchAll(t, e)
		want := "grandstream:gxp1610_firmware"
		if !linkFirst {
			want = "grandstream:gac2500_firmware"
		}
		if p := productOf(t, e, "phone-01", 0); p == nil || p.Vendor+":"+p.Product != want || p.Linked != linkFirst {
			t.Errorf("link first %v: matched under %+v, want %s", linkFirst, p, want)
		}
		got, err := e.svc.FirstMatchChecks(t.Context(), "phone-01")
		if err != nil || len(got) != 1 || got[0].State != FirstLinked || got[0].Name == nil || *got[0].Name != want {
			t.Errorf("link first %v: the device page %+v %v, want %s", linkFirst, got, err, want)
		}
	}
}

// The page names a product the identification chose only by NVD's CPE dictionary's name: a CVE record's product key, or a name the
// dictionary does not have, is not said to be NVD's (nothing is said of the line).
func TestFirstOnce_APlacedNameNVDDoesNotHaveIsNotCalledNVDs(t *testing.T) {
	t.Parallel()
	k := nameKey{"grandstream", "desk phone"}
	for _, c := range []struct {
		row  identityRow
		want string
	}{
		{identityRow{Choice: ChoiceProduct, Vendor: "grandstream", Product: "gac2500_firmware"}, "grandstream:gac2500_firmware"},
		{identityRow{Choice: ChoiceProduct, Vendor: "grandstream", Product: "gac2500_firmware", Record: true}, ""},
		{identityRow{Choice: ChoiceProduct, Vendor: "grandstream", Product: "desk_phone"}, ""},
		{identityRow{Choice: ChoiceNone}, ""},
	} {
		ids := &identities{ai: map[nameKey]identityRow{k: c.row}}
		if n, _, ok := placedName(ids, k); n != c.want || ok != (c.want != "") {
			t.Errorf("%+v: named %q (%v), want %q", c.row, n, ok, c.want)
		}
	}
}

// holdFirst is fakeFirst whose next PrivateNames call (read by both jobs after they chose what to ask, before their first call) waits
// until the test lets it go: a job chose its lines, then the other job answers.
type holdFirst struct {
	*fakeFirst
	mu      sync.Mutex
	hold    chan struct{} // the call to hold, nil once taken
	release chan struct{} // closed by the test: the held call goes on
	in      chan struct{} // closed once the held call waits
}

func holdNext(e *env, ff *fakeFirst) *holdFirst {
	h := &holdFirst{fakeFirst: ff, release: make(chan struct{}), in: make(chan struct{})}
	h.hold = h.release
	e.svc.SetIdentifier(h)
	return h
}

func (h *holdFirst) PrivateNames(ctx context.Context) ([]string, error) {
	h.mu.Lock()
	hold := h.hold
	h.hold = nil
	h.mu.Unlock()
	if hold != nil {
		close(h.in)
		<-hold
	}
	return h.fakeFirst.PrivateNames(ctx)
}

// The two jobs at the same moment: a job that chose a line before the other job answered for it reads that answer once it takes the
// line's name, and asks nothing.
func TestFirstOnce_AJobThatChoseALineBeforeTheOtherAnsweredAsksNothing(t *testing.T) {
	t.Parallel()
	t.Run("identification after a link", func(t *testing.T) {
		t.Parallel()
		e, ff := phoneBothWorld(t, false, deskPhone)
		asks, devices := e.svc.covers.unlinked()
		h := holdNext(e, ff)
		done := make(chan error)
		go func() { _, err := e.svc.identify(t.Context(), asks, devices); done <- err }()
		<-h.in
		if n := runFirst(t, e); n != 1 {
			t.Fatalf("%d lines linked, want 1", n)
		}
		close(h.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(ff.sent) != 0 {
			t.Errorf("the identification asked %v after the first-match check linked the line", ff.asked())
		}
	})
	t.Run("first match after an identification", func(t *testing.T) {
		t.Parallel()
		e, ff := phoneBothWorld(t, false, deskPhone)
		asks, devices := e.svc.covers.firsts()
		h := holdNext(e, ff)
		done := make(chan error)
		go func() { _, err := e.svc.firstMatch(t.Context(), asks, devices); done <- err }()
		<-h.in
		if n := runIdentify(t, e); n != 1 {
			t.Fatalf("%d names placed, want 1", n)
		}
		close(h.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(ff.sentF) != 0 {
			t.Errorf("the first-match check asked %+v after the identification placed the line", ff.items())
		}
	})
}
