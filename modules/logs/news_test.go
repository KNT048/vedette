package logs

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func (e *env) news() ([]News, int) {
	e.t.Helper()
	items, waiting, err := e.svc.News(e.t.Context(), 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return items, waiting
}

func (e *env) detectNews() {
	e.t.Helper()
	if err := e.svc.detect(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func newsKinds(items []News) []string {
	var out []string
	for _, n := range items {
		out = append(out, n.Kind)
	}
	return out
}

func TestAKindOfMessageNeverSeenIsNewsOnceWithItsLine(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("fortigate", "192.168.10.1")
	e.detectNews()
	if _, n := e.news(); n != 0 {
		t.Fatalf("%d before anything is new", n)
	}
	e.feed(src, realNew, 3)
	e.detectNews()
	e.advance(5 * time.Minute)
	e.detectNews()
	items, waiting := e.news()
	if waiting != 1 || len(items) != 1 || items[0].Kind != NewsKind || items[0].Count != 3 || items[0].SourceID != src.ID || items[0].Source != "SRC-fortigate" {
		t.Fatalf("news %+v, %d waiting", items, waiting)
	}
	n := items[0]
	if n.Line.Ref == "" || !strings.Contains(n.Line.Text, "Edit system.admin") || !strings.Contains(n.Text, "never seen before") {
		t.Errorf("line %+v text %q", n.Line, n.Text)
	}
	if err := e.svc.NewsRead(t.Context(), []int64{n.ID}, "run-1"); err != nil {
		t.Fatal(err)
	}
	e.detectNews()
	if _, w := e.news(); w != 0 {
		t.Errorf("%d waiting after it was read", w)
	}
	// Grown five times, it is news again.
	e.advance(10 * time.Minute)
	e.feed(src, realNew, 12)
	e.detectNews()
	if items, _ := e.news(); len(items) != 1 || items[0].ID != n.ID || items[0].Count != 15 {
		t.Errorf("grown: %+v", items)
	}
}

func TestRefusedSignInsAndSkippedLinesAreNoNews(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("fortigate", "192.168.10.1")
	e.feed(src, fortiSignin("anna", outsider, false), 30)
	e.feed(src, fortiUpload("10.0.0.5", "1.1.1.1"), 1) // traffic: read, and nothing happens
	e.detectNews()
	if items, _ := e.news(); len(items) != 0 {
		t.Errorf("news %v: %+v", newsKinds(items), items)
	}
}

func TestTheSampleOfNewsIsMasked(t *testing.T) {
	e := newEnv(t)
	src := e.warmSource("syslog-generic", "192.168.10.9")
	e.feed(src, "app: stored secret_value=Zq7Lmp4Xv for job", 1)
	e.detectNews()
	items, _ := e.news()
	if len(items) != 1 || strings.Contains(items[0].Line.Text, "Zq7Lmp4Xv") {
		t.Fatalf("news %+v", items)
	}
}

// learnedSource is a source read for two days: what it does from now on can be new.
func learnedSource(t *testing.T) (*env, Source) {
	t.Helper()
	e := newEnv(t)
	src := e.add("FW-HQ", "192.168.10.1")
	e.ingest(src, fortiSignin("boot", "192.168.10.200", true))
	e.storyStep()
	e.advance(48 * time.Hour)
	e.drainNews(t)
	return e, src
}

func (e *env) drainNews(t *testing.T) {
	t.Helper()
	items, _ := e.news()
	var ids []int64
	for _, n := range items {
		ids = append(ids, n.ID)
	}
	if err := e.svc.NewsRead(t.Context(), ids, "drain"); err != nil {
		t.Fatal(err)
	}
}

func (e *env) stepAfter(src Source, texts ...string) []News {
	e.t.Helper()
	e.ingest(src, texts...)
	e.storyStep()
	items, _ := e.news()
	return items
}

func TestASignInByANewPairIsNewsOnce(t *testing.T) {
	e, src := learnedSource(t)
	got := e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true))
	if len(got) != 1 || got[0].Kind != NewsSignin || got[0].Who.Accounts[0] != "carol" || got[0].Who.Addresses[0] != netip.MustParseAddr("10.0.0.7") {
		t.Fatalf("news %+v", got)
	}
	if got[0].Line.Ref == "" || !strings.Contains(got[0].Text, "carol") {
		t.Errorf("line %+v text %q", got[0].Line, got[0].Text)
	}
	e.drainNews(t)
	e.advance(time.Hour)
	if got := e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true)); len(got) != 0 {
		t.Errorf("again: %+v", got)
	}
	// An account that has not signed in for two weeks comes back.
	e.advance(15 * 24 * time.Hour)
	if got := e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true)); len(got) != 1 || got[0].Kind != NewsBack {
		t.Errorf("after two weeks: %+v", got)
	}
}

// fortiSetting is a plain change of settings: nothing by itself.
func fortiSetting(user, ip, object string) string {
	return fortiHead("0100044546") + fmt.Sprintf(`logdesc="Attribute configured" user=%q ui="GUI(%s)" action="Edit" cfgtid=1 cfgpath="firewall.address" cfgobj=%q cfgattr="comment[x]" msg="Edit firewall.address %s"`,
		user, ip, object, object)
}

func TestAFirstChangeByAPairIsNews(t *testing.T) {
	e, src := learnedSource(t)
	got := e.stepAfter(src, fortiSetting("dave", "10.0.0.8", "x"))
	if len(got) != 1 || got[0].Kind != NewsChange {
		t.Fatalf("news %+v", got)
	}
	e.drainNews(t)
	e.advance(2 * time.Hour)
	if got := e.stepAfter(src, fortiSetting("dave", "10.0.0.8", "y")); len(got) != 0 {
		t.Errorf("again: %+v", got)
	}
}

func TestWhatIsInAHighStoryIsNoNews(t *testing.T) {
	e, src := learnedSource(t)
	got := e.stepAfter(src, breakIn(outsider)...)
	for _, n := range got {
		if len(n.Who.Addresses) > 0 && n.Who.Addresses[0].String() == outsider {
			t.Errorf("news about a break-in the rules tell: %+v", n)
		}
	}
}

func TestASourceInItsFirstDayMakesNoNews(t *testing.T) {
	e := newEnv(t)
	src := e.add("FW-HQ", "192.168.10.1")
	if got := e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true), fortiNewAdmin("carol", "10.0.0.7", "z")); len(got) != 0 {
		t.Errorf("news %+v", got)
	}
}

func TestAFloodOfNewPairsIsBoundedAndKeepsWhatWaited(t *testing.T) {
	e, src := learnedSource(t)
	first := e.stepAfter(src, fortiSignin("early", "10.0.0.1", true))
	if len(first) != 1 {
		t.Fatalf("news %+v", first)
	}
	var lines []string
	for i := range 400 {
		lines = append(lines, fortiSignin(fmt.Sprintf("user%d", i), fmt.Sprintf("10.1.%d.%d", i/200, i%200+1), true))
	}
	e.ingest(src, lines...)
	e.storyStep()
	items, waiting := e.news()
	if waiting != maxWaitingSource+1 || items[0].ID != first[0].ID { // and the count of what is not listed
		t.Errorf("%d waiting, first %+v", waiting, items[0])
	}
	if total := count(t, e.vol, `SELECT count(*) FROM logs_news`); total > maxNewsRows {
		t.Errorf("%d rows", total)
	}
}

func TestNewsOfARefusedOnlyNameDoesNotShowIt(t *testing.T) {
	e, src := learnedSource(t)
	lines := []string{fortiSignin("Winter2026pw", "10.0.0.9", false), fortiSignin("Winter2026pw", "10.0.0.9", false), fortiSignin("erin", "10.0.0.9", true)}
	for _, n := range e.stepAfter(src, lines...) {
		if strings.Contains(n.Text+n.Line.Text+strings.Join(n.Who.Accounts, " "), "Winter2026pw") {
			t.Errorf("a name that was only refused: %+v", n)
		}
	}
}

func TestNewsOldAndOfDeletedSourcesIsPurged(t *testing.T) {
	e, src := learnedSource(t)
	if got := e.stepAfter(src, fortiSignin("carol", "10.0.0.7", true)); len(got) != 1 {
		t.Fatalf("news %+v", got)
	}
	e.advance(31 * 24 * time.Hour)
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.vol, `SELECT count(*) FROM logs_news`); n != 0 {
		t.Errorf("%d rows", n)
	}
}
