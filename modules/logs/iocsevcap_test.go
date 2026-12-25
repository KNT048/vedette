package logs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/events"
)

// listFlood lists n addresses of one confidence under 46.group and returns their lines.
func listFlood(ff *fakeFeeds, group, n int, l Listing) []string {
	var texts []string
	for i := range n {
		d := fmt.Sprintf("46.%d.%d.%d", group, i/200+1, i%200+1)
		ff.listed["ip:"+d] = l
		texts = append(texts, traffic(lanDevice, d))
	}
	return texts
}

var (
	weakListing = Listing{Feeds: []string{"f"}, Confidence: 0.3} // medium
	c2Listing   = Listing{Feeds: []string{"Feodo"}, Confidence: 0.95, C2: true}
)

const c2IP = "47.1.2.3"

func announced(p *iocPubs, dest string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.bad {
		if b.Dest == dest {
			return true
		}
	}
	return false
}

// A batch with more new hits than it may store keeps the most severe, wherever they stand in it.
func TestIOCBatchCapKeepsTheMostSevere(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	ff.listed["ip:"+c2IP] = c2Listing
	e.feedAll(src, append(listFlood(ff, 1, 60, weakListing), traffic(lanDevice, c2IP)))
	if n := hitCount(t, e); n != MaxIocHitsPerBatch {
		t.Fatalf("%d rows", n)
	}
	if !announced(p, c2IP) || p.bad[0].Dest != c2IP {
		t.Fatalf("the command-and-control hit is not the first one announced: %v", p.bad[0].Dest)
	}
}

// A critical hit has an hourly budget of its own.
func TestIOCCriticalHitIsAnnouncedAfterTheBudgetRanOut(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	for k := 1; k <= 3; k++ {
		e.feedAll(src, listFlood(ff, k, MaxIocHitsPerBatch, weakListing))
	}
	if h, _ := p.counts(); h != IocEventsPerHour {
		t.Fatalf("%d events", h)
	}
	ff.listed["ip:"+c2IP] = c2Listing
	e.feedAll(src, []string{traffic(lanDevice, c2IP)})
	if !announced(p, c2IP) {
		t.Fatal("the command-and-control hit was not announced")
	}
	// and it is bounded too
	e.feedAll(src, listFlood(ff, 7, MaxIocHitsPerBatch, c2Listing))
	e.feedAll(src, listFlood(ff, 8, MaxIocHitsPerBatch, c2Listing))
	e.feedAll(src, listFlood(ff, 9, MaxIocHitsPerBatch, c2Listing))
	if h, _ := p.counts(); h != 2*IocEventsPerHour {
		t.Fatalf("%d events in an hour", h)
	}
}

type refusingPubs struct {
	*iocPubs
	down *bool
}

func (r refusingPubs) Relay(ctx context.Context, evs ...events.Event) error {
	if *r.down {
		return errors.New("the main database is busy")
	}
	return r.iocPubs.Relay(ctx, evs...)
}

// An outage longer than the bound on waiting announcements loses the least severe ones.
func TestIOCWaitingAnnouncementsKeepTheCriticalOne(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	down := true
	e.svc.cfg.Events = refusingPubs{p, &down}
	ff.listed["ip:"+c2IP] = c2Listing
	e.feedAll(src, []string{traffic(lanDevice, c2IP)})
	for h := range maxRelayKept/IocEventsPerHour + 2 { // the oldest announcements are far past the bound
		e.advance(3600e9)
		for k := range 2 {
			e.feedAll(src, listFlood(ff, 10*h+k+1, MaxIocHitsPerBatch, weakListing))
		}
	}
	down = false
	e.svc.relayKept(t.Context())
	if !announced(p, c2IP) {
		t.Fatal("the critical announcement was dropped")
	}
	if _, b := p.counts(); b > maxRelayKept {
		t.Fatalf("%d announcements kept, the bound is %d", b, maxRelayKept)
	}
}

// Lookups that stop answering keep what was found before.
func TestIOCLookupFailureKeepsWhatWasFound(t *testing.T) {
	t.Parallel()
	e, ff, p := mirrorEnv(t)
	n := 0
	ff.hook = func(context.Context) {
		if n++; n == 1 { // the answer of this lookup was read already: the next one fails
			ff.setErr(errors.New("feed store: abandoned"))
		}
	}
	items := []MirrorItem{mi("sni", pc1, "bad.example.com"), {Kind: "flow", At: e.svc.now(), Src: netip.MustParseAddr(pc2), Dest: badIP}}
	items[0].At = items[1].At.Add(-1e9)
	if err := e.svc.MatchMirror(t.Context(), items); !errors.Is(err, ErrMirrorIncomplete) {
		t.Fatalf("err %v", err)
	}
	if hitCount(t, e) != 1 || len(p.bad) != 1 {
		t.Fatalf("%d hits, %d events", hitCount(t, e), len(p.bad))
	}
}
