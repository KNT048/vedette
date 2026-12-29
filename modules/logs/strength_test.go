package logs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// What the box says about a device and a listed destination is the strongest thing it saw: a name looked up is less than an attempt
// the firewall blocked, and that is less than a connection that went through.

const (
	listedName = "bad.example.com"
	pc1        = "192.168.10.21"
	pc2        = "192.168.10.22"
	dc         = "192.168.10.10"
)

func (e *env) mirror(items ...MirrorItem) {
	e.t.Helper()
	for i := range items {
		items[i].At = e.svc.now()
	}
	if err := e.svc.MatchMirror(e.t.Context(), items); err != nil {
		e.t.Fatal(err)
	}
}

// webLine is a web filter line of a firewall: a request to the host went through.
func webLine(local, host string) string {
	return fmt.Sprintf(`date=2026-11-09 time=10:21:00 logid="0317013312" type="utm" subtype="webfilter" srcip=%s dstip=104.21.5.5 hostname="%s" action="passthrough"`, local, host)
}

func hitRow(t *testing.T, e *env, src string) (id, via string, blocked bool) {
	t.Helper()
	if n := count(t, e.vol, `SELECT count(*) FROM logs_ioc_hits WHERE src_ip = ?`, src); n != 1 {
		t.Fatalf("%d rows of %s, want one for the pair", n, src)
	}
	if err := e.vol.Reader().QueryRowContext(t.Context(), `SELECT id, seen_via, blocked FROM logs_ioc_hits WHERE src_ip = ?`, src).Scan(&id, &via, &blocked); err != nil {
		t.Fatal(err)
	}
	return id, via, blocked
}

func TestIOCOneBatchGivesTheStrongestSighting(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("dns", pc1, listedName), mi("sni", pc1, listedName))
	if h, b := p.counts(); h != 1 || b != 1 {
		t.Fatalf("%d %d events", h, b)
	}
	if _, via, _ := hitRow(t, e, pc1); via != "span_sni" {
		t.Errorf("seen_via %s", via)
	}
	if b := p.bad[0]; b.Supersedes || !strings.Contains(b.Title, "connected to") || strings.Contains(b.Title, "looked up") {
		t.Errorf("event %+v", b)
	}
}

func TestIOCAConnectionAfterALookupReplacesIt(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("dns", pc1, listedName))
	id, _, _ := hitRow(t, e, pc1)
	if b := p.bad[0]; b.Supersedes || !strings.Contains(b.Title, "looked up") {
		t.Fatalf("the lookup: %+v", b)
	}
	e.advance(time.Minute)
	e.mirror(mi("sni", pc1, listedName))
	got, via, _ := hitRow(t, e, pc1)
	if got != id || via != "span_sni" {
		t.Errorf("row %s via %s, want the same row %s seen in TLS", got, via, id)
	}
	if len(p.bad) != 2 || len(p.hits) != 2 || p.hits[1].ID != id {
		t.Fatalf("events %+v", p.bad)
	}
	if b := p.bad[1]; !b.Supersedes || !strings.Contains(b.Title, "connected to") {
		t.Errorf("the connection: %+v", b)
	}
	// and the other way round says nothing new
	e.advance(time.Minute)
	e.mirror(mi("dns", pc1, listedName), mi("sni", pc1, listedName))
	if len(p.bad) != 2 {
		t.Errorf("%d events after repeats", len(p.bad))
	}
}

func TestIOCALookupAfterAConnectionIsARepeat(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("sni", pc1, listedName))
	e.advance(time.Minute)
	e.mirror(mi("dns", pc1, listedName))
	if len(p.bad) != 1 || p.bad[0].Supersedes {
		t.Fatalf("events %+v", p.bad)
	}
	if _, via, _ := hitRow(t, e, pc1); via != "span_sni" {
		t.Errorf("seen_via %s", via)
	}
}

func TestIOCAConnectionOfAnotherDeviceSupersedesOnlyWeakerSightings(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	ff.listed["domain:"+listedName] = Listing{Feeds: []string{"URLhaus"}, Confidence: 0.9}
	pass := func(ip string) { e.feedAll(src, []string{webLine(ip, listedName)}) }
	block := func(ip string) {
		e.feedAll(src, []string{strings.Replace(webLine(ip, listedName), `action="passthrough"`, `action="blocked"`, 1)})
	}
	pass(pc1)
	e.advance(time.Minute)
	e.mirror(mi("dns", pc2, listedName))
	e.advance(time.Minute)
	block(pc2)
	e.advance(time.Minute)
	pass(dc) // a second device connects: the incident already says a connection
	var got []bool
	for _, b := range p.bad {
		got = append(got, b.Supersedes)
	}
	if fmt.Sprint(got) != "[false false false false]" {
		t.Fatalf("supersedes %v", got)
	}
}

func TestIOCAConnectionAfterAnotherDevicesLookupSupersedes(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("dns", dc, listedName))
	e.advance(time.Minute)
	e.mirror(mi("sni", pc1, listedName))
	if len(p.bad) != 2 || !p.bad[1].Supersedes {
		t.Fatalf("events %+v", p.bad)
	}
	e.advance(25 * time.Hour) // nothing newer than the dedupe time is left to supersede
	e.mirror(mi("sni", pc2, listedName))
	if len(p.bad) != 3 || p.bad[2].Supersedes {
		t.Errorf("a day later: %+v", p.bad[2:])
	}
}

func TestIOCABlockedAttemptThenAConnection(t *testing.T) {
	t.Parallel()
	e, src, _, p := iocEnv(t)
	blocked := strings.Replace(traffic(lanDevice, badIP), `action="accept"`, `action="deny"`, 1)
	e.feedAll(src, []string{blocked})
	id, _, _ := hitRow(t, e, lanDevice)
	e.advance(time.Minute)
	e.feedAll(src, []string{traffic(lanDevice, badIP)})
	got, _, isBlocked := hitRow(t, e, lanDevice)
	if got != id || isBlocked {
		t.Errorf("row %s blocked %v", got, isBlocked)
	}
	if len(p.bad) != 2 || !p.bad[0].Blocked || p.bad[1].Blocked || p.bad[0].Supersedes {
		t.Fatalf("events %+v", p.bad)
	}
	e.advance(time.Minute)
	e.feedAll(src, []string{blocked, traffic(lanDevice, badIP)})
	if len(p.bad) != 2 {
		t.Errorf("repeats announced: %d", len(p.bad))
	}
}

// One batch with a blocked and a passed line of a pair is one hit, worded and dated by the line that went through.
func TestIOCOneBatchOfLinesSaysTheConnection(t *testing.T) {
	t.Parallel()
	e, src, _, p := iocEnv(t)
	passedAt := e.svc.now()
	in := []Line{
		{SourceID: src.ID, At: passedAt.Add(-time.Minute), Text: strings.Replace(traffic(lanDevice, badIP), `action="accept"`, `action="deny"`, 1)},
		{SourceID: src.ID, At: passedAt, Text: traffic(lanDevice, badIP)},
	}
	if _, err := e.svc.Ingest(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	if len(p.hits) != 1 || p.hits[0].Blocked || !p.hits[0].TS.Equal(passedAt.Truncate(time.Millisecond)) {
		t.Fatalf("hits %+v", p.hits)
	}
}

// A listing that became surer raises what is said, and never turns a connection back into a lookup.
func TestIOCASurerLookupKeepsTheConnection(t *testing.T) {
	t.Parallel()
	e, ff, p := mirrorEnv(t)
	ff.listed["domain:"+listedName] = Listing{Feeds: []string{"a"}, Confidence: 0.3}
	e.mirror(mi("sni", pc1, listedName))
	id, _, _ := hitRow(t, e, pc1)
	ff.listed["domain:"+listedName] = Listing{Feeds: []string{"a", "b"}, Confidence: 0.9, C2: true}
	e.advance(time.Minute)
	e.mirror(mi("dns", pc1, listedName))
	got, via, _ := hitRow(t, e, pc1)
	if got != id || via != "span_sni" || count(t, e.vol, `SELECT count(*) FROM logs_ioc_hits WHERE confidence = 0.9`) != 1 {
		t.Fatalf("row %s via %s", got, via)
	}
	if len(p.bad) != 2 || p.bad[1].Severity != "critical" || !strings.Contains(p.bad[1].Title, "connected to") || p.bad[1].Supersedes {
		t.Errorf("events %+v", p.bad)
	}
}

// The sightings of one batch are one hit even when the weaker one is the surer one.
func TestIOCOneBatchFoldsASurerWeakerSighting(t *testing.T) {
	t.Parallel()
	e, ff, p := mirrorEnv(t)
	ff.listed["domain:tracker.example.com"] = Listing{Feeds: []string{"exact"}, Confidence: 0.9, SubFeeds: []string{"sub"}, SubConfidence: 0.6}
	e.mirror(mi("sni", pc1, "a.tracker.example.com"), mi("dns", pc1, "tracker.example.com"))
	if _, via, _ := hitRow(t, e, pc1); via != "span_sni" {
		t.Errorf("seen_via %s", via)
	}
	if len(p.bad) != 1 || p.hits[0].Confidence != 0.9 || p.hits[0].Dest != "a.tracker.example.com" {
		t.Fatalf("events %+v", p.hits)
	}
}

func TestIOCAFloodOfSubdomainsStaysOneHit(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	for n := range 3 {
		var items []MirrorItem
		for i := range 100 {
			items = append(items, mi("dns", pc1, fmt.Sprintf("x%d-%d.tracker.example.com", n, i)))
		}
		e.mirror(items...)
		e.advance(time.Hour)
	}
	hitRow(t, e, pc1)
	if len(p.bad) != 1 {
		t.Errorf("%d events", len(p.bad))
	}
}

// A write that fails leaves nothing behind, and the batch that comes again says what it would have said.
func TestIOCAFailedWriteAndRetrySaysTheSame(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("dns", pc1, listedName))
	e.advance(time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	item := mi("sni", pc1, listedName)
	item.At = e.svc.now()
	if err := e.svc.MatchMirror(ctx, []MirrorItem{item}); err == nil || errors.Is(err, ErrMirrorIncomplete) {
		t.Fatalf("a cancelled write: %v", err)
	}
	e.mirror(item)
	if len(p.bad) != 2 || !p.bad[1].Supersedes {
		t.Fatalf("events %+v", p.bad)
	}
}

// A DNS line of a firewall says what a DNS query on the mirror port says: the name was asked for. The connection that follows is news,
// takes over the row and its words, and each has its own sentence among what happened.
func TestIOCADNSLineOfAFirewallIsALookup(t *testing.T) {
	t.Parallel()
	e, src, ff, p := iocEnv(t)
	ff.listed["domain:"+listedName] = Listing{Feeds: []string{"URLhaus"}, Confidence: 0.9}
	e.feedAll(src, []string{dnsLine(pc1, listedName)})
	if len(p.bad) != 1 || !p.hits[0].LookedUp || !p.bad[0].LookedUp || p.hits[0].Blocked {
		t.Fatalf("the lookup: %+v %+v", p.hits, p.bad)
	}
	if b := p.bad[0]; !strings.Contains(b.Title, " looked up "+listedName) || !strings.Contains(b.What, "Seen in the log of FW-HQ: a DNS query for the name. A lookup alone is no connection.") ||
		strings.Contains(b.Title+b.What, "connected to") || !strings.Contains(b.Action, "A web page or a security tool can cause a lookup alone") {
		t.Errorf("the words of a lookup: %q / %q / %q", b.Title, b.What, b.Action)
	}
	pairs := func(want string) {
		t.Helper()
		l, err := e.svc.IocPairs(t.Context(), IocPairQuery{Window: "24h", Q: "no such device"}) // the counts are of the range, not of the search
		if got := fmt.Sprint(l.Connections, l.Attempts, l.Lookups); err != nil || len(l.Items) != 0 || got != want {
			t.Errorf("connections, attempts, lookups = %s %v, want %s", got, err, want)
		}
	}
	if d := e.digest(); len(d.BadConnections) != 1 || !d.BadConnections[0].LookedUp {
		t.Errorf("digest %+v", d.BadConnections)
	}
	pairs("0 0 1")
	e.advance(time.Minute)
	e.feedAll(src, []string{webLine(pc1, listedName)})
	if len(p.bad) != 2 || p.bad[1].LookedUp || !p.bad[1].Supersedes || !strings.Contains(p.bad[1].Title, "connected to "+listedName) || p.hits[1].ID != p.hits[0].ID {
		t.Fatalf("the connection: %+v", p.bad)
	}
	pairs("1 0 0")
	a, err := e.svc.Activity(t.Context(), ActivityQuery{Window: "24h"})
	if err != nil || len(a.Items) != 2 || !strings.Contains(a.Items[1].Text, pc1+" looked up "+listedName+", listed by URLhaus") || !strings.Contains(a.Items[0].Text, pc1+" connected to "+listedName) {
		t.Errorf("what happened: %+v %v", a.Items, err)
	}
	// a query the firewall refused is an attempt, never a lookup
	e.feedAll(src, []string{strings.Replace(dnsLine(pc2, listedName), `action="pass"`, `action="block"`, 1)})
	if b := p.bad[len(p.bad)-1]; !b.Blocked || b.LookedUp || !strings.Contains(b.Title, pc2+" tried to reach") {
		t.Errorf("a refused query: %+v", b)
	}
	pairs("1 1 0")
}

// The DNS server a query went to was connected to, whatever the name.
func TestIOCAQueryToAListedServerIsAConnectionToIt(t *testing.T) {
	t.Parallel()
	e, src, _, p := iocEnv(t)
	e.feedAll(src, []string{strings.Replace(dnsLine(pc1, "www.example.com"), "dstip=192.168.10.1", "dstip="+badIP, 1)})
	if len(p.bad) != 1 || p.bad[0].LookedUp || !strings.Contains(p.bad[0].Title, "connected to "+badIP) {
		t.Fatalf("events %+v", p.bad)
	}
}

// A hit stored before the column existed: the mirror port's own word for a DNS query still says that it is a lookup.
func TestIOCALookupStoredByAnOlderVersionStaysOne(t *testing.T) {
	t.Parallel()
	e, _, p := mirrorEnv(t)
	e.mirror(mi("dns", pc1, listedName))
	if err := e.svc.volumeExec(t.Context(), `UPDATE logs_ioc_hits SET looked_up = 0`); err != nil {
		t.Fatal(err)
	}
	if h, err := e.svc.IocHits(t.Context(), time.Time{}, 0); err != nil || len(h) != 1 || !h[0].LookedUp {
		t.Fatalf("%+v %v", h, err)
	}
	e.advance(time.Minute)
	e.mirror(mi("sni", pc1, listedName))
	if len(p.bad) != 2 || !p.bad[1].Supersedes || p.bad[1].LookedUp {
		t.Errorf("the connection after it: %+v", p.bad)
	}
}
