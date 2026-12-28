package main

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/inventory"
)

// atStartReaders are the hints whose effect lives in the process and is rebuilt when it starts (events.AtStart), each with why.
var atStartReaders = map[string]string{
	"findings.kept-lists":    "the kept lists of the findings pages are computed again at every start",
	"findings.public-issues": "the kept lists, with the public targets' issues, are computed again at every start",
	"core.containers":        "the module containers' guard brings every container to its module's state at start",
}

// Every reader of the event log the binary wires says how it may miss an event: durable (handed every event until it succeeds), or a
// hint whose ReconciledBy is a job the binary registers (the job rebuilds what it keeps) or, for an effect kept in memory, the start
// (named here with the reason). A new subscriber with a stored effect and no job behind it must be durable: this test is where that
// choice is made, not left to the default of a bus.
func TestEveryEventReaderSaysHowItMayMissEvents(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	jobNames := map[string]bool{}
	for _, w := range wiredModules() {
		if w.Jobs == nil {
			continue
		}
		for _, j := range w.Jobs(*s.d) {
			jobNames[j.Module+"/"+j.Name] = true
		}
	}
	subs := s.d.Bus.Subscribers()
	if !slices.ContainsFunc(subs, func(x events.Subscriber) bool { return x.Name == "sensor-active" }) {
		subs = append(subs, sensorActiveSubscriber(*s.d, nil)) // subscribed by main after the services, when the module can start
	}
	names := map[string]bool{}
	for _, sub := range subs {
		if strings.HasPrefix(sub.Name, "test.") {
			continue
		}
		if names[sub.Name] {
			t.Errorf("two readers named %s: a durable reader's place is stored under its name", sub.Name)
		}
		names[sub.Name] = true
		switch {
		case sub.Durable:
		case sub.ReconciledBy == events.AtStart:
			if atStartReaders[sub.Name] == "" {
				t.Errorf("%s is rebuilt at start: name it in atStartReaders with the reason, or make it durable", sub.Name)
			}
		case !jobNames[sub.ReconciledBy]:
			t.Errorf("%s is reconciled by %q, which is not a job the binary registers", sub.Name, sub.ReconciledBy)
		}
	}
	// the readers whose effect nothing else brings back: an alert, To review, a response trigger, a device's findings, the SIEM record
	for _, want := range []string{"notify", subFindingsMatch, "inventory.review", "response", "response.ports", "logs.siem", "sensor-active", "ai.log-check"} {
		i := slices.IndexFunc(subs, func(x events.Subscriber) bool { return x.Name == want })
		if i < 0 || !subs[i].Durable {
			t.Errorf("%s is not a durable reader", want)
		}
	}
}

// A new KEV entry is recorded for the scan module only once findings matched the devices its announcement named: the rescan job closes
// an entry that has no finding, so it must not see the entry first.
func TestWiringANewKEVReachesTheScanModuleAfterItsFindings(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.setModule("scan", true)
	s.addFortiGate()
	s.kev("CVE-2026-4001", "Fortinet", "FortiOS")
	if err := s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-4001", Vendor: "Fortinet", Product: "FortiOS", HasTemplate: true}}); err != nil {
		t.Fatal(err)
	}
	var recorded, created string
	if err := s.d.DB.Reader().QueryRowContext(t.Context(), `SELECT e.ts, (SELECT min(f.first_seen) FROM fnd_finding f WHERE f.cve = e.cve) FROM scan_event e WHERE e.cve = ?`,
		"CVE-2026-4001").Scan(&recorded, &created); err != nil {
		t.Fatalf("the entry and its finding: %v", err)
	}
	if created == "" || recorded < created {
		t.Fatalf("the scan module recorded the entry at %s, its finding was made at %q", recorded, created)
	}
}

// The selfcheck counts a rise told as news that has no notice of its finding at that layer, and leaves out a device a person ignored.
func TestRisesToldInvariant(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.telegramOn()
	s.exec(`UPDATE notify_box SET first_run_at = ?`, time.Now().AddDate(0, 0, -3).UTC().Format("2006-01-02T15:04:05.000Z")) // past the first run
	seedUrgencyCatalogue(t, s)
	id := s.addFortiGate()
	s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES ('CVE-2026-50002', 'exploited', 'rapid7-blog', ?1, ?1, ?1, 1)`,
		time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
	if err := urgencyJob(t, s).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.idle()
	untold := func() int64 {
		t.Helper()
		n, err := risesUntoldAt(context.Background(), s.d.DB.Reader(), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := s.count(`SELECT count(*) FROM fnd_finding_event WHERE kind = 'urgency_changed' AND json_extract(detail, '$.tell') = 'news'`); n == 0 {
		t.Fatal("no rise told as news was recorded")
	}
	if n := untold(); n != 0 {
		t.Fatalf("%d rises told as news without a notice, want 0", n)
	}
	// as if the alert of the rise to exploited was lost
	s.exec(`DELETE FROM notify_notice_finding WHERE layer = 2 AND finding_id IN (SELECT id FROM fnd_finding WHERE asset_id = ? AND cve = 'CVE-2026-50002')`, id)
	if n := untold(); n != 1 {
		t.Fatalf("%d rises told as news without a notice, want 1", n)
	}
	if err := s.d.Inventory.SetIgnored(t.Context(), "it@acme.example", id, true); err != nil {
		t.Fatal(err)
	}
	s.idle()
	if n := untold(); n != 0 {
		t.Fatalf("an ignored device's rises are counted: %d", n)
	}
}

// One match per device for a page of events: sixty events of one device (an agent's list, its OS, a version) are one match, a device
// named with and without the old-news mark is matched under each, in the order the devices first appear, and an event that changes
// nothing the matcher reads asks for none. Each match carries the time of its first event and its last event (none for a baseline,
// which is never skipped as matched already).
func TestMatchGroupsMatchADeviceOncePerPage(t *testing.T) {
	t.Parallel()
	var ds []events.Delivery
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	add := func(name, asset string, match, baseline bool) {
		n := int64(len(ds) + 1)
		ds = append(ds, events.Delivery{Event: events.Event{Name: name, Data: map[string]any{"asset_id": asset, "match": match}}, Baseline: baseline,
			Seq: n, At: t0.Add(time.Duration(n) * time.Second)})
	}
	add(inventory.EventAssetUpdated, "a-0", false, false) // a last-seen update: no match
	for range 30 {
		add(inventory.EventSoftwareChanged, "a-1", false, false)
		add(inventory.EventMatchChanged, "a-1", false, false)
	}
	add(inventory.EventAssetUpdated, "a-2", true, false)
	add(inventory.EventMatchChanged, "a-1", false, true)
	got := matchGroups(ds)
	want := []matchGroup{{asset: "a-1", first: 1, at: t0.Add(2 * time.Second), last: 61}, {asset: "a-2", first: 61, at: t0.Add(62 * time.Second), last: 62},
		{asset: "a-1", baseline: true, first: 62, at: t0.Add(63 * time.Second)}}
	if !slices.Equal(got, want) {
		t.Fatalf("groups %+v, want %+v", got, want)
	}
}

// The wiring's durable readers handed every event again do what they did once: findings.match matches again and makes nothing new,
// inventory.review finds the device in To review already, notify finds its notices.
func TestWiringDurableReadersHandleAnEventTwiceAsOnce(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.addFortiGate()
	s.kev("CVE-2026-4101", "Fortinet", "FortiOS")
	if err := s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-4101", Vendor: "Fortinet", Product: "FortiOS"}}); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		return fmt.Sprint(s.count(`SELECT count(*) FROM fnd_finding`), s.count(`SELECT count(*) FROM fnd_finding_event`),
			s.count(`SELECT count(*) FROM inv_asset WHERE review_earned_at IS NOT NULL`), s.count(`SELECT count(*) FROM notify_notice`),
			s.count(`SELECT count(*) FROM notify_pending`), s.count(`SELECT count(*) FROM core_audit`))
	}
	once := state()
	if s.nf("", "CVE-2026-4101") == 0 {
		t.Fatal("the new entry made no finding")
	}
	for _, sub := range []string{subFindingsMatch, "inventory.review", "notify"} {
		s.d.Bus.Redeliver(sub)
	}
	if twice := state(); twice != once {
		t.Fatalf("handing the events again changed the state: %s, then %s", once, twice)
	}
}

// The event log adds few transactions to the one writer: an event is a row of its change's own transaction, a reader that claims in
// its write stores its place there, the others store theirs at most once a minute, and only a batch reader (findings.match) stores its
// place when it worked. Measured for a passive sensor's batch, an agent's software list and a KEV entry of a feeds pull (the numbers:
// go test -run TestEventLogWritesPerAction -v).
func TestEventLogWritesPerAction(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.idle()
	measure := func(what string, most int64, act func()) {
		t.Helper()
		before := s.d.Bus.Writes()
		act()
		s.idle()
		n := s.d.Bus.Writes() - before
		t.Logf("%s: %d transactions of the event log", what, n)
		if n > most {
			t.Errorf("%s: %d transactions of the event log, want at most %d", what, n, most)
		}
	}
	var id string
	measure("a passive sensor's batch (a new device, then 20 sightings of known ones)", 1, func() {
		id = s.seen(t, "192.168.10.60", "aa:bb:cc:00:00:60", "server")
		for i := range 20 {
			s.seen(t, "192.168.10.60", "aa:bb:cc:00:00:60", []string{"server", ""}[i%2])
		}
	})
	measure("an agent's software list", 1, func() {
		items := []inventory.SoftwareItem{{Vendor: "Fortinet", Product: "FortiOS", Version: "7.2.5", Confidence: 0.9, KevKeys: []string{"Fortinet|FortiOS"}},
			{Vendor: "OpenBSD", Product: "OpenSSH", Version: "9.6", Confidence: 0.9}}
		if err := s.d.Inventory.UpsertSoftware(t.Context(), id, items, "osquery"); err != nil {
			t.Fatal(err)
		}
	})
	measure("a KEV entry of a feeds pull", 4, func() {
		s.kev("CVE-2026-4201", "Fortinet", "FortiOS")
		if err := s.publish(t.Context(), events.Event{Name: feeds.EventNewKEV, Data: feeds.NewKEVEvent{CVE: "CVE-2026-4201", Vendor: "Fortinet", Product: "FortiOS"}}); err != nil {
			t.Fatal(err)
		}
	})
}

// An event left in the log by the process before (a rise the notify reader had not handled when it stopped) is handled once the box is
// up again, with every service its handler uses: the bus starts after buildServices, so notify finds the finding and sends the notice
// instead of passing the event as done.
func TestWiringAnEventLeftBeforeARestartIsHandled(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	path := filepath.Join(t.TempDir(), "v.db")
	db, err := openMigrated(t.Context(), path, log)
	if err != nil {
		t.Fatal(err)
	}
	s := stackOn(t, db, log, nil)
	s.telegramOn()
	s.exec(`UPDATE notify_box SET first_run_at = ?`, time.Now().AddDate(0, 0, -3).UTC().Format("2006-01-02T15:04:05.000Z")) // past the first run
	seedUrgencyCatalogue(t, s)
	id := s.addFortiGate()
	s.exec(`INSERT INTO feeds_signal (cve, kind, source, first_seen, stored_at, last_seen, qualifies) VALUES ('CVE-2026-50002', 'exploited', 'rapid7-blog', ?1, ?1, ?1, 1)`,
		time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"))
	if err := urgencyJob(t, s).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.idle()
	const told = `SELECT count(*) FROM notify_notice_finding WHERE layer = 2 AND finding_id IN (SELECT id FROM fnd_finding WHERE asset_id = ? AND cve = 'CVE-2026-50002')`
	if n := s.count(told, id); n != 1 {
		t.Fatalf("%d notices of the rise, want 1", n)
	}
	// the process stops before notify handled the rise: no notice yet, notify's place just before the rise
	s.d.Bus.Stop()
	for _, q := range []string{`DELETE FROM notify_pending WHERE notice_id IN (SELECT notice_id FROM notify_notice_finding WHERE layer = 2)`,
		`DELETE FROM notify_notice WHERE id IN (SELECT notice_id FROM notify_notice_finding WHERE layer = 2)`,
		`UPDATE core_event_cursor SET seq = (SELECT max(seq) FROM core_event_log WHERE name = 'findings.finding.urgency_raised') - 1 WHERE subscriber = 'notify'`} {
		s.exec(q)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := store.Open(t.Context(), path, log)
	if err != nil {
		t.Fatal(err)
	}
	r := stackOn(t, db2, log, nil) // the restart: every service built again, then the readers start
	r.idle()
	if n := r.count(told, id); n != 1 {
		t.Fatalf("after the restart: %d notices of the rise, want 1 (the event left in the log was passed as done)", n)
	}
}

// boundedPayloads says, for every event a durable reader reads, why its data stays far below the event log's cap (256 KiB): such an
// event is written in its change's transaction, so one over the cap would roll the change back, every time. An event carries
// references and counts, not the rows of an unbounded list; a list it carries is cut to a constant the publisher declares.
var boundedPayloads = map[string]string{
	"exposure.scan.written":             "the scan's counts and at most exposure.MaxEventRows slim rows per list (TestScanWrittenEventStaysSmallWithTheMostAScanCanOpen)",
	"exposure.port.opened":              "one port of a scan, at most maxPortsPerScan events per scan",
	"findings.finding.created":          "one finding's ids, CVE and basis",
	"findings.finding.status_changed":   "one finding's ids and states",
	"findings.finding.urgency_raised":   "one finding's ids and layers",
	"findings.finding.mitigation_check": "one finding's ids, its note (at most 500 characters) and one sighting line (at most 300)",
	"findings.urgency.first_run":        "the counts of one urgency pass",
	"honeypot.hit.created":              "one hit, its texts clipped by the honeypot",
	"ids.alert.detected":                "one alert, its texts clipped by ids and at most 20 devices",
	"inventory.asset.approved":          "one device id",
	"inventory.asset.discovered":        "one device's id and fields",
	"inventory.asset.ignored":           "one device id",
	"inventory.asset.updated":           "one device's id and fields",
	"inventory.asset.deleted":           "one device id",
	"inventory.match.changed":           "one device id, one CVE",
	"inventory.software.changed":        "one device id",
	"inventory.settings.changed":        "the scope's ranges, bounded by the inventory's limit on ranges",
	"logs.anomaly.detected":             "one anomaly, its items cut by the logs module",
	"logs.bad_address.detected":         "one hit and the lists that name it",
	"logs.ioc_hit.detected":             "one hit and the lists that name it",
	"logs.story.changed":                "one story: at most 40 steps and 20 devices, their texts cut by the logs module",
	"notify.incident.answered":          "one answer: the incident's and story's ids, who answered and the one question",
	"notify.incident.created":           "one incident's id, kind and severity",
	"response.decision.made":            "one request's id and decision",
}

// Every event a durable reader reads says why its data is bounded (boundedPayloads): a new durable reader of an event, or a new event
// for one, is a decision about the size of its data.
func TestEveryDurableEventSaysWhyItsDataIsBounded(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	subs := append(s.d.Bus.Subscribers(), sensorActiveSubscriber(*s.d, nil))
	for _, sub := range subs {
		if !sub.Durable {
			continue
		}
		for _, name := range sub.Events {
			if boundedPayloads[name] == "" {
				t.Errorf("%s (read by the durable reader %s) does not say why its data stays below the event log's cap: add it to boundedPayloads", name, sub.Name)
			}
		}
	}
}
