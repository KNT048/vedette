package notify_test

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/notify/channel"
)

type dev = map[string]string

func devicesOf(names ...string) []dev {
	out := []dev{}
	for _, n := range names {
		out = append(out, dev{"id": "a-" + n, "name": n})
	}
	return out
}

// badEvent is logs.bad_address.detected about one destination, for the devices named.
func badEvent(severity, what string, names ...string) map[string]any {
	return map[string]any{"source": "logs", "target": "ioc:198.51.100.47", "title": "A device connected to 198.51.100.47",
		"what": what, "action": "a", "severity": severity, "devices": devicesOf(names...)}
}

// logBench is a box past its first run, with Telegram, that takes logs events.
func logBench(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.firstRunAt(e.clock.Now().AddDate(0, -1, 0))
	e.telegram(notify.Low)
	e.plain()
	t.Cleanup(e.svc.Subscribe(e.bus))
	return e
}

// only is the one incident of the box.
func (e *env) only() notify.Incident {
	e.t.Helper()
	l, err := e.svc.Incidents(e.ctx())
	if err != nil {
		e.t.Fatal(err)
	}
	if len(l) != 1 {
		e.t.Fatalf("%d incidents, want 1: %+v", len(l), l)
	}
	return l[0]
}

func names(i notify.Incident) string {
	var out []string
	for _, d := range i.Devices {
		out = append(out, d.Name)
	}
	return strings.Join(out, ",")
}

func TestEveryDeviceOfARepeatJoinsTheIncident(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	for _, n := range []string{"pc-1", "pc-2", "pc-3"} {
		e.pubBadAddress(badEvent("medium", "w", n))
	}
	if i := e.only(); names(i) != "pc-1,pc-2,pc-3" || i.Count != 3 {
		t.Fatalf("devices %q count %d", names(i), i.Count)
	}
}

func TestAnIncidentHoldsAtMostAHundredDevices(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	for k := range 150 {
		e.pubBadAddress(badEvent("medium", "w", fmt.Sprintf("pc-%03d", k)))
	}
	if i := e.only(); len(i.Devices) != 100 || i.Count != 150 || i.Devices[99].Name != "pc-099" {
		t.Fatalf("%d devices, count %d", len(i.Devices), i.Count)
	}
}

func TestAHeldFirstRunIncidentAlsoTakesTheDevicesOfARepeat(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.firstRunAt(e.clock.Now())
	defer e.svc.Subscribe(e.bus)()
	e.pubBadAddress(badEvent("medium", "w", "pc-1"))
	e.pubBadAddress(badEvent("medium", "w", "pc-2"))
	if i := e.only(); !i.FirstRunSummary || names(i) != "pc-1,pc-2" {
		t.Fatalf("%+v", i)
	}
}

func TestARepeatFromAnUnknownAddressSaysAlsoFromIt(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	from := func(ip string) {
		ev := badEvent("medium", "192.0.2.150 connected to 198.51.100.47.")
		ev["src_ip"] = ip
		e.pubBadAddress(ev)
		e.clock.Add(time.Minute)
	}
	from("192.0.2.150")
	from("192.0.2.15") // a shorter address inside the first one is another address
	from("192.0.2.15")
	from("192.0.2.150")
	from("fe80::1%<b>") // not a plain address
	from("nonsense")
	want := "192.0.2.150 connected to 198.51.100.47.\nAlso from 192.0.2.15."
	if i := e.only(); i.What != want {
		t.Fatalf("what = %q, want %q", i.What, want)
	}
}

// told runs the deliver job and returns the text of each Telegram message sent since the last call.
func (e *env) told(seen *int) []string {
	e.t.Helper()
	e.flush()
	calls := e.net.to("api.telegram.org")
	var out []string
	for _, c := range calls[*seen:] {
		out = append(out, c.Body)
	}
	*seen = len(calls)
	return out
}

func wantMessages(t *testing.T, got []string, n int, naming ...string) {
	t.Helper()
	if len(got) != n {
		t.Fatalf("%d messages, want %d: %v", len(got), n, got)
	}
	for _, name := range naming {
		if !strings.Contains(got[len(got)-1], name) {
			t.Fatalf("the message does not name %s: %s", name, got[len(got)-1])
		}
	}
}

func TestASecondDeviceOnASeriousIncidentIsToldInOneMoreMessage(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	wantMessages(t, e.told(&seen), 1, "pc-1")
	e.clock.Add(11 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-2"))
	got := e.told(&seen)
	wantMessages(t, got, 1, "pc-2")
	if strings.Contains(got[0], "pc-1") {
		t.Fatalf("a device already told is named again: %s", got[0])
	}
	e.pubBadAddress(badEvent("high", "w", "pc-2"))
	e.clock.Add(time.Hour)
	wantMessages(t, e.told(&seen), 0)
}

func TestFiveDevicesInOneBatchOnAnOldIncidentAreOneMessage(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubBadAddress(badEvent("critical", "w", "pc-0"))
	wantMessages(t, e.told(&seen), 1)
	e.clock.Add(24 * time.Hour)
	for k := 1; k <= 5; k++ {
		e.pubBadAddress(badEvent("critical", "w", fmt.Sprintf("pc-%d", k)))
	}
	wantMessages(t, e.told(&seen), 1, "pc-1", "pc-2", "pc-3", "pc-4", "pc-5")
}

func TestDevicesThatJoinSoonAfterAMessageWaitForTheNextOne(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.slack(notify.Low)
	seen := 0
	sends := func() (tg, slack int) {
		return e.count(`SELECT count(*) FROM notify_send WHERE channel = 'telegram' AND ok = 1`), e.count(`SELECT count(*) FROM notify_send WHERE channel = 'slack' AND ok = 1`)
	}
	want := func(n int) {
		t.Helper()
		if tg, slack := sends(); tg != n || slack != n {
			t.Fatalf("%d telegram and %d slack messages, want %d each", tg, slack, n)
		}
	}
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	e.told(&seen)
	e.clock.Add(2 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-2"))
	e.clock.Add(3 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-3"))
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(5 * time.Minute) // ten minutes after the first message
	wantMessages(t, e.told(&seen), 1, "pc-2", "pc-3")
	want(2)
	e.clock.Add(20 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-4"))
	e.clock.Add(39 * time.Minute)
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(time.Minute) // an hour after the last of these messages
	wantMessages(t, e.told(&seen), 1, "pc-4")
	want(3)
}

// A channel that still waits takes the device into its waiting message; one that already sent gets one more.
func TestANewDeviceReachesTheChannelThatAlreadySentAndTheOneStillWaiting(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	e.flush()
	e.slack(notify.Low)
	e.clock.Add(11 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-2")) // waits on both
	e.write(func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `DELETE FROM notify_pending WHERE channel = 'telegram'`) // as if telegram had sent it already
		return err
	})
	e.pubBadAddress(badEvent("high", "w", "pc-3"))
	if n := e.count(`SELECT count(*) FROM notify_pending WHERE channel = 'slack' AND notice LIKE '%pc-2%' AND notice LIKE '%pc-3%'`); n != 1 {
		t.Fatalf("slack: %d waiting messages name both", n)
	}
	if n := e.count(`SELECT count(*) FROM notify_pending WHERE channel = 'telegram' AND notice LIKE '%pc-3%'`); n != 1 {
		t.Fatalf("telegram: %d waiting messages name pc-3", n)
	}
}

func TestAMediumEventAddsItsDeviceToACriticalIncidentWithoutAMessage(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	ev := intrusion("critical", "198.51.100.9 fired Log4j at nas-01", "/detection/alerts/ida-1")
	e.pubIntrusion(ev)
	wantMessages(t, e.told(&seen), 1)
	before := e.count(`SELECT count(*) FROM notify_incident WHERE unsent = 'queued'`)
	e.clock.Add(time.Hour)
	ev = intrusion("medium", "198.51.100.9 fired Log4j at pc-2", "/detection/alerts/ida-2")
	ev["devices"] = devicesOf("pc-2")
	e.pubIntrusion(ev)
	wantMessages(t, e.told(&seen), 0)
	if i := e.only(); names(i) != "nas-01,pc-2" || e.count(`SELECT count(*) FROM notify_incident WHERE unsent = 'queued'`) != before {
		t.Fatalf("%+v", i)
	}
	// a high one that follows tells the device nobody was told about, too
	ev = intrusion("high", "198.51.100.9 fired Log4j at pc-3", "/detection/alerts/ida-3")
	ev["devices"] = devicesOf("pc-3")
	e.pubIntrusion(ev)
	wantMessages(t, e.told(&seen), 1, "pc-2", "pc-3")
}

func TestNoMessageForANewDeviceWhileItsAlertsAreOff(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.write(func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `UPDATE notify_setting SET value = '[{"id":"bad_address","on":false,"min":"low"}]' WHERE key = 'triggers'`)
		return err
	})
	seen := 0
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	e.clock.Add(time.Hour)
	e.pubBadAddress(badEvent("high", "w", "pc-2"))
	e.clock.Add(time.Hour)
	wantMessages(t, e.told(&seen), 0)
}

func TestAnAcknowledgedIncidentGoesBackToNewWhenADeviceJoins(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	e.flush()
	e.acknowledge(e.only().ID)
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	if s := e.only().Status; s != notify.StatusAcknowledged {
		t.Fatalf("after a repeat of the same device: %s", s)
	}
	e.clock.Add(2 * time.Minute)
	e.pubBadAddress(badEvent("medium", "w", "pc-2"))
	if i := e.only(); i.Status != notify.StatusNew || i.HandledBy != nil {
		t.Fatalf("%+v", i)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'notify.incident_status' AND detail = 'new: another device'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

// handle is a person who sets the status of an incident.
func (e *env) handle(id string, status notify.IncidentStatus) {
	e.t.Helper()
	if _, err := e.svc.HandleIncident(e.ctx(), "it@acme.example", id, status, ""); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) acknowledge(id string) {
	e.t.Helper()
	e.handle(id, notify.StatusAcknowledged)
}

// logEvent is logs.anomaly.detected about one source.
func logEvent(severity, word string) map[string]any {
	return map[string]any{"source": "fw-edge", "target": "sig:x", "title": word + " title", "what": word + " what", "action": word + " action",
		"severity": severity, "link": "/logs?view=events&events.q=" + word, "devices": devicesOf("fw")}
}

func (e *env) pubAnomaly(data any) {
	e.t.Helper()
	if err := e.bus.Publish(e.ctx(), events.Event{Name: notify.EventLogAnomaly, Data: data}); err != nil {
		e.t.Fatal(err)
	}
}

func wantWords(t *testing.T, i notify.Incident, sev notify.Severity, word string) {
	t.Helper()
	if i.Severity != sev || i.Title != word+" title" || i.What != word+" what" || i.Action != word+" action" {
		t.Fatalf("incident %s %q %q %q, want the %s words", i.Severity, i.Title, i.What, i.Action, word)
	}
}

func TestAnAcknowledgedIncidentThatRisesIsNewAgainAndUrgent(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubAnomaly(logEvent("medium", "first"))
	e.told(&seen)
	e.acknowledge(e.only().ID)
	e.pubAnomaly(logEvent("critical", "second"))
	wantMessages(t, e.told(&seen), 1, "second title")
	if i := e.only(); i.Status != notify.StatusNew {
		t.Fatalf("status %s", i.Status)
	}
	if _, urgent, _, err := e.svc.OpenIncidents(e.ctx()); err != nil || urgent != 1 {
		t.Fatalf("urgent %d, %v", urgent, err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'notify.incident_status' AND detail = 'new: raised to critical'`); n != 1 {
		t.Fatalf("%d audit rows", n)
	}
}

func TestALogAnomalyThatRisesTakesTheNewWords(t *testing.T) {
	t.Parallel()
	for name, firstRun := range map[string]time.Duration{"in the first-run window": 0, "after it": -30 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.firstRunAt(e.clock.Now().Add(firstRun))
			e.telegram(notify.Low)
			e.plain()
			defer e.svc.Subscribe(e.bus)()
			e.pubAnomaly(logEvent("low", "first"))
			e.pubAnomaly(logEvent("medium", "second"))
			i := e.only()
			wantWords(t, i, notify.Medium, "second")
			if i.Link != "/logs?view=events&events.q=second" {
				t.Fatalf("link %q", i.Link)
			}
		})
	}
}

func TestAHeldIncidentThatTurnsCriticalIsSentWithTheNewWords(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.firstRunAt(e.clock.Now())
	e.telegram(notify.Low)
	e.plain()
	defer e.svc.Subscribe(e.bus)()
	seen := 0
	e.pubBadAddress(badEvent("medium", "first what", "pc-1"))
	wantMessages(t, e.told(&seen), 0)
	ev := badEvent("critical", "second what", "pc-2")
	ev["title"] = "second title"
	e.pubBadAddress(ev)
	wantMessages(t, e.told(&seen), 1, "second title", "second what", "pc-1", "pc-2")
}

func TestARiseNamesTheDevicesNotToldYet(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubBadAddress(badEvent("medium", "w", "pc-1"))
	e.told(&seen)
	e.pubBadAddress(badEvent("medium", "w", "pc-2"))
	e.pubBadAddress(badEvent("high", "w", "pc-3"))
	got := e.told(&seen)
	wantMessages(t, got, 1, "pc-2", "pc-3")
	if strings.Contains(got[0], "pc-1") {
		t.Fatalf("told again: %s", got[0])
	}
}

// An attempt that a feed rates higher raises the connection's incident without taking back that it connected.
func TestARaisingAttemptKeepsTheWordsOfAConnection(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	conn := badEvent("medium", "connected what", "pc-1")
	conn["title"] = "pc-1 connected"
	e.pubBadAddress(conn)
	try := badEvent("high", "tried what", "pc-2")
	try["title"], try["blocked"] = "pc-2 tried", true
	e.pubBadAddress(try)
	if i := e.only(); i.Severity != notify.High || i.Title != "pc-1 connected" || i.What != "connected what" {
		t.Fatalf("%+v", i)
	}
}

// A connection after days with nothing but lookups, while the incident of an earlier connection is open: the incident and the message still
// waiting take its words, and nothing more is sent.
func TestARetellingRepeatReplacesTheWordsWithoutAnotherMessage(t *testing.T) {
	t.Parallel()
	for name, flushed := range map[string]bool{"before the message went": false, "after it": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := logBench(t)
			seen := 0
			say := func(words, link string, retell bool) {
				ev := badEvent("high", words+" what", "pc-1")
				ev["title"], ev["link"], ev["supersedes"] = "pc-1 "+words, link, retell
				e.pubBadAddress(ev)
			}
			say("connected earlier", "/logs?view=bad&bad.q=a", false)
			var got []string
			if flushed {
				got = e.told(&seen)
			}
			say("connected to", "/logs?view=bad&bad.q=b", true)
			got = append(got, e.told(&seen)...)
			want := "connected to"
			if flushed {
				want = "connected earlier"
			}
			wantMessages(t, got, 1, "pc-1 "+want, want+" what")
			if i := e.only(); i.Title != "pc-1 connected to" || i.What != "connected to what" || i.Link != "/logs?view=bad&bad.q=b" {
				t.Fatalf("%+v", i)
			}
		})
	}
}

func TestALowerSeverityNeverRetells(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubBadAddress(badEvent("high", "first", "pc-1"))
	ev := badEvent("medium", "second", "pc-1")
	ev["supersedes"] = true
	e.pubBadAddress(ev)
	if i := e.only(); i.What != "first" {
		t.Fatalf("%+v", i)
	}
}

func TestALinkThatDoesNotOpenTheLogsBecomesTheLogsPage(t *testing.T) {
	t.Parallel()
	for name, link := range map[string]string{"another page": "/logsx", "a space": "/logs?view=a b", "a control character": "/logs?q=\x00",
		"301 bytes": "/logs?q=" + strings.Repeat("a", 293), "another host": "https://evil.example/logs", "none": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := logBench(t)
			ev := logEvent("medium", "first")
			ev["link"] = link
			e.pubAnomaly(ev)
			if i := e.only(); i.Link != "/logs" {
				t.Fatalf("link %q", i.Link)
			}
		})
	}
}

func TestARepeatGivesABareLinkTheLinesToOpen(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	ev := logEvent("medium", "first")
	delete(ev, "link")
	e.pubAnomaly(ev)
	longest := "/logs?q=" + strings.Repeat("a", 292)
	ev["link"] = longest
	e.pubAnomaly(ev)
	ev["link"] = "/logs?view=events"
	e.pubAnomaly(ev)
	if i := e.only(); i.Link != longest {
		t.Fatalf("link %q", i.Link)
	}
}

func TestSeriousLogIncidentsDoNotCloseByThemselves(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubAnomaly(logEvent("high", "first"))
	low := logEvent("low", "second")
	low["target"] = "sig:y"
	e.pubAnomaly(low)
	e.clock.Add(4 * 24 * time.Hour)
	e.autoClose()
	l, err := e.svc.Incidents(e.ctx())
	if err != nil || len(l) != 2 {
		t.Fatalf("%v %+v", err, l)
	}
	for _, i := range l {
		if (i.Severity == notify.High) != (i.Status == notify.StatusNew) {
			t.Fatalf("%s is %s", i.Severity, i.Status)
		}
	}
}

// The same login accepted again days later is its own incident and its own message; the first one stays for the person.
func TestASeriousLogIncidentDoesNotHideTheNextOne(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubAnomaly(logEvent("high", "first"))
	wantMessages(t, e.told(&seen), 1)
	e.clock.Add(3 * 24 * time.Hour)
	e.pubAnomaly(logEvent("high", "first"))
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(4 * 24 * time.Hour)
	e.autoClose()
	e.pubAnomaly(logEvent("high", "first"))
	wantMessages(t, e.told(&seen), 1)
	l, err := e.svc.Incidents(e.ctx())
	if err != nil || len(l) != 2 || l[0].Status != notify.StatusNew || l[1].Status != notify.StatusNew || l[0].Count != 1 || l[1].Count != 2 {
		t.Fatalf("%v %+v", err, l)
	}
}

func TestTheListShowsTheMessagesOfSystemAlerts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.telegram(notify.Low)
	one := e.raise(false, alert(1, health.High))[0]
	e.flush()
	l, err := e.svc.Incidents(e.ctx())
	if err != nil || len(l) != 1 || l[0].ID != one || len(l[0].Sends) != 1 || l[0].NotSent != nil {
		t.Fatalf("one alert: %v %+v", err, l)
	}
	e.raise(false, alert(2, health.High), alert(3, health.High)) // one message that names both
	e.settle()
	l, err = e.svc.Incidents(e.ctx())
	if err != nil || len(l) != 3 {
		t.Fatalf("%v %+v", err, l)
	}
	for _, i := range l {
		if len(i.Sends) != 1 || i.NotSent != nil {
			t.Fatalf("%s: sends %+v, not sent %+v", i.Title, i.Sends, i.NotSent)
		}
	}
}

// onlyALaterNotice leaves an incident with nothing but the notice about its second device waiting.
func onlyALaterNotice(t *testing.T, opts ...func(*notify.Config)) *env {
	t.Helper()
	e := newEnv(t, opts...)
	e.firstRunAt(e.clock.Now().AddDate(0, -1, 0))
	e.telegram(notify.Low)
	e.plain()
	t.Cleanup(e.svc.Subscribe(e.bus))
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	e.write(func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.ctx(), `DELETE FROM notify_pending`)
		return err
	})
	e.pubBadAddress(badEvent("high", "w", "pc-2"))
	if n := e.count(`SELECT count(*) FROM notify_pending WHERE notice_id LIKE '%-more-%'`); n != 1 {
		t.Fatalf("%d later notices wait", n)
	}
	if ns := e.only().NotSent; ns == nil || ns.Reason != notify.UnsentQueued {
		t.Fatalf("waiting: %+v", ns)
	}
	return e
}

func TestAStaleLaterNoticeDoesNotLeaveItsIncidentQueued(t *testing.T) {
	t.Parallel()
	g := &gate{on: true}
	e := onlyALaterNotice(t, func(c *notify.Config) { c.Modules = g })
	g.set(false)
	e.clock.Add(25 * time.Hour)
	g.set(true)
	e.flush()
	if ns := e.only().NotSent; ns == nil || ns.Reason != notify.UnsentDroppedStale {
		t.Fatalf("%+v", ns)
	}
}

func TestALaterNoticeOfARemovedChannelSaysSo(t *testing.T) {
	t.Parallel()
	e := onlyALaterNotice(t)
	if err := e.svc.DeleteChannel(e.ctx(), "admin@acme.example", channel.Telegram); err != nil {
		t.Fatal(err)
	}
	if ns := e.only().NotSent; ns == nil || ns.Reason != notify.UnsentChannelGone {
		t.Fatalf("%+v", ns)
	}
}

// A report names the device that opened an incident, the one its title names, however many joined since.
func TestAReportKeepsTheDeviceThatOpenedTheIncident(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubBadAddress(badEvent("high", "w", "pc-sales-02"))
	e.pubBadAddress(badEvent("high", "w", "AAA-laptop"))
	own := badEvent("high", "w", "AAA-laptop")
	own["target"] = "ioc:192.0.2.200"
	e.clock.Add(time.Minute)
	e.pubBadAddress(own)
	now := e.clock.Now()
	p, err := e.svc.IncidentsIn(e.ctx(), now.Add(-time.Hour), now.Add(time.Hour), 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Top) != 2 || p.Top[1].DeviceName != "pc-sales-02" || p.Top[1].Devices != 2 {
		t.Fatalf("top %+v", p.Top)
	}
	if len(p.Groups) != 2 || p.Groups[0].DeviceName != "AAA-laptop" || p.Groups[0].Incidents != 1 || p.Groups[0].Devices != 1 ||
		p.Groups[1].DeviceName != "pc-sales-02" || p.Groups[1].Devices != 2 {
		t.Fatalf("groups %+v", p.Groups)
	}
}

// Every message leaves a record, however many devices with long names it lists.
func TestAMessageAboutAHundredDevicesIsRecorded(t *testing.T) {
	t.Parallel()
	for _, mark := range []string{"x", "<"} { // a character JSON writes as six bytes
		e := newEnv(t)
		e.firstRunAt(e.clock.Now())
		e.telegram(notify.Low)
		e.plain()
		defer e.svc.Subscribe(e.bus)()
		for k := range 100 {
			ev := badEvent("medium", "w")
			ev["devices"] = []dev{{"id": fmt.Sprintf("a-%03d", k), "name": fmt.Sprintf("%03d%s", k, strings.Repeat(mark, 147))}}
			e.pubBadAddress(ev)
		}
		e.pubBadAddress(badEvent("high", "w"))
		e.flush()
		if i := e.only(); len(i.Devices) != 100 {
			t.Fatalf("%d devices", len(i.Devices))
		}
		if n := e.count(`SELECT count(*) FROM notify_send WHERE ok = 1`); n != 1 {
			t.Fatalf("%s: %d delivered records", mark, n)
		}
	}
}

// A later notice that waits for its turn and would come due in quiet hours is held until they end.
func TestANoticeAboutLaterDevicesThatFallsDueInQuietHoursWaitsForTheirEnd(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.rules(notify.Quiet{Enabled: true, From: "10:05", To: "11:00"}) // now is 10:00
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	wantMessages(t, e.told(&seen), 1)
	e.clock.Add(2 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-2")) // due at 10:10
	e.clock.Add(9 * time.Minute)
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(50 * time.Minute)
	wantMessages(t, e.told(&seen), 1, "pc-2")
}

// The same notice queued before quiet hours start: the pause is kept, and one notice goes on collecting the devices.
func TestANoticeAboutLaterDevicesQueuedBeforeQuietHoursIsNotSentBeforeThem(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.rules(notify.Quiet{Enabled: true, From: "10:05", To: "11:00"}) // now is 10:00
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	wantMessages(t, e.told(&seen), 1)
	e.clock.Add(2 * time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-2")) // due at 10:10
	wantMessages(t, e.told(&seen), 0)              // flushed at once, quiet hours not begun
	e.clock.Add(time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-3"))
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(time.Hour)
	wantMessages(t, e.told(&seen), 1, "pc-2", "pc-3")
}

// What a waiting message says must hold for every device it names: a device that connected does not join a message about a blocked
// attempt, nor the reverse.
func TestADeviceThatConnectedIsNotAddedToAMessageAboutABlockedAttempt(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubBadAddress(badEvent("high", "w", "pc-1"))
	wantMessages(t, e.told(&seen), 1, "pc-1")
	e.clock.Add(time.Minute)
	blocked := badEvent("high", "it was blocked", "pc-2")
	blocked["title"], blocked["blocked"] = "pc-2 tried to reach 198.51.100.47", true
	e.pubBadAddress(blocked)
	e.clock.Add(time.Minute)
	e.pubBadAddress(badEvent("high", "w", "pc-3"))
	e.clock.Add(time.Minute)
	blocked["devices"] = devicesOf("pc-4")
	e.pubBadAddress(blocked)
	e.clock.Add(10 * time.Minute)
	got := e.told(&seen)
	wantMessages(t, got, 2)
	for _, m := range got {
		attempt := strings.Contains(m, "tried to reach")
		if strings.Contains(m, "pc-2") != attempt || strings.Contains(m, "pc-4") != attempt || strings.Contains(m, "pc-3") == attempt {
			t.Errorf("a message names a device its words do not hold for: %s", m)
		}
	}
}

// A critical event about a new device is not put into a high message that quiet hours hold back.
func TestACriticalDeviceDoesNotWaitInAHighMessage(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	ev := intrusion("critical", "198.51.100.9 fired Log4j at nas-01", "/detection/alerts/ida-1")
	e.pubIntrusion(ev)
	wantMessages(t, e.told(&seen), 1, "nas-01")
	e.rules(notify.Quiet{Enabled: true, From: "10:05", To: "18:00", AllowCritical: true}) // now is 10:00
	e.clock.Add(20 * time.Minute)
	ev = intrusion("high", "198.51.100.9 fired Log4j at pc-2", "/detection/alerts/ida-2")
	ev["devices"] = devicesOf("pc-2")
	e.pubIntrusion(ev)
	wantMessages(t, e.told(&seen), 0)
	ev = intrusion("critical", "198.51.100.9 fired Log4j at nas-03", "/detection/alerts/ida-3")
	ev["devices"] = devicesOf("nas-03")
	e.pubIntrusion(ev)
	got := e.told(&seen)
	wantMessages(t, got, 1, "nas-03", "at nas-03")
}

// A computer the inventory does not know yet counts like a known one: it may be the one somebody just brought in.
func TestAnUnknownSecondComputerOnASeriousIncidentIsTold(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	from := func(ip string) {
		ev := badEvent("high", ip+" connected to 198.51.100.47.")
		ev["title"], ev["src_ip"] = ip+" connected to 198.51.100.47", ip
		e.pubBadAddress(ev)
	}
	from("192.0.2.150")
	wantMessages(t, e.told(&seen), 1, "192.0.2.150")
	e.acknowledge(e.only().ID)
	e.clock.Add(2 * time.Minute)
	from("192.0.2.150") // the same computer says nothing new
	if i := e.only(); i.Status != notify.StatusAcknowledged {
		t.Fatalf("status = %s", i.Status)
	}
	from("192.0.2.15")
	from("192.0.2.16")
	if i := e.only(); i.Status != notify.StatusNew {
		t.Fatalf("status = %s", i.Status)
	}
	wantMessages(t, e.told(&seen), 0)
	e.clock.Add(10 * time.Minute)
	wantMessages(t, e.told(&seen), 1, "192.0.2.15 connected", "Also from 192.0.2.16")
	e.clock.Add(2 * time.Hour)
	from("192.0.2.16")
	wantMessages(t, e.told(&seen), 0)
}

// webhookCalls is what the webhook got: event, incident and severity of each call.
func (e *env) webhookCalls() []string {
	e.t.Helper()
	var out []string
	for _, c := range e.net.to("hooks.company.com") {
		var p struct{ Event, ID, Severity string }
		if err := json.Unmarshal([]byte(c.Body), &p); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, p.Event+" "+p.ID+" "+p.Severity)
	}
	return out
}

// A ticket system behind the webhook opens one ticket per incident: what is told later names the same incident and says it is an update.
// The first a webhook hears of an incident is always incident.created, also when it was told elsewhere before.
func TestALaterMessageOfAnIncidentIsAnUpdateOfItOnAWebhook(t *testing.T) {
	for _, tc := range []struct {
		floor notify.Severity
		want  []string
	}{{notify.Low, []string{"incident.created %s medium", "incident.updated %s high"}}, {notify.High, []string{"incident.created %s high"}}} {
		t.Run(string(tc.floor), func(t *testing.T) {
			e := logBench(t)
			e.svc.SetWebhookClientForTest(&http.Client{Transport: e.net})
			e.save(channel.Webhook, notify.ChannelInput{Enabled: true, Fields: map[string]string{"url": "https://hooks.company.com/vedette"}, Secret: "0123456789abcdef0123", MinSeverity: tc.floor})
			for _, sev := range []string{"medium", "high"} {
				e.pubBadAddress(badEvent(sev, "what", "one"))
				e.flush()
			}
			var want []string
			for _, w := range tc.want {
				want = append(want, fmt.Sprintf(w, e.only().ID))
			}
			if got := e.webhookCalls(); !slices.Equal(got, want) {
				t.Errorf("webhook calls = %v, want %v", got, want)
			}
		})
	}
}

// badSight is badEvent of one device in the words of what it did, and with the flags the logs module gives them.
func badSight(did, severity, name string) map[string]any {
	ev := badEvent(severity, name+" "+did+" what", name)
	ev["title"], ev["blocked"], ev["looked_up"] = name+" "+did+" bad.example", did == "tried to reach", did == "looked up"
	return ev
}

// What an incident says of a destination is the most that was seen of it, whatever comes first and by whichever device: looked up, tried
// to reach (blocked), connected to. A repeat that saw less takes nothing back, also when it raises the incident.
func TestAnIncidentSaysTheMostThatWasSeen(t *testing.T) {
	t.Parallel()
	type sight struct{ did, severity, device string }
	look, try, conn := sight{"looked up", "high", "pc-1"}, sight{"tried to reach", "high", "pc-1"}, sight{"connected to", "high", "pc-1"}
	for name, x := range map[string]struct {
		seen []sight
		want []string // each incident, the newest first: "title/attempt/looked_up/count"
	}{
		"a lookup":                     {[]sight{look, look}, []string{"pc-1 looked up bad.example/false/true/2"}},
		"a lookup, then a connection":  {[]sight{look, conn, look}, []string{"pc-1 connected to bad.example/false/false/3"}},
		"a lookup, then an attempt":    {[]sight{look, try, look}, []string{"pc-1 tried to reach bad.example/true/false/3"}},
		"an attempt, then a lookup":    {[]sight{try, look, {"looked up", "high", "pc-2"}}, []string{"pc-1 tried to reach bad.example/true/false/3"}},
		"another device connects":      {[]sight{look, {"connected to", "high", "pc-2"}}, []string{"pc-2 connected to bad.example/false/false/2"}},
		"a feed lists it lower by now": {[]sight{look, {"connected to", "medium", "pc-1"}}, []string{"pc-1 connected to bad.example/false/false/2"}},
		"a connection that raises it":  {[]sight{look, {"connected to", "critical", "pc-1"}}, []string{"pc-1 connected to bad.example/false/false/2"}},
		"an attempt that raises it":    {[]sight{look, {"tried to reach", "critical", "pc-1"}}, []string{"pc-1 tried to reach bad.example/true/false/2"}},
		"a lookup that raises a connection": {[]sight{conn, {"looked up", "critical", "pc-2"}},
			[]string{"pc-1 connected to bad.example/false/false/2"}},
		"a lookup that raises an attempt": {[]sight{try, {"looked up", "critical", "pc-2"}},
			[]string{"pc-1 tried to reach bad.example/true/false/2"}},
		"all three": {[]sight{look, try, conn, try, look}, // a blocked attempt never hides the connection that follows it
			[]string{"pc-1 connected to bad.example/false/false/3", "pc-1 tried to reach bad.example/true/false/2"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := logBench(t)
			for _, s := range x.seen {
				e.clock.Add(time.Minute)
				e.pubBadAddress(badSight(s.did, s.severity, s.device))
			}
			var got []string
			for _, i := range e.incidents() {
				got = append(got, fmt.Sprintf("%s/%t/%t/%d", i.Title, i.Attempt, i.LookedUp, i.Count))
			}
			if !slices.Equal(got, x.want) {
				t.Fatalf("got %q, want %q", got, x.want)
			}
		})
	}
}

// Who was told of a lookup is told once more when a device connects after all, at once; an attempt that was blocked only changes the
// words. A person who acknowledged the lookup has not seen either: the incident is new again.
func TestAConnectionAfterALookupIsToldAndIsNewAgain(t *testing.T) {
	t.Parallel()
	const again = `SELECT count(*) FROM core_audit WHERE action = 'notify.incident_status' AND detail = 'new: more than a lookup'`
	for name, x := range map[string]struct {
		did, device string
		waiting     bool // the first message has not gone yet
		want        int
	}{
		"the same device":         {"connected to", "pc-1", false, 1},
		"another device":          {"connected to", "pc-2", false, 1},
		"before the message":      {"connected to", "pc-1", true, 1},
		"another, before it":      {"connected to", "pc-2", true, 1},
		"an attempt":              {"tried to reach", "pc-1", false, 0},
		"an attempt, before it":   {"tried to reach", "pc-1", true, 1},
		"only the same once more": {"looked up", "pc-1", false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := logBench(t)
			seen := 0
			e.pubBadAddress(badSight("looked up", "high", "pc-1"))
			if !x.waiting {
				wantMessages(t, e.told(&seen), 1, "pc-1 looked up bad.example")
			}
			e.acknowledge(e.only().ID)
			e.clock.Add(time.Minute)
			e.pubBadAddress(badSight(x.did, "high", x.device))
			got := e.told(&seen)
			wantMessages(t, got, x.want)
			for _, m := range got {
				if !strings.Contains(m, x.device+" "+x.did+" bad.example") || strings.Contains(m, "looked up") {
					t.Errorf("the message: %s", m)
				}
			}
			rows, status := 1, notify.StatusNew
			if x.did == "looked up" {
				rows, status = 0, notify.StatusAcknowledged
			}
			if n := e.count(again); n != rows || e.only().Status != status {
				t.Errorf("%d audit rows, status %s", n, e.only().Status)
			}
			e.clock.Add(2 * time.Hour)
			e.pubBadAddress(badSight(x.did, "high", x.device))
			wantMessages(t, e.told(&seen), 0)
		})
	}
}

// The lookup of a second device waits ten minutes for others to go with it. A connection does not wait for that: one message says it at
// once, with the devices and the address that were waiting, and none follows.
func TestAConnectionDoesNotWaitForThePauseOfALaterDevice(t *testing.T) {
	t.Parallel()
	for name, connects := range map[string]string{"the first device": "pc-1", "the waiting device": "pc-2", "a third": "pc-3"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := logBench(t)
			seen := 0
			e.pubBadAddress(badSight("looked up", "high", "pc-1"))
			wantMessages(t, e.told(&seen), 1, "pc-1 looked up bad.example")
			e.pubBadAddress(badSight("looked up", "high", "pc-2"))
			unknown := badSight("looked up", "high", "192.0.2.77")
			unknown["devices"], unknown["src_ip"] = devicesOf(), "192.0.2.77"
			e.pubBadAddress(unknown)
			wantMessages(t, e.told(&seen), 0)
			e.pubBadAddress(badSight("connected to", "high", connects))
			wantMessages(t, e.told(&seen), 1, connects+" connected to bad.example", "pc-2", "Also from 192.0.2.77.")
			e.clock.Add(2 * time.Hour)
			wantMessages(t, e.told(&seen), 0)
		})
	}
}

// In quiet hours the connection waits with the words it has, like any other message; a pause that would have ended in them does not hold it
// while they have not begun.
func TestAConnectionIsHeldByQuietHoursOnly(t *testing.T) {
	t.Parallel()
	e := logBench(t) // now is 10:00
	seen := 0
	e.rules(notify.Quiet{Enabled: true, From: "10:05", To: "18:00"})
	e.pubBadAddress(badSight("looked up", "high", "pc-1"))
	wantMessages(t, e.told(&seen), 1)
	e.pubBadAddress(badSight("looked up", "high", "pc-2")) // due in the quiet hours
	e.pubBadAddress(badSight("connected to", "high", "pc-2"))
	wantMessages(t, e.told(&seen), 1, "pc-2 connected to bad.example")
	e.clock.Add(9 * time.Hour)
	wantMessages(t, e.told(&seen), 0)
}

// A device that only looked a name up is not named by a message that says a device connected, nor the reverse.
func TestADeviceThatOnlyLookedUpIsNotAddedToAMessageAboutAConnection(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	seen := 0
	e.pubBadAddress(badSight("connected to", "high", "pc-1"))
	e.pubBadAddress(badSight("looked up", "high", "pc-2"))
	e.pubBadAddress(badSight("connected to", "high", "pc-3"))
	e.clock.Add(10 * time.Minute)
	got := e.told(&seen)
	wantMessages(t, got, 2)
	for _, m := range got {
		look := strings.Contains(m, "looked up")
		if strings.Contains(m, "pc-2") != look || strings.Contains(m, "pc-1") == look || strings.Contains(m, "pc-3") == look {
			t.Errorf("a message names a device its words do not hold for: %s", m)
		}
	}
}

// A lookup and an attempt of one destination are both open once a person reopened the lookup: a repeat joins the attempt, and the event is
// not lost to the merge key they would share.
func TestARepeatJoinsTheAttemptBesideAReopenedLookup(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	e.pubBadAddress(badSight("looked up", "high", "pc-1"))
	look := e.only().ID
	e.handle(look, notify.StatusResolved)
	e.clock.Add(time.Minute)
	e.pubBadAddress(badSight("tried to reach", "high", "pc-1"))
	e.handle(look, notify.StatusNew)
	e.clock.Add(time.Minute)
	e.pubBadAddress(badSight("tried to reach", "high", "pc-1"))
	e.pubBadAddress(badSight("looked up", "critical", "pc-1"))
	if i := e.detail(look); !i.LookedUp || i.Count != 1 {
		t.Errorf("the lookup: %+v", i)
	}
	if n := e.count(`SELECT count(*) FROM notify_incident WHERE attempt = 1 AND looked_up = 0 AND count = 3 AND severity = 'critical'`); n != 1 {
		t.Errorf("the attempt did not count the repeats: %+v", e.incidents())
	}
}

func TestOnlyABadAddressIsALookupAndNeverAnAttemptToo(t *testing.T) {
	t.Parallel()
	e := logBench(t)
	both := badSight("tried to reach", "high", "pc-1")
	both["looked_up"] = true // an event that says both is an attempt
	e.pubBadAddress(both)
	if i := e.only(); !i.Attempt || i.LookedUp {
		t.Fatalf("blocked and looked up: %+v", i)
	}
	for name, in := range map[string]notify.IncidentInput{
		"a trap": {Kind: notify.IncidentTrap, LookedUp: true}, "both": {Kind: notify.IncidentBadAddress, Attempt: true, LookedUp: true},
	} {
		in.Title, in.Severity, in.Link = "t", notify.High, "/x"
		if _, _, err := e.svc.OpenIncident(e.ctx(), in); !errors.Is(err, notify.ErrInvalidNotice) {
			t.Errorf("%s = %v, want ErrInvalidNotice", name, err)
		}
	}
}

// The incidents of before the column are told by the title the logs module gave them.
func TestMigrationMarksTheLookupsABoxAlreadyHas(t *testing.T) {
	t.Parallel()
	ctx, db := t.Context(), storetest.New(t)
	if err := store.MigrateTo(ctx, db, "notify", notify.Migrations, 12); err != nil {
		t.Fatal(err)
	}
	for id, x := range map[string]struct {
		kind, title string
		attempt     int
	}{
		"in-look":    {"bad_address", "PC-1 (192.0.2.5) looked up bad.example, which a threat feed lists", 0},
		"in-connect": {"bad_address", "PC-1 (192.0.2.5) connected to bad.example, which a threat feed lists", 0},
		"in-attempt": {"bad_address", "PC-1 (192.0.2.5) tried to reach bad.example (blocked by FW), which a threat feed lists", 1},
		"in-other":   {"log_anomaly", "FW looked up x, which a threat feed lists", 0},
	} {
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO notify_incident (id, kind, attempt, title, link, severity, what, action, first_seen, last_seen, dedupe_key)
				VALUES (?, ?, ?, ?, '/logs', 'medium', 'w', 'a', '2026-12-29T03:20:03.000Z', '2026-12-29T03:20:03.000Z', printf('%064d', length(?)))`, id, x.kind, x.attempt, x.title, x.title)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// migrates on purpose: the migration runs onto rows the test put there first
	if err := store.Migrate(ctx, db, "notify", notify.Migrations); err != nil {
		t.Fatal(err)
	}
	var marked string
	if err := db.Reader().QueryRowContext(ctx, `SELECT group_concat(id) FROM notify_incident WHERE looked_up = 1`).Scan(&marked); err != nil || marked != "in-look" {
		t.Fatalf("marked %q %v", marked, err)
	}
}
