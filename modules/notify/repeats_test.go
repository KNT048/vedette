package notify_test

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/notify"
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
	e.handle(e.only().ID, notify.StatusAcknowledged)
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

func (e *env) handle(id string, status notify.IncidentStatus) {
	e.t.Helper()
	if _, err := e.svc.HandleIncident(e.ctx(), "it@acme.example", id, status, ""); err != nil {
		e.t.Fatal(err)
	}
}
