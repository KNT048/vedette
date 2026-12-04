package notify_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/notify"
)

// notifyTables is every row of the module's tables, as text: two states of the module compare equal when nothing was written between.
func notifyTables(e *env) string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'notify\_%' ESCAPE '\' ORDER BY name`)
	if err != nil {
		e.t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			e.t.Fatal(err)
		}
		tables = append(tables, n)
	}
	_ = rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		r, err := e.db.Reader().QueryContext(e.ctx(), `SELECT * FROM `+tb+` ORDER BY 1`) //nolint:gosec // a table name read from the schema above
		if err != nil {
			e.t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				e.t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %v\n", tb, vals)
		}
		_ = r.Close()
	}
	return b.String()
}

// notify's reader of the event log is durable: an event may be handed to it twice (a restart before its place was stored, a retry
// after a later write of the handler failed). Every kind of event it reads, handed again, changes nothing: the notices are keyed by
// the finding and the event (dated by the event's time), and the handlers that count (an incident's count, a first-run summary, the
// devices of a new-device summary) claim the event in their write.
func TestEveryEventHandedTwiceHasTheEffectOfOne(t *testing.T) {
	live := &liveFindings{}
	live.at("f-1", 2, qnap)
	live.at("f-2", 2, qnap)
	live.at("f-3", 2, qnap)
	e := newEnv(t, func(c *notify.Config) { c.Findings = live; c.Devices = fakeDevices{"a1": "PC-01", "a2": "NAS-01"} })
	e.telegram(notify.Low)
	e.plain()
	e.firstRunAt(e.clock.Now()) // the first discovery: new devices go into one summary that counts them
	e.svc.Subscribe(e.bus)
	hit := map[string]any{"id": "hit-1", "ts": "2026-11-09T09:59:00Z", "kind": "service", "service": "smb", "src_ip": "10.0.0.7", "label": "FILESRV-OLD"}
	auth := map[string]any{"source": "fw-edge", "target": "auth:192.0.2.7", "title": "A login from 192.0.2.7 was ACCEPTED", "what": "w", "action": "a", "severity": "high"}
	bad := map[string]any{"source": "logs", "target": "ioc:bad.example", "title": "nas-01 connected to bad.example", "what": "w", "action": "a", "severity": "high"}
	if err := e.bus.Publish(e.ctx(),
		eventOf(notify.EventFindingCreated, findings.CreatedEvent{FindingID: "f-1", AssetID: "a-1", CVE: "CVE-2026-100", Severity: findings.SeverityHigh}),
		eventOf(notify.EventUrgencyRaised, rise("f-2", 4, 2, e.clock.Now())),
		eventOf(notify.EventFindingStatusChanged, map[string]any{"finding_id": "f-3", "reason": "matches_again"}),
		eventOf(notify.EventFirstRun, firstRun(e, "f-1", "f-2")),
		eventOf(notify.EventAssetDiscovered, inventory.AssetEvent{AssetID: "a1", Notify: true}),
		eventOf(notify.EventAssetDiscovered, inventory.AssetEvent{AssetID: "a2", Notify: true}),
		eventOf(notify.EventHoneypotHit, hit),
		eventOf(notify.EventHoneypotHit, hit), // a repeat counts on the open incident
		eventOf(notify.EventLogAnomaly, auth),
		eventOf(notify.EventLogBadAddress, bad),
		eventOf(notify.EventIntrusion, intrusion("high", "198.51.100.9 fired Log4j at app-01", "/detection/alerts/ida-1")),
	); err != nil {
		t.Fatal(err)
	}
	once := notifyTables(e)
	if !strings.Contains(once, "notify_incident ") || !strings.Contains(once, "notify_notice ") {
		t.Fatalf("the events made no incident or notice:\n%s", once)
	}
	e.bus.Redeliver(notify.ModuleID)
	e.bus.idle()
	if twice := notifyTables(e); twice != once {
		t.Fatalf("handing every event again changed notify's tables:\nonce:\n%s\ntwice:\n%s", once, twice)
	}
}
