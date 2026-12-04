package response_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/events"
	"github.com/knt048/vedette/modules/response"
)

// respTables is every row of the module's tables, as text.
func respTables(e *env) string {
	e.t.Helper()
	rows, err := e.db.Reader().QueryContext(e.ctx(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'resp\_%' ESCAPE '\' ORDER BY name`)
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
			vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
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

// The module's reader of the event log is durable: every event it records, handed again, records nothing more (the triggers are keyed
// by the event: a finding and its rise, a hit's id, a port and its day).
func TestEveryEventHandedTwiceIsRecordedOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.dir.devices["a-nas"] = response.DeviceInfo{ID: "a-nas", Name: "NAS-PHOTOS", IP: "192.168.10.21", Kind: "nas", Approved: true}
	e.dir.devices["a-unk"] = response.DeviceInfo{ID: "a-unk", Name: "192.168.10.157", IP: "192.168.10.157", MAC: "3c:22:fb:10:aa:01", Kind: "iot", Seen: e.clock.Now()}
	e.dir.findings["f1"] = response.FindingInfo{ID: "f1", AssetID: "a-nas", CVE: "CVE-2024-3400", Severity: "critical", Status: "suspected", KEV: true}
	e.svc.Subscribe(e.bus)
	e.must(e.bus.send(context.Background(),
		events.Event{Name: "findings.finding.created", Data: map[string]any{"finding_id": "f1"}},
		events.Event{Name: "findings.finding.urgency_raised", Data: map[string]any{"finding_id": "f1", "to": 2, "at": "2026-11-09T09:00:00.000Z"}},
		events.Event{Name: "inventory.asset.discovered", Data: map[string]any{"asset_id": "a-unk"}},
		events.Event{Name: "honeypot.hit.created", Data: map[string]any{"id": "hit-1", "ts": "2026-11-11T10:00:00.250Z", "kind": "service", "service": "ssh", "port": 22, "src_ip": "192.168.10.107"}},
		events.Event{Name: response.EventPortOpened, Data: response.PortOpenedEvent{TargetID: "xt-abc", Date: "2026-11-12", IP: "203.0.113.10", Port: 8080, Service: "http-alt"}},
	))
	once := respTables(e)
	if !strings.Contains(once, "resp_events ") {
		t.Fatalf("the events recorded nothing:\n%s", once)
	}
	e.bus.Redeliver(response.ModuleID)
	wctx, cancel := context.WithTimeout(e.ctx(), time.Minute)
	defer cancel()
	e.must(e.bus.Idle(wctx))
	if twice := respTables(e); twice != once {
		t.Fatalf("handing every event again changed the module's tables:\nonce:\n%s\ntwice:\n%s", once, twice)
	}
}
