package core_test

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
)

// The box keeps its SPAN card by itself (core INV-25): the host puts its own file back (host INV-8), and core, which alone knows which card
// the person saved, asks the host for it once when the host has nothing to enforce. The host's upkeep is stepped by the test
// (netOpts.stepSpan), the clock is the test's, and SpanTick is called directly.

const spanNetFile = "etc/systemd/network/05-vedette-span.network"

// unmanaged makes the box one whose network is set outside Vedette, with systemd-networkd running and no file for the cards.
// handedOver makes the box one the installer handed the network over on (the host sets the SPAN card with net.apply).
func (e *netEnv) handedOver() { e.m.WriteRoot("var/lib/vedette-install/netplan-handover", "") }

func (e *netEnv) unmanaged() {
	e.m.WriteRoot("etc/netplan/00-installer-config.yaml", "network: {version: 2}\n")
	e.m.WriteRoot("proc/412/comm", "systemd-network\n")
	for _, idx := range []string{"3", "8", "9"} {
		e.m.WriteRoot("run/systemd/netif/links/"+idx, "ADMIN_STATE=unmanaged\n")
	}
}

// saveSpan stores the SPAN setting as an earlier or a later version left it (iface "" = a setting that predates the saved card).
func (e *netEnv) saveSpan(enabled bool, iface string) {
	e.t.Helper()
	v := map[string]any{"enabled": enabled, "extract": map[string]any{"dns": true, "tls_sni": true, "http_host": true, "flows": true, "headers": true},
		"filters": []any{}, "cpu_percent": 25, "memory_mb": 512}
	if iface != "" {
		v["interface"] = iface
	}
	b, _ := json.Marshal(v)
	err := e.env.DB.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), `INSERT INTO core_setting (key, value, updated_at, updated_by) VALUES ('core_network_span', ?, '2026-11-09T12:00:00.000Z', 'admin@acme.example')
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, string(b))
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// tick is one look of core's upkeep, a little later than the last (the host's answer is cached for 6 s).
func (e *netEnv) tick() {
	e.t.Helper()
	e.clock.Advance(7 * time.Second)
	if err := e.nh.SpanTick(e.t.Context()); err != nil {
		e.t.Fatalf("SpanTick returned %v: it must never", err)
	}
}

func (e *netEnv) spanCalls() int { return int(e.fault.spanCalls.Load()) }

func (e *netEnv) details(action string) []string {
	e.t.Helper()
	rows, err := e.env.DB.Reader().QueryContext(e.t.Context(), "SELECT coalesce(detail, '') FROM core_audit WHERE action = ? ORDER BY seq", action)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func (e *netEnv) wantActions(want ...string) {
	e.t.Helper()
	if got := e.actions(); !slices.Equal(got, want) {
		e.t.Fatalf("audit %v, want %v", got, want)
	}
}

// spanOS is span_os of the page, nil when the page says null.
func (e *netEnv) spanOS() map[string]any {
	e.t.Helper()
	e.clock.Advance(7 * time.Second)
	r := e.admin.get("/core/network")
	wantOK(e.t, r, 200)
	m, _ := r.JSON["span_os"].(map[string]any)
	return m
}

func (e *netEnv) wantSpanOS(status, reason, action string) {
	e.t.Helper()
	m := e.spanOS()
	got := func(k string) string { s, _ := m[k].(string); return s }
	if m == nil || got("status") != status || got("reason") != reason || got("action") != action {
		e.t.Fatalf("span_os = %v, want %s/%s/%s", m, status, reason, action)
	}
	for _, k := range []string{"status", "reason", "card", "mac", "since", "action"} {
		if _, ok := m[k]; !ok {
			e.t.Fatalf("span_os has no %q: %v", k, m)
		}
	}
}

func TestNetworkSpanUpkeepRestoresTheSavedCard(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "")          // saved by a version that did not keep the card
	e.sensor.stored("eth1", true) // the sensor knows it
	e.spanAgain()                 // the host has no intent and no file: nothing to enforce
	if _, err := e.m.ReadRoot(spanNetFile); err == nil {
		t.Fatal("the file is there before the upkeep ran")
	}
	e.tick()
	if got := e.spanCalls(); got != 1 {
		t.Fatalf("net.span was called %d times, want 1", got)
	}
	if actors, _ := e.fault.spanActors.Load().([]string); !slices.Equal(actors, []string{"system"}) {
		t.Fatalf("actors %v", actors)
	}
	if f, err := e.m.ReadRoot(spanNetFile); err != nil || !spanFileSets(f, "eth1", "02:00:00:00:00:02") {
		t.Fatalf("the file: %q %v", f, err)
	}
	e.wantActions("network.span_restored")
	if !slices.Contains(e.sensor.told(), "eth1/true") {
		t.Fatalf("the sensor was told %v", e.sensor.told())
	}
	// Two more looks while the host has not looked yet, and one after: nothing more is asked.
	e.tick()
	e.tick()
	e.spanAgain()
	e.tick()
	if got := e.spanCalls(); got != 1 {
		t.Fatalf("net.span was called %d times after more looks", got)
	}
	e.wantActions("network.span_restored")
	e.wantSpanOS("ok", "", "")
	if got := e.details("network.span_restored"); len(got) != 1 || !strings.HasPrefix(got[0], "eth1:") {
		t.Fatalf("detail %v", got)
	}
}

// A second loss is healed too: the record of the first attempt is cleared once the host has looked (not none), so a later none is
// proposed afresh, one net.span and one row per loss, and nothing in between.
func TestNetworkSpanUpkeepHealsASecondLoss(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	e.spanAgain()
	e.tick()
	e.tick()
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d, want 1", e.spanCalls())
	}
	e.spanAgain() // the host has looked: ok
	e.tick()
	e.tick()
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d after the host looked", e.spanCalls())
	}
	// A reinstall that removes the host's state directory too: no intent, no file, status none again.
	e.m.RemoveRoot(spanNetFile)
	if err := os.Remove(filepath.Join(e.m.State, "net-intent.json")); err != nil {
		t.Fatal(err)
	}
	e.spanAgain()
	e.tick()
	if e.spanCalls() != 2 {
		t.Fatalf("calls %d, want one more for the second loss", e.spanCalls())
	}
	e.tick()
	e.tick()
	e.spanAgain()
	e.tick()
	if e.spanCalls() != 2 {
		t.Fatalf("calls %d: the upkeep went on after the second restore", e.spanCalls())
	}
	e.wantActions("network.span_restored", "network.span_restored")
	if _, err := e.m.ReadRoot(spanNetFile); err != nil {
		t.Fatalf("the file is not back: %v", err)
	}
}

// A save that asks the host for nothing (the card is already the one set up) did not give the host an intent, so it must not count as an
// attempt: the upkeep still gives the host the card.
func TestNetworkSpanSaveWithNoHostCallLeavesTheUpkeepArmed(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.spanAgain()
	wantOK(t, e.admin.put("/core/network/span", spanBody(nil)), 200) // net.span: file and intent
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d", e.spanCalls())
	}
	if err := os.Remove(filepath.Join(e.m.State, "net-intent.json")); err != nil { // the intent is lost, the file stays
		t.Fatal(err)
	}
	wantOK(t, e.admin.put("/core/network/span", spanBody(map[string]any{"cpu_percent": 30})), 200)
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d: the card is already set up, the save asks nothing", e.spanCalls())
	}
	e.tick() // the host has not looked since: it still says none
	if e.spanCalls() != 2 {
		t.Fatalf("calls %d: the upkeep did not give the host the card", e.spanCalls())
	}
}

func TestNetworkSpanUpkeepRefusesOnceAndNeverLoops(t *testing.T) {
	t.Parallel()
	t.Run("a card that is not in the box", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		e.unmanaged()
		e.saveSpan(true, "eth9")
		e.spanAgain()
		for range 5 {
			e.tick()
		}
		if e.spanCalls() != 0 {
			t.Fatalf("the host was asked for a card that is not there: %d", e.spanCalls())
		}
		e.wantActions("network.span_restore_failed")
		e.wantSpanOS("card_missing", "", "choose_card")
		if r := e.admin.get("/core/network"); jstr(r, "span", "interface") != "eth9" || jval(r, "span", "enabled") != true || jstr(r, "span_os", "card") != "eth9" {
			t.Fatalf("span = %v, span_os = %v", r.JSON["span"], r.JSON["span_os"])
		}
		// The card appears: one attempt, and it works.
		e.box.eth9.Store(true)
		e.tick()
		e.tick()
		if e.spanCalls() != 1 {
			t.Fatalf("net.span was called %d times after the card appeared, want 1", e.spanCalls())
		}
		e.wantActions("network.span_restore_failed", "network.span_restored")
		if f, err := e.m.ReadRoot(spanNetFile); err != nil || !spanFileSets(f, "eth9", "02:00:00:00:00:09") {
			t.Fatalf("the file: %q %v", f, err)
		}
	})
	t.Run("a card the host refuses", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		e.unmanaged()
		e.box.spanAddr.Store(true) // someone gave the card an address
		e.saveSpan(true, "eth1")
		e.spanAgain()
		for range 5 {
			e.tick()
		}
		if e.spanCalls() != 1 {
			t.Fatalf("net.span was called %d times, want 1", e.spanCalls())
		}
		e.wantActions("network.span_restore_failed")
		e.wantSpanOS("blocked", "has_address", "choose_card")
		// A person fixes it and saves: that, not the upkeep, sets the card up.
		e.box.spanAddr.Store(false)
		wantOK(t, e.admin.put("/core/network/span", spanBody(nil)), 200)
		if e.spanCalls() != 2 {
			t.Fatalf("net.span was called %d times after the save", e.spanCalls())
		}
		e.tick()
		e.spanAgain()
		e.tick()
		if e.spanCalls() != 2 {
			t.Fatalf("the upkeep asked again: %d", e.spanCalls())
		}
	})
}

func TestNetworkSpanUpkeepFailsOpen(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	e.spanAgain()
	e.fault.stateErr.Store(errBox{errors.New("the helper is down")})
	for range 5 {
		e.tick()
	}
	if e.spanCalls() != 0 || len(e.actions()) != 0 || len(e.sensor.told()) != 0 {
		t.Fatalf("an unreadable host changed something: calls %d, audit %v, sensor %v", e.spanCalls(), e.actions(), e.sensor.told())
	}
	e.fault.stateErr.Store(errBox{})

	// A busy host: nothing is recorded, and the next try waits a minute.
	e.fault.spanErr.Store(errBox{&hostclient.Error{Status: 409, Code: api.CodeBusy, Message: "busy"}})
	e.tick()
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d", e.spanCalls())
	}
	e.tick()
	e.tick()
	if e.spanCalls() != 1 {
		t.Fatalf("it asked again within a minute: %d", e.spanCalls())
	}
	e.wantActions()
	e.wantSpanOS("restoring", "", "")
	e.clock.Advance(time.Minute)
	e.tick()
	if e.spanCalls() != 2 {
		t.Fatalf("it did not try again after a minute: %d", e.spanCalls())
	}
	e.fault.spanErr.Store(errBox{})
	e.clock.Advance(time.Minute)
	e.tick()
	e.wantActions("network.span_restored")
	// Ten transient failures in a row end in a refusal, once.
	e2 := newNetEnv(t, netOpts{stepSpan: true})
	e2.unmanaged()
	e2.saveSpan(true, "eth1")
	e2.spanAgain()
	e2.fault.spanErr.Store(errBox{&hostclient.Error{Status: 409, Code: api.CodeBusy, Message: "busy"}})
	for range 12 {
		e2.clock.Advance(time.Minute)
		e2.tick()
	}
	if e2.spanCalls() != 10 {
		t.Fatalf("calls %d, want 10", e2.spanCalls())
	}
	e2.wantActions("network.span_restore_failed")
	e2.wantSpanOS("blocked", "host_error", "reapply") // the host could not be reached: not "undone", and asked again later
	e2.fault.spanErr.Store(errBox{})
	e2.clock.Advance(11 * time.Minute)
	e2.tick()
	e2.wantActions("network.span_restore_failed", "network.span_restored")
}

func TestNetworkSpanUpkeepNeverActs(t *testing.T) {
	t.Parallel()
	t.Run("a box the host manages", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{})
		e.handedOver()
		e.saveSpan(true, "eth1")
		e.tick()
		e.tick()
		if e.spanCalls() != 0 || e.spanOS() != nil {
			t.Fatalf("calls %d, span_os %v", e.spanCalls(), e.spanOS())
		}
	})
	t.Run("SPAN is off or was never chosen", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		e.unmanaged()
		e.saveSpan(false, "eth1") // saved off
		e.spanAgain()
		e.tick()
		e.saveSpan(true, "") // on, but no card anywhere: the sensor listens on nothing
		e.sensor.stored("", false)
		e.tick()
		if e.spanCalls() != 0 || len(e.actions()) != 0 || e.spanOS() != nil {
			t.Fatalf("calls %d, audit %v, span_os %v", e.spanCalls(), e.actions(), e.spanOS())
		}
	})
	t.Run("a change waits for its confirmation", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		wantOK(t, e.admin.put("/core/network/management", nwBody(map[string]any{"confirm": true})), 200) // waits
		e.unmanaged()
		e.saveSpan(true, "eth1")
		e.spanAgain()
		e.tick()
		if e.spanCalls() != 0 {
			t.Fatalf("calls %d", e.spanCalls())
		}
	})
	t.Run("a factory reset runs", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		e.unmanaged()
		e.saveSpan(true, "eth1")
		e.spanAgain()
		if !e.gate.TryBegin() {
			t.Fatal("the gate is shut")
		}
		e.tick()
		e.gate.End()
		if e.spanCalls() != 0 {
			t.Fatalf("calls %d", e.spanCalls())
		}
	})
	t.Run("a person's change is running", func(t *testing.T) {
		t.Parallel()
		e := newNetEnv(t, netOpts{stepSpan: true})
		e.unmanaged()
		e.saveSpan(true, "eth1")
		e.spanAgain()
		e.fault.gate, e.fault.entered = make(chan struct{}), make(chan struct{}, 1)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.admin.put("/core/network/ntp", map[string]any{"mode": "default", "servers": []any{}})
		}()
		<-e.fault.entered
		reads := e.fault.stateCalls.Load()
		e.tick()
		if e.spanCalls() != 0 || e.fault.stateCalls.Load() != reads {
			t.Fatalf("the upkeep went on while a change held the lock: calls %d, reads %d -> %d", e.spanCalls(), reads, e.fault.stateCalls.Load())
		}
		close(e.fault.gate)
		wg.Wait()
	})
}

func TestNetworkSpanUpkeepTellsWhatTheHostDid(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	wantOK(t, e.admin.put("/core/network/span", spanBody(nil)), 200) // a person chose eth1: file and intent
	e.spanAgain()
	e.tick()
	e.wantActions("network.span")
	// Something removes the file: the host puts it back, core writes one row.
	e.m.RemoveRoot(spanNetFile)
	e.spanAgain()
	e.tick()
	e.tick()
	e.wantActions("network.span", "network.span_healed")
	if got := e.details("network.span_healed"); len(got) != 1 || !strings.HasPrefix(got[0], "eth1:") {
		t.Fatalf("detail %v", got)
	}
	e.wantSpanOS("healed", "", "")
	// Again two minutes later: the same story, no second row.
	e.clock.Advance(2 * time.Minute)
	e.m.RemoveRoot(spanNetFile)
	e.spanAgain()
	e.tick()
	e.wantActions("network.span", "network.span_healed")
	// Eleven minutes after the first row: a second one.
	e.clock.Advance(11 * time.Minute)
	e.m.RemoveRoot(spanNetFile)
	e.spanAgain()
	e.tick()
	e.wantActions("network.span", "network.span_healed", "network.span_healed")
	// Core restarts: what it saw is kept, so nothing is written twice.
	e.nh = e.newHandlers(t, netOpts{stepSpan: true})
	e.tick()
	e.wantActions("network.span", "network.span_healed", "network.span_healed")
	// Something keeps removing it: the host stops, and says so once.
	for range 3 {
		e.m.RemoveRoot(spanNetFile)
		e.spanAgain()
		e.tick()
	}
	e.m.RemoveRoot(spanNetFile)
	e.spanAgain()
	e.tick()
	e.tick()
	if n := strings.Count(strings.Join(e.actions(), " "), "network.span_contested"); n != 1 {
		t.Fatalf("audit %v: %d contested rows", e.actions(), n)
	}
	e.wantSpanOS("contested", "", "take_back")
	if _, err := e.m.ReadRoot(spanNetFile); err == nil {
		t.Fatal("the host wrote the file after it said it stopped")
	}

	// Take back control: the file is set up again, the host's count starts over.
	r := e.admin.post("/core/network/span/reapply", nil)
	wantOK(t, r, 200)
	if _, err := e.m.ReadRoot(spanNetFile); err != nil {
		t.Fatalf("Take back control wrote no file: %v", err)
	}
	if !slices.Contains(e.actions(), "network.span_reapply") {
		t.Fatalf("audit %v", e.actions())
	}
	e.spanAgain()
	e.wantSpanOS("ok", "", "")
}

func TestNetworkSpanUpkeepSensorFollowsTheHost(t *testing.T) {
	t.Parallel()
	for _, saved := range []bool{true, false} {
		t.Run(map[bool]string{true: "SPAN saved on", false: "SPAN saved off"}[saved], func(t *testing.T) {
			t.Parallel()
			e := newNetEnv(t, netOpts{stepSpan: true})
			e.unmanaged()
			wantOK(t, e.admin.put("/core/network/span", spanBody(map[string]any{"enabled": saved})), 200)
			e.spanAgain()
			e.tick()
			before := e.sensor.told()
			e.box.renamed.Store(true) // the card that was eth1 is eth5 now
			e.spanAgain()             // the host finds it by its address: its file matches the card by that address (an older file named eth1 is written for eth5)
			if f, _ := e.m.ReadRoot(spanNetFile); !spanFileSets(f, "eth5", "02:00:00:00:00:02") {
				t.Fatalf("the host did not follow the card: %q", f)
			}
			e.tick()
			got := e.sensor.told()
			if !saved {
				if !slices.Equal(got, before) {
					t.Fatalf("a SPAN that is saved off told the sensor %v", got[len(before):])
				}
				return
			}
			if len(got) != len(before)+1 || got[len(got)-1] != "eth5/true" {
				t.Fatalf("the sensor was told %v", got)
			}
			if r := e.admin.get("/core/network"); jstr(r, "span", "interface") != "eth5" {
				t.Fatalf("span = %v", r.JSON["span"])
			}
		})
	}
}

func TestNetworkGetShowsTheSavedSpanChoice(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "")
	e.sensor.stored("eth1", true)
	e.spanAgain()
	r := e.admin.get("/core/network") // the file is gone: the page still shows what was saved
	wantOK(t, r, 200)
	if jval(r, "span", "enabled") != true || jstr(r, "span", "interface") != "eth1" {
		t.Fatalf("span = %v", r.JSON["span"])
	}
	if jval(r, "span_status", "interface") != nil {
		t.Fatalf("span_status = %v: no card is set up now", r.JSON["span_status"])
	}
	e.wantSpanOS("restoring", "", "")
	// Saving the form as it loaded sets the card up and keeps SPAN on.
	body := r.JSON["span"].(map[string]any)
	wantOK(t, e.admin.put("/core/network/span", body), 200)
	if f, err := e.m.ReadRoot(spanNetFile); err != nil || !spanFileSets(f, "eth1", "02:00:00:00:00:02") {
		t.Fatalf("the file: %q %v", f, err)
	}
	r = e.admin.get("/core/network")
	if jval(r, "span", "enabled") != true || jstr(r, "span_status", "interface") != "eth1" {
		t.Fatalf("after the save: span = %v, span_status = %v", r.JSON["span"], r.JSON["span_status"])
	}

	// The saved card is unplugged: saving it asks the host for nothing and keeps the choice.
	e2 := newNetEnv(t, netOpts{stepSpan: true})
	e2.unmanaged()
	e2.saveSpan(true, "eth9")
	e2.spanAgain()
	wantOK(t, e2.admin.put("/core/network/span", spanBody(map[string]any{"interface": "eth9"})), 200)
	if e2.spanCalls() != 0 {
		t.Fatalf("the host was asked for a card that is not there")
	}
	if got := e2.details("network.span"); len(got) != 1 || got[0] != "on, eth9 (not in the box now), 1 filters" {
		t.Fatalf("detail %v", got)
	}
	if r := e2.admin.get("/core/network"); jstr(r, "span", "interface") != "eth9" || jval(r, "span", "enabled") != true {
		t.Fatalf("span = %v", r.JSON["span"])
	}
	// A card that was never saved and is not there is still refused.
	wantStatus(t, e2.admin.put("/core/network/span", spanBody(map[string]any{"interface": "eth7"})), 400, "bad_interface")
}

func TestNetworkSpanReapply(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	wantStatus(t, e.admin.post("/core/network/span/reapply", nil), 409, "span_not_saved")
	e.saveSpan(true, "eth9")
	wantStatus(t, e.admin.post("/core/network/span/reapply", nil), 409, "span_card_missing")
	if msg := jstr(e.admin.post("/core/network/span/reapply", nil), "error", "message"); msg != "eth9 is not in the box. Choose another card." {
		t.Fatalf("message %q", msg)
	}
	wantStatus(t, e.viewer.post("/core/network/span/reapply", nil), 403, "forbidden")
	wantStatus(t, e.oper.post("/core/network/span/reapply", nil), 403, "forbidden")
	e.saveSpan(true, "eth1")
	wantOK(t, e.admin.post("/core/network/span/reapply", nil), 200)
	if _, err := e.m.ReadRoot(spanNetFile); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.actions(), "network.span_reapply") {
		t.Fatalf("audit %v", e.actions())
	}
	// A box the host manages has nothing to set up here.
	m := newNetEnv(t, netOpts{})
	m.handedOver()
	m.saveSpan(true, "eth1")
	wantStatus(t, m.admin.post("/core/network/span/reapply", nil), 409, "span_network_managed")
}

// spanFileSets says whether the host's SPAN file sets card: by its name (format 0, an earlier release's text) or by its address mac
// (format 1, what the host writes now).
func spanFileSets(f, card, mac string) bool {
	return strings.Contains(f, "\nName="+card+"\n") || strings.Contains(f, "\nMACAddress="+mac+"\n") || strings.Contains(f, "\nPermanentMACAddress="+mac+"\n")
}
