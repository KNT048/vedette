package agentintake_test

import (
	"testing"
	"time"
)

// nodeOf is the id of the node enrolled with the token (one per token in these tests).
func (w *world) nodeOf(token string) string {
	w.t.Helper()
	var id string
	if err := w.db.Reader().QueryRowContext(w.t.Context(), `SELECT id FROM intake_osquery_nodes WHERE token_id = ?`, token).Scan(&id); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// agentKey is the agent the inventory binds the device to, "" when none.
func (w *world) agentKey(device string) string {
	w.t.Helper()
	var key string
	if err := w.db.Reader().QueryRowContext(w.t.Context(), `SELECT coalesce(agent_key, '') FROM inv_asset WHERE id = ?`, device).Scan(&key); err != nil {
		w.t.Fatal(err)
	}
	return key
}

// askedOn is the number of nodes with this id that hold an ask.
func (w *world) askedOn(node string) int {
	w.t.Helper()
	return w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE id = ? AND report_asked_at IS NOT NULL`, node)
}

// INV-23 with INV-25's replaced record: a machine installed again under another token keeps its device bound to its first node, which
// never calls again. "Ask the agent now" reaches the node that calls the box now (the newer record of the same source address), the
// device page shows that node's ask, its list answers it, and the cooldown is that node's.
func TestContract_INV23_AskReachesTheMachineEnrolledAgain(t *testing.T) {
	w := newWorld(t)
	firstID, first := w.token("first", 7)
	oldKey := w.enroll(first, "srv-1", peerA)
	w.post("/intake/osquery/log", peerA, fullLog(oldKey))
	d, ok := w.device(peerA)
	if !ok {
		t.Fatal("no device")
	}
	path := "/inventory/agents/devices/" + d.ID + "/report"
	w.clock.Advance(20 * time.Minute) // the install script stopped the old agent and enrolled it again under a new token

	secondID, second := w.token("second", 7)
	newKey := w.enroll(second, "srv-1", peerA)
	w.post("/intake/osquery/log", peerA, fullLog(newKey)) // the new node's first report: bound to the same address, the same device
	w.clock.Advance(61 * time.Minute)                     // past its first-report hour
	oldID, newID := w.nodeOf(firstID), w.nodeOf(secondID)
	if got, n := w.agentKey(d.ID), w.deviceCount(); got != "osquery:"+oldID || n != 1 {
		t.Fatalf("binding %q on %d devices; want the first node on one device", got, n)
	}
	wantIntervals(t, "before the ask", w.intervals(newKey), hourly)

	r := w.req("operator", "POST", path)
	if r.code != 200 || r.body["agent"] != "osquery" || r.body["asked_at"] == nil {
		t.Fatalf("ask: %d %s", r.code, r.raw)
	}
	if w.askedOn(newID) != 1 || w.askedOn(oldID) != 0 {
		t.Fatalf("ask on the new node %d, on the replaced one %d", w.askedOn(newID), w.askedOn(oldID))
	}
	if n := w.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.agent_report_now' AND target = ? AND detail = ?`, d.ID, "osquery node "+newID); n != 1 {
		t.Fatalf("audit rows naming the new node: %d", n)
	}
	got := w.intervals(newKey)
	wantIntervals(t, "the new node, asked: software", got, softwareQueries)
	wantIntervals(t, "the new node, asked: the rest", got, otherQueries)
	if g := w.req("viewer", "GET", path); g.code != 200 || g.body["asked_at"] != r.body["asked_at"] || g.body["state"] != "reporting" {
		t.Fatalf("GET while open: %d %s", g.code, g.raw)
	}

	// The new node's list answers the ask, and the next ask waits for the new node's cooldown.
	w.clock.Advance(time.Minute)
	w.post("/intake/osquery/log", peerA, fullLog(newKey))
	if g := w.req("viewer", "GET", path); g.code != 200 || g.body["asked_at"] != nil || g.body["ask_again_at"] == nil {
		t.Fatalf("GET after the new node's list: %d %s", g.code, g.raw)
	}
	wantIntervals(t, "the new node, answered", w.intervals(newKey), hourly)
	if p := w.req("operator", "POST", path); p.code != 429 || p.errCode() != "rate_limited" {
		t.Fatalf("ask again at once: %d %s", p.code, p.raw)
	}
	// The replaced record would never have been asked, even if its key called again.
	wantIntervals(t, "the replaced node", w.intervals(oldKey), hourly)
	if w.askedOn(oldID) != 0 {
		t.Fatal("the replaced node holds an ask")
	}
}

// INV-23 after a repair (the same token): the box replaces the record and releases the device, which has no agent of this box until
// the new node's first report binds it; then the ask reaches the new node. Unchanged by the rule above.
func TestContract_INV23_AskAfterARepairUnderTheSameToken(t *testing.T) {
	w := newWorld(t)
	tokenID, secret := w.token("srv", 7)
	oldKey := w.enroll(secret, "srv-1", peerA)
	w.post("/intake/osquery/log", peerA, fullLog(oldKey))
	d, ok := w.device(peerA)
	if !ok {
		t.Fatal("no device")
	}
	path := "/inventory/agents/devices/" + d.ID + "/report"
	w.clock.Advance(20 * time.Minute)

	newKey := w.enroll(secret, "srv-1", peerA)
	if r := w.post("/intake/osquery/config", peerA, map[string]any{"node_key": oldKey}); !r.invalid() {
		t.Fatalf("the replaced key still works: %d %s", r.code, r.raw)
	}
	if g := w.req("viewer", "GET", path); g.code != 200 || g.body["agent"] != "none" {
		t.Fatalf("GET before the new node reported: %d %s", g.code, g.raw)
	}
	if p := w.req("operator", "POST", path); p.code != 409 || p.errCode() != "cannot_ask" {
		t.Fatalf("ask before the new node reported: %d %s", p.code, p.raw)
	}

	w.post("/intake/osquery/log", peerA, fullLog(newKey))
	w.clock.Advance(61 * time.Minute)
	node := w.nodeOf(tokenID)
	if dd, ok := w.device(peerA); !ok || dd.ID != d.ID || w.agentKey(d.ID) != "osquery:"+node {
		t.Fatalf("device %v %q bound to %q, want %q bound to the new node", ok, dd.ID, w.agentKey(d.ID), d.ID)
	}
	if r := w.req("operator", "POST", path); r.code != 200 || r.body["asked_at"] == nil {
		t.Fatalf("ask: %d %s", r.code, r.raw)
	}
	if w.askedOn(node) != 1 || w.count(`SELECT count(*) FROM intake_osquery_nodes`) != 1 {
		t.Fatal("the ask is not on the one node")
	}
	wantIntervals(t, "asked", w.intervals(newKey), softwareQueries)
}

// INV-23 and INV-25: whether a device can be asked is the node that calls the box now. A package reporter older than the box's that
// took over is refused (nothing written); an up-to-date reporter that took over from an outdated one is asked, and its next run reads
// the ask.
func TestContract_INV23_TheNodeThatTookOverDecidesTheAsk(t *testing.T) {
	setup := func(t *testing.T, oldVersion, newVersion string) (w *world, path, oldID, newID, newKey string) {
		t.Helper()
		w = newWorld(t)
		firstID, first := w.token("first", 7)
		oldKey := w.enrollReporter(first, "alpine-router", "alpine")
		if oldVersion != "" {
			w.reporterConfig(oldKey, oldVersion)
		}
		w.post("/intake/osquery/log", peerA, alpineReport(oldKey))
		d, ok := w.device(peerA)
		if !ok {
			t.Fatal("no device")
		}
		w.clock.Advance(20 * time.Minute)
		secondID, second := w.token("second", 7)
		newKey = w.enrollReporter(second, "alpine-router", "alpine")
		if newVersion != "" {
			w.reporterConfig(newKey, newVersion)
		}
		w.post("/intake/osquery/log", peerA, alpineReport(newKey))
		oldID, newID = w.nodeOf(firstID), w.nodeOf(secondID)
		if got := w.agentKey(d.ID); got != "osquery:"+oldID {
			t.Fatalf("binding %q, want the first node", got)
		}
		return w, "/inventory/agents/devices/" + d.ID + "/report", oldID, newID, newKey
	}
	t.Run("an outdated reporter took over", func(t *testing.T) {
		w, path, oldID, newID, _ := setup(t, "2", "")
		if g := w.req("viewer", "GET", path); g.code != 200 || g.body["outdated"] != true {
			t.Fatalf("GET: %d %s", g.code, g.raw)
		}
		if p := w.req("operator", "POST", path); p.code != 409 || p.errCode() != "reporter_outdated" {
			t.Fatalf("ask: %d %s", p.code, p.raw)
		}
		if w.askedOn(oldID)+w.askedOn(newID) != 0 {
			t.Fatal("a refused ask was recorded")
		}
	})
	t.Run("an up-to-date reporter took over from an outdated one", func(t *testing.T) {
		w, path, oldID, newID, newKey := setup(t, "", "2")
		if p := w.req("operator", "POST", path); p.code != 200 || p.body["outdated"] != false || p.body["asked_at"] == nil {
			t.Fatalf("ask: %d %s", p.code, p.raw)
		}
		if w.askedOn(newID) != 1 || w.askedOn(oldID) != 0 {
			t.Fatalf("ask on the new node %d, on the replaced one %d", w.askedOn(newID), w.askedOn(oldID))
		}
		w.clock.Advance(5 * time.Minute)
		wantIntervals(t, "the new reporter's next run", w.reporterConfig(newKey, "2"), map[string]float64{"deb_packages": 60, "kernel_info": 60, "os_version": 3600})
	})
}
