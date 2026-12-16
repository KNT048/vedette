package agentintake_test

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const macCard = "00:f0:4d:00:9d:60" // a burned-in card

// enrolAs enrols a package reporter (no osquery version) of the given host name and platform.
func (w *world) enrolAs(secret, host, platform, remote string) string {
	w.t.Helper()
	body := enrollBody(secret, host)
	body["host_details"] = map[string]any{
		"system_info": map[string]any{"hostname": host},
		"os_version":  map[string]any{"platform": platform, "name": "Alpine"},
	}
	r := w.post("/intake/osquery/enroll", remote, body)
	k, _ := r.body["node_key"].(string)
	if r.code != 200 || r.invalid() || len(k) != 43 {
		w.t.Fatalf("enroll: %d %s", r.code, r.raw)
	}
	return k
}

func (w *world) replacedAudit() int {
	return w.count(`SELECT count(*) FROM core_audit WHERE action = 'inventory.agent_replaced'`)
}

func (w *world) nodeCount() int { return w.count(`SELECT count(*) FROM intake_osquery_nodes`) }

// machineOf enrols the first agent of a machine, reports, and returns its token id, its key and the device.
func (w *world) firstAgent(name, host, platform, mac string) (tok, key, device string) {
	w.t.Helper()
	tok, secret := w.token(name, 30)
	key = w.enrolAs(secret, host, platform, peerA)
	w.report(key, peerA, mac)
	d, ok := w.device(peerA)
	if !ok {
		w.t.Fatal("no device")
	}
	return tok, key, d.ID
}

// The measured case: a machine enrolled again under a new token, its first agent silent for days and still holding the device.
func TestContract_ADeadAgentOfTheSameMachineIsReplacedByTheLiveOne(t *testing.T) {
	w := newWorld(t)
	oldTok, _, dev := w.firstAgent("old", "BN340", "alpine", macCard)
	oldNode := w.nodeOf(oldTok)
	if got := w.agentKey(dev); got != "osquery:"+oldNode {
		t.Fatalf("binding %q, want the first node", got)
	}
	w.clock.Advance(6 * 24 * time.Hour)
	newTok, secret := w.token("new", 30)
	key := w.enrolAs(secret, "BN340", "alpine", peerA)
	if w.nodeCount() != 2 {
		t.Fatalf("nodes before the report: %d", w.nodeCount())
	}
	w.report(key, peerA, macCard)
	newNode := w.nodeOf(newTok)
	if got := w.agentKey(dev); got != "osquery:"+newNode {
		t.Fatalf("binding %q, want the new node %s", got, newNode)
	}
	if w.nodeCount() != 1 || w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE id = ?`, oldNode) != 0 {
		t.Fatalf("the dead node is still there (%d nodes)", w.nodeCount())
	}
	if w.deviceCount() != 1 {
		t.Fatalf("devices: %d", w.deviceCount())
	}
	var detail string
	if err := w.db.Reader().QueryRowContext(t.Context(), `SELECT target || ' | ' || detail FROM core_audit WHERE action = 'inventory.agent_replaced'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(detail, "BN340 | BN340 enrolled again with token \"new\"; its earlier agent, silent since 2026-11-11 08:00 UTC, was replaced") {
		t.Fatalf("audit: %q", detail)
	}
	// Its next report changes nothing.
	w.clock.Advance(time.Hour)
	w.report(key, peerA, macCard)
	if got := w.agentKey(dev); got != "osquery:"+newNode || w.replacedAudit() != 1 {
		t.Fatalf("second report: binding %q, audits %d", got, w.replacedAudit())
	}
}

func TestContract_AnAgentSilentForHoursIsNotReplaced(t *testing.T) {
	w := newWorld(t)
	oldTok, _, dev := w.firstAgent("old", "BN340", "alpine", macCard)
	w.clock.Advance(2 * time.Hour)
	_, secret := w.token("new", 30)
	w.report(w.enrolAs(secret, "BN340", "alpine", peerA), peerA, macCard)
	if got := w.agentKey(dev); got != "osquery:"+w.nodeOf(oldTok) || w.nodeCount() != 2 || w.replacedAudit() != 0 {
		t.Fatalf("binding %q, nodes %d, audits %d", got, w.nodeCount(), w.replacedAudit())
	}
}

// Two agents of one machine that both call (a clone, two tokens) are two live agents: neither is replaced, however long they run.
func TestContract_TwoLiveAgentsOfOneMachineReplaceNothing(t *testing.T) {
	w := newWorld(t)
	oldTok, oldKey, dev := w.firstAgent("old", "BN340", "alpine", macCard)
	_, secret := w.token("clone", 30)
	cloneKey := w.enrolAs(secret, "BN340", "alpine", peerA)
	for range 80 { // more than three days, both calling every hour
		w.clock.Advance(time.Hour)
		w.report(oldKey, peerA, macCard)
		w.report(cloneKey, peerA, macCard)
	}
	if got := w.agentKey(dev); got != "osquery:"+w.nodeOf(oldTok) || w.nodeCount() != 2 || w.replacedAudit() != 0 {
		t.Fatalf("binding %q, nodes %d, audits %d", got, w.nodeCount(), w.replacedAudit())
	}
}

// A box that was down for days has every node silent: the first node to call again must not delete one that has not called yet.
func TestContract_ABoxBackAfterADowntimeReplacesNothing(t *testing.T) {
	w := newWorld(t)
	_, _, dev := w.firstAgent("a", "BN340", "alpine", macCard)
	_, secret := w.token("b", 30)
	keyB := w.enrolAs(secret, "BN340", "alpine", peerA)
	w.report(keyB, peerA, macCard)
	w.clock.Advance(6 * 24 * time.Hour) // the box was down; neither node called
	w.report(keyB, peerA, macCard)
	if w.nodeCount() != 2 || w.replacedAudit() != 0 || w.agentKey(dev) == "" {
		t.Fatalf("nodes %d, audits %d", w.nodeCount(), w.replacedAudit())
	}
}

// Prune adds a downtime to last_seen; the node is judged on its last call.
func TestContract_AShiftedLastSeenDoesNotKeepADeadAgent(t *testing.T) {
	w := newWorld(t)
	oldTok, _, dev := w.firstAgent("old", "BN340", "alpine", macCard)
	w.clock.Advance(6 * 24 * time.Hour)
	w.exec(fmt.Sprintf(`UPDATE intake_osquery_nodes SET last_seen = '%s'`, w.clock.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05.000Z")))
	newTok, secret := w.token("new", 30)
	w.report(w.enrolAs(secret, "BN340", "alpine", peerA), peerA, macCard)
	if got := w.agentKey(dev); got != "osquery:"+w.nodeOf(newTok) || w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE token_id = ?`, oldTok) != 0 {
		t.Fatalf("binding %q", got)
	}
}

func TestContract_AgentsWithoutOneMachineAreNotReplaced(t *testing.T) {
	for name, c := range map[string]struct{ host, platform, mac string }{
		"another platform":      {"BN340", "ubuntu", macCard},
		"another host name":     {"BN341", "alpine", macCard},
		"another card":          {"BN340", "alpine", "00:f0:4d:00:9d:61"},
		"a private card (both)": {"BN340", "alpine", "da:a1:19:00:9d:60"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			first := macCard
			if strings.HasPrefix(c.mac, "da:") {
				first = c.mac
			}
			_, _, dev := w.firstAgent("old", "BN340", "alpine", first)
			before := w.agentKey(dev)
			w.clock.Advance(6 * 24 * time.Hour)
			_, secret := w.token("new", 30)
			w.report(w.enrolAs(secret, c.host, c.platform, peerA), peerA, c.mac)
			if w.agentKey(dev) != before || w.replacedAudit() != 0 || w.count(`SELECT count(*) FROM intake_osquery_nodes WHERE id = ?`, strings.TrimPrefix(before, "osquery:")) != 1 {
				t.Fatalf("binding %q (was %q), audits %d", w.agentKey(dev), before, w.replacedAudit())
			}
		})
	}
}

// The same token enrolling again is the existing replacement: the old node goes at enrolment, the new one binds at its report, no audit line of ours.
func TestContract_ReenrolmentUnderTheSameTokenIsUnchanged(t *testing.T) {
	w := newWorld(t)
	tok, secret := w.token("same", 30)
	w.report(w.enrolAs(secret, "BN340", "alpine", peerA), peerA, macCard)
	d, _ := w.device(peerA)
	w.clock.Advance(6 * 24 * time.Hour)
	key := w.enrolAs(secret, "BN340", "alpine", peerA)
	if w.nodeCount() != 1 || w.agentKey(d.ID) != "" {
		t.Fatalf("nodes %d, binding %q", w.nodeCount(), w.agentKey(d.ID))
	}
	w.report(key, peerA, macCard)
	if got := w.agentKey(d.ID); got != "osquery:"+w.nodeOf(tok) || w.replacedAudit() != 0 {
		t.Fatalf("binding %q, audits %d", got, w.replacedAudit())
	}
}
