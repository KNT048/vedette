package agentintake_test

import (
	"testing"
	"time"
)

// nodeByID is the node of GET /inventory/agents with this id.
func nodeByID(t *testing.T, nodes []map[string]any, id string) map[string]any {
	t.Helper()
	for _, n := range nodes {
		if n["id"] == id {
			return n
		}
	}
	t.Fatalf("no node %s in %v", id, nodes)
	return nil
}

// wantLink checks which record the agents list says replaced the node and which device it reads (nil = null; both fields present).
func wantLink(t *testing.T, what string, n map[string]any, replacedBy, device any) {
	t.Helper()
	_, hasBy := n["replaced_by"]
	_, hasDevice := n["device_id"]
	if !hasBy || !hasDevice || n["replaced_by"] != replacedBy || n["device_id"] != device {
		t.Fatalf("%s: replaced_by %v, device_id %v; want %v, %v (%v)", what, n["replaced_by"], n["device_id"], replacedBy, device, n)
	}
}

// INV-25 (a): each node of the agents list says which record replaced it and which inventory device it reads, so the Agents tab shows
// one row per machine from what the box saw, not from the names machines give.
func TestContract_INV25_NodesSayWhatReplacedThemAndTheirDevice(t *testing.T) {
	t.Run("enrolled again under another token", func(t *testing.T) {
		w := newWorld(t)
		firstID, first := w.token("first", 7)
		w.post("/intake/osquery/log", peerA, fullLog(w.enroll(first, "srv-1", peerA)))
		d, ok := w.device(peerA)
		if !ok {
			t.Fatal("no device")
		}
		w.clock.Advance(20 * time.Minute) // the install script stopped the old agent
		secondID, second := w.token("second", 7)
		w.post("/intake/osquery/log", peerA, fullLog(w.enroll(second, "srv-1", peerA)))
		oldID, newID := w.nodeOf(firstID), w.nodeOf(secondID)
		if got := w.agentKey(d.ID); got != "osquery:"+oldID {
			t.Fatalf("binding %q, want the first node", got)
		}
		nodes := w.nodeList()
		wantLink(t, "the first record", nodeByID(t, nodes, oldID), newID, d.ID)
		wantLink(t, "the record that replaced it", nodeByID(t, nodes, newID), nil, d.ID)
	})
	t.Run("installed again under the same token", func(t *testing.T) {
		w := newWorld(t)
		tokID, secret := w.token("servers", 7)
		w.post("/intake/osquery/log", peerA, fullLog(w.enroll(secret, "srv-1", peerA)))
		d, ok := w.device(peerA)
		if !ok {
			t.Fatal("no device")
		}
		w.clock.Advance(20 * time.Minute)
		key := w.enroll(secret, "srv-1", peerA) // the box deletes the old record and releases its device
		nodes := w.nodeList()
		if len(nodes) != 1 {
			t.Fatalf("nodes: %v", nodes)
		}
		wantLink(t, "before its first report", nodes[0], nil, nil)
		w.post("/intake/osquery/log", peerA, fullLog(key))
		wantLink(t, "after its first report", nodeByID(t, w.nodeList(), w.nodeOf(tokID)), nil, d.ID)
	})
	t.Run("not bound", func(t *testing.T) {
		w := newWorld(t)
		tokID, secret := w.token("servers", 7)
		key := w.enroll(secret, "srv-1", peerA)
		w.post("/intake/osquery/log", "198.51.100.7", fullLog(key)) // from an address it does not declare (NAT): nothing is bound
		w.clock.Advance(20 * time.Minute)
		laterID, later := w.token("later", 7)
		w.enroll(later, "srv-1", peerA) // a newer record of the same name that has not reported: unbound too
		nodes := w.nodeList()
		if len(nodes) != 2 {
			t.Fatalf("nodes: %v", nodes)
		}
		wantLink(t, "the unbound node", nodeByID(t, nodes, w.nodeOf(tokID)), nil, nil)
		wantLink(t, "the newer unbound node", nodeByID(t, nodes, w.nodeOf(laterID)), nil, nil)
	})
	t.Run("two machines with one name", func(t *testing.T) {
		w := newWorld(t)
		idA, tokA := w.token("a", 7)
		idB, tokB := w.token("b", 7)
		const peerB, macB = "192.0.2.11", "52:54:00:aa:bb:78"
		w.report(w.enroll(tokA, "ubuntu", peerA), peerA, macA)
		w.clock.Advance(20 * time.Minute)
		w.report(w.enroll(tokB, "ubuntu", peerB), peerB, macB)
		dA, okA := w.device(peerA)
		dB, okB := w.device(peerB)
		if !okA || !okB || dA.ID == dB.ID {
			t.Fatalf("devices %v %v", dA.ID, dB.ID)
		}
		nodes := w.nodeList()
		wantLink(t, "machine A", nodeByID(t, nodes, w.nodeOf(idA)), nil, dA.ID)
		wantLink(t, "machine B", nodeByID(t, nodes, w.nodeOf(idB)), nil, dB.ID)
	})
}

// INV-25: DHCP gives the address of a machine that was switched off to another machine, which enrols with its own token. The address
// alone is not the machine: the newcomer's card differs, so it replaces nothing and does not take the device. The switched-off
// machine keeps its own link (its re-enrolment is still what replaced its first record), and its device page reads that newest record
// of its own and says quiet.
func TestAgentAddressReusedByDHCPIsNoReplacement(t *testing.T) {
	w := newWorld(t)
	firstID, first := w.token("first", 7)
	w.post("/intake/osquery/log", peerA, fullLog(w.enroll(first, "srv-1", peerA)))
	d, ok := w.device(peerA)
	if !ok {
		t.Fatal("no device")
	}
	w.clock.Advance(20 * time.Minute)
	againID, again := w.token("again", 7)
	w.post("/intake/osquery/log", peerA, fullLog(w.enroll(again, "srv-1", peerA))) // the same machine enrolled again: same address and card
	lastCall := w.clock.Now()

	w.clock.Advance(4 * time.Hour) // switched off past three of its hourly report schedule; its lease runs out
	otherID, other := w.token("other", 7)
	const macB = "52:54:00:aa:bb:78"
	otherKey := w.enroll(other, "web-7", peerA)
	w.report(otherKey, peerA, macB) // another machine at the address DHCP gave it
	w.refresh(otherKey)

	oldID, againNode, otherNode := w.nodeOf(firstID), w.nodeOf(againID), w.nodeOf(otherID)
	nodes := w.nodeList()
	wantLink(t, "the first record", nodeByID(t, nodes, oldID), againNode, d.ID)
	wantLink(t, "the machine enrolled again", nodeByID(t, nodes, againNode), nil, d.ID)
	if s := nodeByID(t, nodes, againNode)["state"]; s != "quiet" {
		t.Fatalf("the switched-off machine: %v", s)
	}
	if n := nodeByID(t, nodes, otherNode); n["replaced_by"] != nil || n["device_id"] == d.ID || n["state"] != "reporting" {
		t.Fatalf("the machine at the reused address: %v", n)
	}
	b := w.req("viewer", "GET", "/inventory/agents/devices/"+d.ID+"/report").body
	if seen, _ := b["last_seen"].(string); b["state"] != "quiet" || !sameInstant(t, seen, lastCall) {
		t.Fatalf("device page of the switched-off machine (last call %v): %v", lastCall, b)
	}
}

// INV-25: a record that still calls after a newer record of the same address and card enrolled is a live agent, never one left to remove:
// a holder of another token that enrols from the machine's address and declares its card replaces nothing while the machine's own agent
// calls, and the device stays read from the machine's own agent.
func TestAgentThatStillCallsIsNotReplaced(t *testing.T) {
	w := newWorld(t)
	liveID, live := w.token("servers", 7)
	liveKey := w.enroll(live, "srv-1", peerA)
	w.post("/intake/osquery/log", peerA, fullLog(liveKey))
	d, ok := w.device(peerA)
	if !ok {
		t.Fatal("no device")
	}
	w.clock.Advance(5 * time.Minute)
	otherID, other := w.token("other", 7)
	w.report(w.enroll(other, "srv-1", peerA), peerA, macA) // the same address and card, while the machine's agent runs
	w.refresh(liveKey)                                      // the machine's own agent calls after the newer record enrolled

	nodes := w.nodeList()
	liveNode := nodeByID(t, nodes, w.nodeOf(liveID))
	if liveNode["state"] != "reporting" {
		t.Fatalf("the live agent: %v", liveNode)
	}
	wantLink(t, "the live agent", liveNode, nil, d.ID)
	wantLink(t, "the newer record", nodeByID(t, nodes, w.nodeOf(otherID)), nil, nil)
	b := w.req("viewer", "GET", "/inventory/agents/devices/"+d.ID+"/report").body
	if seen, _ := b["last_seen"].(string); b["state"] != "reporting" || !sameInstant(t, seen, w.clock.Now()) {
		t.Fatalf("device page: %v", b)
	}
}
