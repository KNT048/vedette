package core_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// What Vedette does with the box's own connection, as GET /core/network and the network step say it, and the files changed outside
// Vedette: one audit row per change, Keep and Restore (S-CORE-8).

func managedOf(t *testing.T, e *netEnv) map[string]any {
	t.Helper()
	e.clock.Advance(7 * time.Second) // past core's cache of the host's state
	r := e.admin.get("/core/network")
	wantOK(t, r, 200)
	m, _ := r.JSON["managed"].(map[string]any)
	if m == nil {
		t.Fatalf("managed = %v", r.JSON["managed"])
	}
	return m
}

func TestNetworkManagedSaysWhatVedetteDoesWithTheBoxsConnection(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{})
	if m := managedOf(t, e); m["state"] != "changeable" || m["record"] == nil {
		t.Fatalf("managed %v", m)
	}
	if s, ok := e.nh.BoxNetwork(t.Context()); !ok || s != "changeable" {
		t.Fatalf("box_network %q %v", s, ok)
	}
	// A box the installer never handed over, whose netplan file is the person's: recorded, with why.
	e.m.RemoveRoot("var/lib/vedette-install/netplan-handover")
	e.m.WriteRoot("etc/netplan/00-installer-config.yaml", "network: {version: 2}\n")
	if m := managedOf(t, e); m["state"] != "recorded" || m["reason"] == nil {
		t.Fatalf("managed %v", m)
	}
	// A test machine.
	e.m.WriteRoot("etc/vedette-leave-network", "")
	if m := managedOf(t, e); m["state"] != "left" {
		t.Fatalf("managed %v", m)
	}
	if s, _ := e.nh.BoxNetwork(t.Context()); s != "left" {
		t.Fatalf("box_network %q", s)
	}
	// A box that never agreed (consent version 1, an older installer and no update since): none, and nothing for the network step.
	e.m.RemoveRoot("etc/vedette-leave-network")
	if err := os.WriteFile(filepath.Join(e.m.State, "net-own.json"), []byte(`{"v":1,"consent":{"v":1,"at":"2026-11-09T12:00:00Z","via":"install"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := managedOf(t, e); m["state"] != "none" || m["changed"] != nil {
		t.Fatalf("managed %v", m)
	}
	if _, ok := e.nh.BoxNetwork(t.Context()); ok {
		t.Fatal("box_network on a box that never agreed")
	}
}

// A file changed outside Vedette: one audit row per change (paths only), then Keep records the files and Restore writes them back.
func TestNetworkFilesChangedOutsideVedette(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{})
	e.m.RemoveRoot("var/lib/vedette-install/netplan-handover") // recorded: the host's own file does not set the card
	e.m.WriteRoot("etc/netplan/60-vlan.yaml", "network: {version: 2}\n")
	m := managedOf(t, e)
	c, _ := m["changed"].(map[string]any)
	if m["state"] != "recorded" || c == nil {
		t.Fatalf("managed %v", m)
	}
	e.tick()
	e.tick()
	rows := auditRows(t, e, "network.changed_outside")
	if len(rows) != 1 || !strings.Contains(rows[0], "/etc/netplan/60-vlan.yaml (new)") {
		t.Fatalf("audit %v", rows)
	}
	// Keep: the change goes away, no file of the box is written.
	wantOK(t, e.admin.post("/core/network/recorded/keep", map[string]any{"found": c["found"]}), 200)
	if _, err := e.m.ReadRoot("etc/netplan/60-vlan.yaml"); err != nil {
		t.Fatal("Keep removed the file")
	}
	if m := managedOf(t, e); m["changed"] != nil {
		t.Fatalf("after Keep: %v", m["changed"])
	}
	// Restore: a new file goes (a copy stays in the host's state).
	e.m.WriteRoot("etc/netplan/70-more.yaml", "network: {version: 2}\n")
	c, _ = managedOf(t, e)["changed"].(map[string]any)
	if c == nil || c["restorable"] != true {
		t.Fatalf("changed %v", c)
	}
	r := e.admin.post("/core/network/recorded/restore", map[string]any{"expected": c["expected"], "found": c["expected"]})
	wantStatus(t, r, 409, "net_file_changed")
	wantOK(t, e.admin.post("/core/network/recorded/restore", map[string]any{"expected": c["expected"], "found": c["found"]}), 200)
	if _, err := e.m.ReadRoot("etc/netplan/70-more.yaml"); err == nil {
		t.Fatal("Restore left the new file")
	}
	acts := auditRows(t, e, "")
	if !slices.Contains(acts, "network.files_kept") || !slices.Contains(acts, "network.files_restored") {
		t.Fatalf("audit %v", acts)
	}
}

// auditRows are the details of the rows with the action, or every network action when action is "".
func auditRows(t *testing.T, e *netEnv, action string) []string {
	t.Helper()
	rows, err := e.env.DB.Reader().QueryContext(t.Context(), "SELECT action, COALESCE(detail, '') FROM core_audit ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, d string
		if err := rows.Scan(&a, &d); err != nil {
			t.Fatal(err)
		}
		switch {
		case action == "" && strings.HasPrefix(a, "network."):
			out = append(out, a)
		case a == action:
			out = append(out, d)
		}
	}
	return out
}
