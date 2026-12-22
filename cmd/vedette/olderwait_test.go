package main

import (
	"database/sql"
	"testing"

	"github.com/knt048/vedette/modules/findings"
)

// A new device on a box that takes the CVE pack waits for the older CVEs of its software: the API says so, and nothing is found yet. Once
// they cannot be brought any more (here its CVE records come from an address of their own), feeds' call matches it, with no pass in between.
func TestWiringANewDeviceWaitsForItsOlderCVEs(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	fs := s.withPack()
	s.kev("CVE-2026-1001", "Fortinet", "FortiOS")
	id := s.addFortiGate()
	s.idle()
	check := func() findings.DeviceCheck {
		t.Helper()
		m, err := s.d.Findings.DeviceChecks(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return m[id]
	}
	open := func() int {
		return s.count(`SELECT count(*) FROM fnd_finding WHERE asset_id = ? AND state = 'open'`, id)
	}
	if ck := check(); ck.State != findings.CheckWaitingData || len(ck.MissingData) != 1 || ck.MissingData[0] != "older-cves" || open() != 0 {
		t.Fatalf("while the older CVEs load: %+v, %d findings; want it to wait", ck, open())
	}
	if loading, err := fs.OldTierLoading(t.Context()); err != nil || !loading {
		t.Fatalf("the load was not asked for: %v %v", loading, err)
	}
	if err := s.d.DB.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE feeds_source SET url = 'https://cves.example.org/cvelist' WHERE id = 'cve-org'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	fs.OlderLoaded(t.Context())
	eventually(t, "the device matched", func() bool { return check().State == findings.CheckChecked })
	if open() != 1 {
		t.Fatalf("%d findings after the wait, want 1", open())
	}
}
