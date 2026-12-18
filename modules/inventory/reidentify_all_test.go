package inventory

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

const rematchBy = "person@example.com"

// The lines were identified under a catalogue whose revision this build still has, but identified wrongly (a mistake of the
// identification layer the revision does not see): the catalogue pass moves nothing, a person's "Rematch now" identifies every
// device again from what its sources sent, moves what moved, tells findings once per changed device and records who asked. A
// second forced pass finds every line where it is and writes nothing.
func TestReidentifyAll_EveryDeviceIsIdentifiedAgainOnTheSameCatalogue(t *testing.T) {
	t.Parallel()
	b := newBoxStart(t)
	svc := b.start(true)
	st := storeUnderOld(t, b, svc)
	b.taken()
	svc.ident = identify // this build's identification, under the revision the lines were stored with

	if err := svc.ReidentifyLines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if l := b.lines(st.server); len(l) != 2 || l["oracle|java se/"] != st.java {
		t.Fatalf("the catalogue pass moved lines of an unchanged revision: %v", l)
	}

	r, err := svc.ReidentifyAll(t.Context(), rematchBy)
	if err != nil {
		t.Fatal(err)
	}
	if r.Devices != 2 || r.Changed != 2 {
		t.Errorf("result %+v, want both devices read and changed", r)
	}
	server := b.lines(st.server)
	if len(server) != 3 || server["oracle|java se/"+st.javaShown] != st.java || server["apache|http server/"] != st.apache {
		t.Fatalf("server lines after a forced pass: %v", server)
	}
	if got := b.line(st.node); got != "node.js|node.js/20 20.11.1 present" {
		t.Errorf("the person's entry: %s", got)
	}
	want := []string{EventSoftwareChanged + " " + st.server, EventSoftwareChanged + " " + st.desk}
	slices.Sort(want)
	if got := b.taken(); !slices.Equal(got, want) {
		t.Errorf("events: %v, want %v", got, want)
	}
	b.checks()
	var detail string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT detail FROM core_audit WHERE action = 'inventory.software_identified_again' AND user = ?`, rematchBy).
		Scan(&detail); err != nil || !strings.Contains(detail, "2 devices") {
		t.Errorf("audit of the person's pass: %q %v", detail, err)
	}
	var rev, target, after string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT revision, target, after FROM inv_catalogue_pass`).Scan(&rev, &target, &after); err != nil ||
		rev != "older-catalogue" || target != "" || after != "" {
		t.Fatalf("pass state %q %q %q %v, want the build's revision stored as done", rev, target, after, err)
	}

	history := b.count(`SELECT count(*) FROM inv_software_event`)
	r, err = svc.ReidentifyAll(t.Context(), rematchBy)
	if err != nil || r.Devices != 2 || r.Changed != 0 {
		t.Fatalf("a second forced pass: %+v %v, want 2 devices read, none changed", r, err)
	}
	if got := b.taken(); len(got) != 0 {
		t.Errorf("a forced pass with nothing to move published %v", got)
	}
	if h := b.count(`SELECT count(*) FROM inv_software_event`); h != history {
		t.Errorf("a forced pass with nothing to move wrote history %d → %d", history, h)
	}
}

// A device that states its OS (here its SNMP answer) but holds no line of it (an earlier build read the statement without one): the
// catalogue pass of an unchanged revision never looks at it, a forced pass reads the statement again and gives it its line.
func TestReidentifyAll_AStatedOSWithoutALineGetsItsLine(t *testing.T) {
	t.Parallel()
	b := newBoxStart(t)
	svc := b.start(false)
	hint := observe.AssetHint{IP: netip.MustParseAddr("192.0.2.30")}
	sightedBy(t.Context(), t, svc, hint, observe.SNMP)
	if err := svc.Record(t.Context(), []observe.Observation{
		{AssetHint: hint, Field: observe.OS, Value: "FortiOS 7.2.12", Source: observe.SNMP, Confidence: 0.9},
		{AssetHint: hint, Field: observe.Model, Value: "FGT60F", Source: observe.SNMP, Confidence: 0.9},
	}); err != nil {
		t.Fatal(err)
	}
	var dev string
	if err := b.db.Reader().QueryRowContext(t.Context(), `SELECT DISTINCT asset_id FROM inv_observation WHERE field = 'os' AND source = 'snmp'`).Scan(&dev); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM inv_software WHERE asset_id = ?`, dev); n == 0 {
		t.Fatal("the statement made no line: the fixture does not state an OS")
	}
	if err := b.db.Write(t.Context(), func(tx *sql.Tx) error { // what an earlier build left: the statement, no line
		if _, err := tx.ExecContext(t.Context(), `DELETE FROM inv_software_reading WHERE software_id IN (SELECT id FROM inv_software WHERE asset_id = ?)`, dev); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `DELETE FROM inv_software WHERE asset_id = ?`, dev)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b.taken()

	if err := svc.ReidentifyLines(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM inv_software WHERE asset_id = ?`, dev); n != 0 {
		t.Fatalf("the catalogue pass of an unchanged revision wrote %d lines", n)
	}
	r, err := svc.ReidentifyAll(t.Context(), rematchBy)
	if err != nil {
		t.Fatal(err)
	}
	if n := b.count(`SELECT count(*) FROM inv_software WHERE asset_id = ? AND state <> 'removed'`, dev); n == 0 {
		t.Fatal("a forced pass left the stated OS without its line")
	}
	if r.Changed != 1 {
		t.Errorf("result %+v, want the device changed", r)
	}
	if got := b.taken(); !slices.Contains(got, EventSoftwareChanged+" "+dev) {
		t.Errorf("events %v: findings was not told", got)
	}
	b.checks()
}
