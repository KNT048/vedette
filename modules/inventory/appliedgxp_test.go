package inventory_test

import (
	"reflect"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// The guard of an announced firmware (CONTRACT INV-67): a phone that announces "Grandstream GXP1610 firmware 1.0.4.152" on its maker's
// card has that firmware as its OS line, which findings meets with the model GXP1610. Recog reading the same phone's SIP user agent
// and CDP text, and applying its maker and model, leaves that line, its version and everything matching reads exactly as they were:
// the finding cannot change.
func TestAppliedIdentityLeavesTheAnnouncedFirmwareLine(t *testing.T) {
	e := newEnv(t)
	announceFirmware(e, grandstreamMAC, "Grandstream Networks, Inc.", "GXP1610", "Grandstream GXP1610 firmware 1.0.4.152")
	id := e.idByMAC(grandstreamMAC)
	before, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if len(before.Software) != 1 || before.Software[0].Product != "grandstream firmware" || before.Software[0].Version != "1.0.4.152" {
		t.Fatalf("the fixture has no firmware line: %+v", before.Software)
	}
	e.say(passiveSay(grandstreamMAC, observe.SaysSIPUA, "Grandstream GXP1610 1.0.4.152", e.now),
		passiveSay(grandstreamMAC, observe.SaysCDP, "GXP1610 1.0.4.152", e.now))
	got, err := e.svc.EffectiveIdentity(e.ctx(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Vendor == nil || !got.Vendor.Applied || got.Vendor.Value != "Grandstream" {
		t.Fatalf("Recog applied no maker, the test proves nothing: %+v", got.Vendor)
	}
	if n := e.count(`SELECT count(*) FROM inv_identity_applied WHERE asset_id = ? AND source = 'recog' AND field = 'model' AND value = 'GXP1610'`, id); n != 1 {
		t.Fatalf("Recog applied no model (%d), the test proves nothing", n)
	}
	after, ok, err := e.svc.MatchInput(e.ctx(), id)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("what matching reads moved:\nbefore %+v\nafter  %+v", before, after)
	}
}
