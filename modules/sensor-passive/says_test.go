package sensorpassive_test

// The says items of a batch (sensor-protocol.md 6.2, sensorlink.SaysFieldPrefix): the texts devices state about themselves, which
// core hands to the inventory's says rows (INV-12) and never to an observation.

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

const junos = "Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 18.2R3.4, Build date: 2019-08-30 12:00:00 UTC"

func saysIt(mac string, kind observe.SaysKind, text string) sensorlink.ObservationItem {
	return sensorlink.ObservationItem{MAC: mac, Field: sensorlink.SaysFieldPrefix + string(kind), Value: text, SeenAt: pktgen.T0}
}

// A says item is checked at the edge like any item, by its own rules: a kind the passive role may send, a MAC and no address, a
// text the inventory takes; the good ones reach the says sink as rows of the passive role, with the time the sensor heard them.
func TestSaysItemsAreCheckedAtTheEdge(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	withIP := saysIt(macN(2), observe.SaysLLDP, junos)
	withIP.IP = "192.168.10.77"
	ipOnly := saysIt("", observe.SaysLLDP, junos)
	ipOnly.IP = "192.168.10.77"
	nan := saysIt(macN(2), observe.SaysLLDP, junos)
	nan.Confidence = math.NaN()
	old := saysIt(macN(2), observe.SaysLLDP, junos)
	old.SeenAt = pktgen.T0.Add(-48 * time.Hour)
	withConf := saysIt(macN(4), observe.SaysCDP, "GXP1610 1.0.4.152")
	withConf.Confidence = 0.7
	cases := []struct {
		name string
		it   sensorlink.ObservationItem
		code string
	}{
		{"lldp", saysIt(macN(1), observe.SaysLLDP, junos), ""},
		{"ssdp server", saysIt(macN(3), observe.SaysSSDPServer, "HP-iLO-4/2.77 UPnP/1.0 HP-iLO/2.0"), ""},
		{"a confidence means nothing and is dropped", withConf, ""},
		{"199 bytes", saysIt(macN(5), observe.SaysDHCPVendor, strings.Repeat("v", 199)), ""},
		{"200 bytes: at the cap", saysIt(macN(2), observe.SaysLLDP, strings.Repeat("v", 200)), "invalid_item"},
		{"unknown kind", saysIt(macN(2), "toaster", "x"), "invalid_item"},
		{"no kind", saysIt(macN(2), "", "x"), "invalid_item"},
		{"an SNMP kind", saysIt(macN(2), observe.SaysSysDescr, junos), "invalid_item"},
		{"a scan kind", saysIt(macN(2), observe.SaysRTSPServer, "Boa/0.94.14"), "invalid_item"},
		{"a Server line of the header reader", saysIt(macN(6), observe.SaysHTTPServer, "Boa/0.94.14"), ""},
		{"with an address", withIP, "invalid_item"},
		{"an address and no MAC", ipOnly, "invalid_item"},
		{"group MAC", saysIt("01:00:5e:00:00:01", observe.SaysLLDP, junos), "invalid_item"},
		{"empty text", saysIt(macN(2), observe.SaysLLDP, ""), "invalid_item"},
		{"control character", saysIt(macN(2), observe.SaysLLDP, "Acme\nOS"), "invalid_item"},
		{"not UTF-8", saysIt(macN(2), observe.SaysLLDP, "Acme \xff"), "invalid_item"},
		{"NaN confidence", nan, "invalid_item"},
		{"two days old", old, "out_of_window"},
	}
	items := make([]sensorlink.ObservationItem, len(cases))
	for i, c := range cases {
		items[i] = c.it
	}
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, items...))
	if err != nil {
		t.Fatal(err)
	}
	got := codes(rep)
	for i, c := range cases {
		if got[i] != c.code {
			t.Errorf("%s: code %q, want %q", c.name, got[i], c.code)
		}
	}
	rows, _ := e.says.rows()
	if len(rows) != 5 {
		t.Fatalf("%d rows handed over, want the 5 good ones: %+v", len(rows), rows)
	}
	for _, x := range rows {
		if x.Role != observe.SaysFromPassive || x.MAC == "" || x.Device != "" || !x.HeardAt.Equal(pktgen.T0) || x.Cut || !observe.SaysAllowed(x.Kind, x.Role) {
			t.Errorf("row %+v", x)
		}
	}
	if st := e.svc.SaysStats(); st.Handed != 5 || st.Failed != 0 || st.NoSink != 0 {
		t.Errorf("stats %+v", st)
	}
}

// The role binding over every kind: the passive sensor sends the announcement kinds only, never what an SNMP read or the box's own
// scan heard.
func TestPassiveKindRoleBinding(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	kinds := observe.SaysKinds()
	items := make([]sensorlink.ObservationItem, len(kinds))
	for i, k := range kinds {
		items[i] = saysIt(macN(i+1), k, "Acme OS 1.2")
	}
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, items...))
	if err != nil {
		t.Fatal(err)
	}
	got := codes(rep)
	for i, k := range kinds {
		if want := !observe.SaysAllowed(k, observe.SaysFromPassive); (got[i] == "invalid_item") != want {
			t.Errorf("kind %s: code %q, passive may send it: %v", k, got[i], !want)
		}
	}
	for _, k := range []observe.SaysKind{observe.SaysLLDP, observe.SaysCDP, observe.SaysMDNS, observe.SaysDHCPVendor, observe.SaysSSDPServer,
		observe.SaysSIPUA, observe.SaysWebUA, observe.SaysHTTPServer} {
		if !observe.SaysAllowed(k, observe.SaysFromPassive) {
			t.Errorf("the passive role may not send %s", k)
		}
	}
}

// A text about a MAC the inventory does not know creates nothing: no device, no observation; the inventory counts it as dropped.
// Says items never go to the observation sink.
func TestPassiveSaysNeverCreateDevicesOrObservations(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, saysIt(macN(1), observe.SaysLLDP, junos), saysIt(macN(2), observe.SaysDHCPVendor, "MSFT 5.0")))
	if err != nil || len(rep.Rejected) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if n := len(e.devices()); n != 0 {
		t.Errorf("%d devices made from texts", n)
	}
	if e.sink.calls != 0 || len(e.observations()) != 0 {
		t.Errorf("a text reached the observation sink: %d calls", e.sink.calls)
	}
	if st := e.inv.SaysStats(); st.Dropped != 2 {
		t.Errorf("inventory says stats %+v, want 2 dropped", st)
	}
}

// In one batch the observations go first: a device made by the batch's own MAC row can receive the text that came before it in the
// batch.
func TestSaysFollowTheDeviceRowsOfTheirBatch(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	m := macN(1)
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, saysIt(m, observe.SaysLLDP, junos), item(m, "mac", m, 0.9)))
	if err != nil || len(rep.Rejected) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	rows, existed := e.says.rows()
	if len(rows) != 1 || !existed[0] {
		t.Fatalf("rows %+v, device existed %v", rows, existed)
	}
	if e.device(m) == nil {
		t.Error("the MAC row made no device")
	}
}

// What the says sink fails to take is logged and counted; the batch is in, its observations recorded, its seq applied.
func TestSaysStoreErrorDoesNotFailTheBatch(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false, withSaysError(errors.New("database is locked")))
	m := macN(1)
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, item(m, "mac", m, 0.9), saysIt(m, observe.SaysLLDP, junos)))
	if err != nil || len(rep.Rejected) != 0 || rep.AckSeq != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if e.device(m) == nil {
		t.Error("the observation of the batch was not recorded")
	}
	if st := e.svc.SaysStats(); st.Failed != 1 || st.Handed != 0 {
		t.Errorf("stats %+v", st)
	}
}

// Without a says sink the texts are dropped and counted, and nothing else changes.
func TestSaysWithoutASinkAreCounted(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false, withoutSays())
	rep, err := e.svc.Observations(t.Context(), request(epochA, 1, saysIt(macN(1), observe.SaysLLDP, junos)))
	if err != nil || len(rep.Rejected) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if st := e.svc.SaysStats(); st.NoSink != 1 {
		t.Errorf("stats %+v", st)
	}
}

// Says items skip the budget of new devices and values (they make neither) but not the refusal of the box's own cards or the
// repeat window, and they count in the cap of items a minute.
func TestSaysSkipTheFloodBudgetOnly(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	ctx := t.Context()
	// 100 texts of 100 MACs in one batch: over the 60 new devices a minute, and none is budget_exhausted
	var flood []sensorlink.ObservationItem
	for i := range 100 {
		flood = append(flood, saysIt(macN(i+1), observe.SaysDHCPVendor, "MSFT 5.0"))
	}
	rep, err := e.svc.Observations(ctx, request(epochA, 1, flood...))
	if err != nil || len(rep.Rejected) != 0 {
		t.Fatalf("%v %v", codes(rep), err)
	}
	// the box's own MAC: refused; the same text again within the window: acknowledged, not handed over again
	rep, err = e.svc.Observations(ctx, request(epochA, 2, saysIt(pktgen.Box.String(), observe.SaysLLDP, junos), saysIt(macN(1), observe.SaysDHCPVendor, "MSFT 5.0")))
	if err != nil || codes(rep)[0] != "refused" || len(rep.Rejected) != 1 {
		t.Fatalf("%v %v", codes(rep), err)
	}
	if rows, _ := e.says.rows(); len(rows) != 100 {
		t.Errorf("%d rows handed over, want 100 (no repeat, nothing of the box)", len(rows))
	}
	// the cap of the minute counts them like any item
	var now time.Time
	e.setClock(func() time.Time { return now })
	now = pktgen.T0.Add(time.Minute)
	junk := make([]sensorlink.ObservationItem, 500)
	for i := range junk {
		junk[i] = saysIt(macN(1), observe.SaysLLDP, "") // invalid: rejected, and counted
	}
	for seq := int64(3); seq <= 14; seq++ {
		if _, err := e.svc.Observations(ctx, request(epochA, seq, junk...)); err != nil {
			t.Fatal(err)
		}
	}
	rep, err = e.svc.Observations(ctx, request(epochA, 15, saysIt(macN(200), observe.SaysLLDP, junos)))
	if err != nil || codes(rep)[0] != "budget_exhausted" {
		t.Errorf("item 6001 of the minute: %v %v", codes(rep), err)
	}
}

// The says sink cmd/vedette wires is the inventory itself.
var _ observe.SaysSink = (*inventory.Service)(nil)
