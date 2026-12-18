package sensorpassive_test

// The LOCATION items of a batch (sensor-protocol.md 6.2, sensorlink.UPnPLocationField, INV-14): a root device's own description
// address, checked at the edge and handed to the location sink (sensor-active), never to an observation.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	sp "github.com/knt048/vedette/modules/sensor-passive"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

type locRecorder struct {
	mu   sync.Mutex
	locs []observe.Location
}

func (r *locRecorder) RecordLocations(_ context.Context, l []observe.Location) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.locs = append(r.locs, l...)
	return nil
}

func locIt(mac, ip, value string) sensorlink.ObservationItem {
	return sensorlink.ObservationItem{MAC: mac, IP: ip, Field: sensorlink.UPnPLocationField, Value: value, SeenAt: pktgen.T0}
}

func TestUPnPItemChecks(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	rec := &locRecorder{}
	e := newEnv(t, nil, false, func(c *sp.Config, _ *env) { c.Locations = rec })
	const key = "0123456789abcdef"
	good := "http://192.168.10.50:49153/upnpdevicedesc.xml#" + key
	old := locIt(macN(1), "192.168.10.50", good)
	old.SeenAt = pktgen.T0.Add(-48 * time.Hour)
	cases := []struct {
		name string
		it   sensorlink.ObservationItem
		code string
	}{
		{"own location", locIt(macN(1), "192.168.10.50", good), ""},
		{"no address", locIt(macN(2), "", good), "invalid_item"},
		{"no card", locIt("", "192.168.10.50", good), "invalid_item"},
		{"another host", locIt(macN(3), "192.168.10.51", good), "invalid_item"},
		{"a public address", locIt(macN(3), "198.51.100.7", "http://198.51.100.7:80/d.xml#"+key), "invalid_item"},
		{"a name", locIt(macN(3), "192.168.10.50", "http://cam.local:80/d.xml#"+key), "invalid_item"},
		{"not canonical", locIt(macN(3), "192.168.10.50", "http://192.168.10.50/d.xml#"+key), "invalid_item"},
		{"print port", locIt(macN(3), "192.168.10.50", "http://192.168.10.50:9100/d.xml#"+key), "invalid_item"},
		{"no key", locIt(macN(3), "192.168.10.50", "http://192.168.10.50:80/d.xml"), "invalid_item"},
		{"bad key", locIt(macN(3), "192.168.10.50", "http://192.168.10.50:80/d.xml#XYZ"), "invalid_item"},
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
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.locs) != 1 || rec.locs[0].URL != "http://192.168.10.50:49153/upnpdevicedesc.xml" || rec.locs[0].Key != key || rec.locs[0].IP.String() != "192.168.10.50" {
		t.Fatalf("handed %+v", rec.locs)
	}
	if st := e.svc.LocationStats(); st.Handed != 1 {
		t.Fatalf("stats %+v", st)
	}
}
