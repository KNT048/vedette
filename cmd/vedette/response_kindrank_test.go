package main

import (
	"net/netip"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// The never-touch gateways the response module reads (response INV-10) keep a device a trusted source typed router, whatever type wins
// its display: the device's own LLDP statement "switch" outranks an approved nmap guess "router" for its type (inventory INV-44), and
// the device still may not be blocked or isolated. A type only the passive sensor stated never makes a gateway.
func TestResponseNeverTouchKeepsAScanRouterTheDeviceCallsASwitch(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	ctx := t.Context()
	rec := func(ip, mac string, kinds ...observe.Observation) string {
		h := observe.AssetHint{IP: netip.MustParseAddr(ip), MAC: mac}
		obs := []observe.Observation{{AssetHint: h, Field: observe.MAC, Value: mac, Source: observe.Passive, Confidence: 0.9}}
		for _, k := range kinds {
			k.AssetHint = h
			obs = append(obs, k)
		}
		if err := s.d.Inventory.Record(ctx, obs); err != nil {
			t.Fatal(err)
		}
		addrs, err := s.d.Inventory.AddressMap(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.d.Inventory.Approve(ctx, "it@acme.example", addrs[ip]); err != nil {
			t.Fatal(err)
		}
		return addrs[ip]
	}
	kind := func(v string, src observe.Source, conf float64) observe.Observation {
		return observe.Observation{Field: observe.Kind, Value: v, Source: src, Confidence: conf}
	}
	ex := rec("192.168.40.2", "02:40:00:00:00:02", kind("router", observe.Nmap, 0.76), kind("switch", observe.Passive, 0.6))
	claimed := rec("192.168.40.3", "02:40:00:00:00:03", kind("router", observe.Passive, 0.6))
	if d, err := s.d.Inventory.Device(ctx, ex); err != nil || d.Kind != "switch" {
		t.Fatalf("the premise: the device's statement wins its type, got %q %v", d.Kind, err)
	}
	l, err := responseDirectory{inv: s.d.Inventory, fnd: s.d.Findings}.DevicesOfKind(ctx, "router", "firewall")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, d := range l {
		listed[d.ID] = true
	}
	if !listed[ex] {
		t.Errorf("an approved device nmap typed router is no longer never-touch once its LLDP says switch: %+v", l)
	}
	if listed[claimed] {
		t.Errorf("a type only a passive frame claimed made a never-touch gateway: %+v", l)
	}
}
