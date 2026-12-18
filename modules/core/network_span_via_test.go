package core_test

import (
	"testing"

	"github.com/knt048/vedette/host/api"
)

// Which command sets the SPAN card follows the host's span_via; an older host sends none and Unmanaged decides as before (core INV-25).

func (e *netEnv) reportsSpanVia(via string, hideUnmanaged bool) {
	e.fault.spanVia.Store(&via)
	e.fault.hideUnmanaged.Store(hideUnmanaged)
}

func TestNetworkSpanViaNetSpanOnABoxTheHostCouldWrite(t *testing.T) {
	t.Parallel()
	// Unmanaged is null (netplan installed, its directories empty) and the host says net.span.
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.reportsSpanVia(api.NetSpanViaSpan, true)
	wantOK(t, e.admin.put("/core/network/span", spanBody(nil)), 200)
	if e.spanCalls() != 1 || e.fault.applyCalls.Load() != 0 {
		t.Fatalf("net.span %d, net.apply %d", e.spanCalls(), e.fault.applyCalls.Load())
	}
	wantOK(t, e.admin.post("/core/network/span/reapply", nil), 200)
	if e.spanCalls() != 2 {
		t.Fatalf("net.span calls %d after the re-apply", e.spanCalls())
	}
	wantOK(t, e.admin.post("/core/network/span/release", nil), 200)
	if e.fault.releaseCalls.Load() != 1 {
		t.Fatalf("net.release calls %d", e.fault.releaseCalls.Load())
	}
}

func TestNetworkSpanViaNetApplyRefusesReapplyAndRelease(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	e.reportsSpanVia(api.NetSpanViaApply, false) // the host says net.apply although it also lists a foreign file
	wantStatus(t, e.admin.post("/core/network/span/reapply", nil), 409, "span_network_managed")
	wantStatus(t, e.admin.post("/core/network/span/release", nil), 409, "span_network_managed")
	if e.spanCalls() != 0 || e.fault.releaseCalls.Load() != 0 {
		t.Fatal("the host was asked")
	}
}

func TestNetworkSpanViaMissingFromAnOlderHostKeepsTheOldRouting(t *testing.T) {
	t.Parallel()
	// Unmanaged non-null and no span_via: net.span, as before.
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.reportsSpanVia("", false)
	e.saveSpan(true, "eth1")
	wantOK(t, e.admin.post("/core/network/span/reapply", nil), 200)
	if e.spanCalls() != 1 {
		t.Fatalf("net.span calls %d", e.spanCalls())
	}
	// Unmanaged null and no span_via: net.apply's, as before.
	m := newNetEnv(t, netOpts{})
	m.handedOver()
	m.reportsSpanVia("", false)
	wantStatus(t, m.admin.post("/core/network/span/release", nil), 409, "span_network_managed")
}
