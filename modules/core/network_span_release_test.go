package core_test

import (
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
)

// Stop managing, Manage this card again, the proposal flag, Use this card anyway and the one-time update notice (core INV-25).

func TestNetworkSpanReleaseAndManageAgain(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	wantOK(t, e.admin.post("/core/network/span/reapply", nil), 200)
	if e.spanCalls() != 1 {
		t.Fatalf("calls %d", e.spanCalls())
	}
	wantStatus(t, e.viewer.post("/core/network/span/release", nil), 403, "forbidden")
	wantStatus(t, e.oper.post("/core/network/span/release", nil), 403, "forbidden")
	if e.fault.releaseCalls.Load() != 0 {
		t.Fatal("a person who may not release reached the host")
	}
	r := e.admin.post("/core/network/span/release", nil)
	wantOK(t, r, 200)
	if e.fault.releaseCalls.Load() != 1 {
		t.Fatalf("net.release was called %d times, want 1", e.fault.releaseCalls.Load())
	}
	if jstr(r, "span_os", "status") != "released" || jstr(r, "span_os", "action") != "manage_again" || jstr(r, "span_os", "card") != "eth1" {
		t.Fatalf("span_os = %v", r.JSON["span_os"])
	}
	// Capture is not touched: the choice stays saved on.
	if jval(r, "span", "enabled") != true || jstr(r, "span", "interface") != "eth1" {
		t.Fatalf("span = %v", r.JSON["span"])
	}
	if !slices.Contains(e.actions(), "network.span_released") {
		t.Fatalf("audit %v", e.actions())
	}
	// Core never proposes the card while the host says released.
	for range 5 {
		e.tick()
	}
	if e.spanCalls() != 1 {
		t.Fatalf("net.span was called %d times after the release, want only the first", e.spanCalls())
	}
	// Manage this card again is Re-apply: a person's net.span, which is not a proposal.
	e.fault.releaseOS.Store(nil)
	wantOK(t, e.admin.post("/core/network/span/reapply", nil), 200)
	args := e.fault.spanArgsSeen()
	if len(args) != 2 || args[1].Proposal || args[1].Anyway || args[1].Iface == nil || *args[1].Iface != "eth1" {
		t.Fatalf("net.span args %+v", args)
	}
}

func TestNetworkSpanReleaseRefusals(t *testing.T) {
	t.Parallel()
	// A box the host manages has nothing to stop managing.
	m := newNetEnv(t, netOpts{})
	m.handedOver()
	wantStatus(t, m.admin.post("/core/network/span/release", nil), 409, "span_network_managed")
	if m.fault.releaseCalls.Load() != 0 {
		t.Fatal("the host was asked")
	}
	// The host's own refusal comes through as the same code.
	e := newNetEnv(t, netOpts{})
	e.unmanaged()
	e.fault.releaseErr.Store(errBox{&hostclient.Error{Status: 412, Code: api.CodeSpanNetworkManaged, Message: "managed"}})
	wantStatus(t, e.admin.post("/core/network/span/release", nil), 409, "span_network_managed")
	if !slices.Contains(e.actions(), "network.span_released_failed") {
		t.Fatalf("audit %v", e.actions())
	}
}

func TestNetworkSpanProposalIsFlaggedAndNeedsChoiceIsShown(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	e.spanAgain()
	e.tick()
	args := e.fault.spanArgsSeen()
	if len(args) != 1 || !args[0].Proposal || args[0].Anyway {
		t.Fatalf("net.span args %+v, want one proposal", args)
	}
	// An owner the host will not set without a person: the refusal is kept and shown with Re-apply, once.
	e2 := newNetEnv(t, netOpts{stepSpan: true})
	e2.unmanaged()
	e2.saveSpan(true, "eth1")
	e2.spanAgain()
	e2.fault.spanErr.Store(errBox{&hostclient.Error{Status: 412, Code: api.CodeSpanNeedsChoice, Message: "choose"}})
	for range 4 {
		e2.tick()
	}
	if e2.spanCalls() != 1 {
		t.Fatalf("calls %d, want 1", e2.spanCalls())
	}
	e2.wantActions("network.span_restore_failed")
	e2.wantSpanOS("blocked", "needs_choice", "reapply")
}

func TestNetworkSpanUseAnywayOnlyForTheTwoRoles(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.saveSpan(true, "eth1")
	body := map[string]any{"anyway": true}
	wantStatus(t, e.admin.post("/core/network/span/reapply", body), 409, "span_card_in_use") // no block: nothing to override
	e.fault.cardBlock.Store(api.SpanBlockDefaultRoute)
	wantStatus(t, e.admin.post("/core/network/span/reapply", body), 409, "span_card_in_use")
	if e.spanCalls() != 0 {
		t.Fatalf("the host was asked %d times for a block that is final", e.spanCalls())
	}
	for _, role := range []string{api.SpanBlockRoleVM, api.SpanBlockRoleContainer} {
		e.fault.cardBlock.Store(role)
		wantOK(t, e.admin.post("/core/network/span/reapply", body), 200)
	}
	args := e.fault.spanArgsSeen()
	if len(args) != 2 || !args[0].Anyway || !args[1].Anyway || args[0].Proposal {
		t.Fatalf("net.span args %+v", args)
	}
	e.fault.osOverride.Store(&api.NetSpanOS{Status: api.NetSpanOSBlocked, Reason: api.SpanBlockRoleVM, Card: "eth1", Since: e.clock.Now().Format(time.RFC3339)})
	e.wantSpanOS("blocked", "role_vm", "use_anyway")
}

func TestNetworkUpdateNoticeIsAuditedOnceAndDismissed(t *testing.T) {
	t.Parallel()
	e := newNetEnv(t, netOpts{stepSpan: true})
	e.unmanaged()
	e.fault.consent.Store(&api.NetConsent{V: 1, Via: api.NetConsentInstall, At: "2026-12-01T00:00:00Z"})
	e.tick()
	if r := e.admin.get("/core/network"); jval(r, "update_notice") != false {
		t.Fatalf("a consent given at install shows the notice: %v", r.JSON["update_notice"])
	}
	e.wantActions()
	e.fault.consent.Store(&api.NetConsent{V: 1, Via: api.NetConsentUpdate, At: "2026-12-18T00:00:00Z"})
	for range 3 {
		e.tick()
	}
	e.wantActions("network.management_on_by_update")
	if r := e.viewer.get("/core/network"); jval(r, "update_notice") != true {
		t.Fatalf("update_notice = %v", r.JSON["update_notice"])
	}
	wantStatus(t, e.viewer.post("/core/network/notice/dismiss", nil), 403, "forbidden")
	r := e.admin.post("/core/network/notice/dismiss", nil)
	wantOK(t, r, 200)
	if jval(r, "update_notice") != false {
		t.Fatalf("update_notice after dismiss = %v", r.JSON["update_notice"])
	}
	e.tick()
	e.wantActions("network.management_on_by_update")
	// A wider consent (version 2) shows the notice again, with one more row.
	e.fault.consent.Store(&api.NetConsent{V: 2, Via: api.NetConsentUpdate, At: "2026-12-20T00:00:00Z"})
	e.tick()
	e.wantActions("network.management_on_by_update", "network.management_on_by_update")
	if r := e.admin.get("/core/network"); jval(r, "update_notice") != true {
		t.Fatalf("update_notice = %v", r.JSON["update_notice"])
	}
}
