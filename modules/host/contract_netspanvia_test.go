package host_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// Which command sets the SPAN card: net.apply only where the host has taken the network over (its own netplan file or the
// installer's hand-over marker); a box with netplan installed and empty netplan directories (a Debian with ifupdown) is set through
// the card's owner with net.span, although the host could write netplan there.

const (
	ownNetplanFile = "etc/netplan/90-vedette.yaml"
	handoverMarker = "var/lib/vedette-install/netplan-handover"
)

// emptyNetplan is a box with netplan installed, nothing in its directories and no hand-over.
func emptyNetplan(e *sysEnv) { e.m.RemoveRoot("etc/netplan/00-installer-config.yaml") }

// handOver is a box whose network the host took over: its own netplan file is the only one.
func handOver(e *sysEnv) {
	emptyNetplan(e)
	e.m.WriteRoot(ownNetplanFile, "# Written by vedette-host. Do not edit: the host rewrites this file.\nnetwork:\n  version: 2\n  renderer: networkd\n  ethernets:\n    eth0:\n      dhcp4: true\n")
}

func TestContract_NetSpanVia_AnEmptyNetplanBoxIsSetThroughTheCardsOwner(t *testing.T) {
	t.Parallel()
	e := startSpan(t)
	emptyNetplan(e)
	// net.apply is refused there (never handed over: something else sets the card); the SPAN card goes through its owner.
	if st := spanState(t, e); st.Unmanaged == nil || st.Unmanaged.Reason != api.NetUnmanagedNoNetplan || st.SpanVia != api.NetSpanViaSpan ||
		st.Management == nil || st.Management.State != api.NetManagementRecorded {
		t.Fatalf("unmanaged %+v span_via %q management %+v", st.Unmanaged, st.SpanVia, st.Management)
	}
	e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, err := e.m.ReadRoot(spanFile); err != nil || got != spanWrittenEth1MAC {
		t.Fatalf("the networkd file = %q, %v", got, err)
	}
	e.final(t, "net.release", struct{}{}, api.StatusSucceeded, "")
}

func TestContract_NetSpanVia_TheUpkeepWritesTheUdevRuleOnAnEmptyNetplanBox(t *testing.T) {
	t.Parallel()
	var box interface{ Marked(string) bool }
	quiet := func(_ *ops.Config, d *ops.Deps) {
		prior := d.Interfaces
		d.Interfaces = func() ([]ops.HostIface, error) {
			l, err := prior()
			if box != nil && box.Marked("udev") {
				for i := range l {
					if l[i].Name == "eth1" {
						l[i].Addrs = nil
					}
				}
			}
			return l, err
		}
	}
	h := startHeal(t, func(h *healEnv) {
		emptyNetplan(h.sysEnv)
		h.m.RemoveRoot("proc/412/comm") // networkd does not run: ifupdown, or nothing
		h.putIntent(t, intentText(eth1Intent))
		h.m.WriteRoot("sys/class/net/eth1/flags", "0x1003\n")
		h.m.WriteRoot("proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n")
		box = h.m
		h.m.RuleText("udevadm", "trigger", "", 0, "", "udev")
	}, quiet)
	h.settle(t)
	h.again(t)
	if got, err := h.m.ReadRoot(udevRules); err != nil || !strings.Contains(got, `ATTR{address}=="02:00:00:00:00:02"`) {
		t.Fatalf("rule %q %v; span_os %+v", got, err, spanOSOf(t, h))
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
}

func TestContract_NetSpanVia_AHandedOverBoxStaysNetApplys(t *testing.T) {
	t.Parallel()
	t.Run("its own netplan file", func(t *testing.T) {
		e := startSpan(t)
		handOver(e)
		if st := spanState(t, e); st.SpanVia != api.NetSpanViaApply || st.SpanOS != nil {
			t.Fatalf("span_via %q span_os %+v", st.SpanVia, st.SpanOS)
		}
		e.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanNetworkManaged)
		e.refused(t, "net.release", struct{}{}, http.StatusPreconditionFailed, api.CodeSpanNetworkManaged)
	})
	t.Run("the installer's marker without the file", func(t *testing.T) {
		e := startSpan(t)
		emptyNetplan(e)
		e.m.WriteRoot(handoverMarker, "")
		if st := spanState(t, e); st.SpanVia != api.NetSpanViaApply {
			t.Fatalf("span_via %q", st.SpanVia)
		}
		e.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanNetworkManaged)
	})
	t.Run("a foreign netplan file is net.span's", func(t *testing.T) {
		e := startSpan(t)
		if st := spanState(t, e); st.Unmanaged == nil || st.SpanVia != api.NetSpanViaSpan {
			t.Fatalf("unmanaged %+v span_via %q", st.Unmanaged, st.SpanVia)
		}
	})
}
