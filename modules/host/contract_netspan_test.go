package host_test

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// net.span: the SPAN card of a box whose network the installer did not hand over (the customer's own netplan file). The fake
// box: eth0 holds the management address and the default route, eth1 and eth2 are spare physical cards, systemd-networkd runs.
// The marker "mgmt-moved" (set by a networkctl rule) takes eth0's address away, as a change that broke the management side would.

const spanFile = "etc/systemd/network/05-vedette-span.network"

// spanWritten is the file the host writes for card: format 1, matched by the burned-in address (key PermanentMACAddress) where the box
// lists one, else by the current address (MACAddress). spanFileEth1 (format 0) is what an earlier release wrote.
func spanWritten(card, key, mac string) string {
	return "# vedette-span format=1\n# Written by vedette-host. Do not edit: the host puts this file back.\n# The SPAN port (" + card +
		" when written): up, listening only, with no address (Settings > Box network).\n[Match]\n" + key + "=" + mac + "\n\n" +
		"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"
}

var (
	spanWrittenEth1Perm = spanWritten("eth1", "PermanentMACAddress", "02:00:00:00:00:02")
	spanWrittenEth1MAC  = spanWritten("eth1", "MACAddress", "02:00:00:00:00:02")
)

const spanFileEth1 = "# Written by vedette-host. Do not edit: the host rewrites this file.\n" +
	"# The SPAN port: up, listening only, with no address (Settings > Box network > Interfaces).\n" +
	"[Match]\nName=eth1\n\n" +
	"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
	"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"

type spanBox struct {
	m interface{ Marked(string) bool }
	// gap counts the interface reads after the marker "mgmt-gap": the first two show eth0 without its address, as networkd
	// reconfiguring the management card for a moment does, and later reads show it back.
	mu  sync.Mutex
	gap int
}

func (b *spanBox) interfaces() ([]ops.HostIface, error) {
	mgmt := []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}
	if b.m.Marked("mgmt-moved") {
		mgmt = nil
	}
	if b.m.Marked("mgmt-gain") {
		mgmt = append(mgmt, netip.MustParsePrefix("192.168.1.51/24"))
	}
	if b.m.Marked("mgmt-gap") {
		b.mu.Lock()
		if b.gap < 2 {
			mgmt = nil
		}
		b.gap++
		b.mu.Unlock()
	}
	return []ops.HostIface{
		{Name: "lo", Loopback: true, Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Addrs: mgmt},
		{Name: "eth1", Index: 3, MAC: "02:00:00:00:00:02", Addrs: []netip.Prefix{netip.MustParsePrefix("fe80::2/64")}},
		{Name: "eth2", Index: 4, MAC: "02:00:00:00:00:03"},
	}, nil
}

func startSpan(t *testing.T, muts ...mut) *sysEnv {
	t.Helper()
	box := &spanBox{}
	e := startSys(t, append([]mut{func(_ *ops.Config, d *ops.Deps) {
		d.Interfaces = box.interfaces
		d.NetPoll, d.NetWait = time.Millisecond, 30*time.Millisecond
	}}, muts...)...)
	box.m = e.m
	physicalCards(e.m)
	e.m.WriteRoot("sys/class/net/eth2/device", "")
	e.m.WriteRoot("sys/class/net/eth2/type", "1\n")
	e.m.WriteRoot("etc/netplan/00-installer-config.yaml", "network: {version: 2}\n")
	e.m.WriteRoot("proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	e.m.WriteRoot("proc/412/comm", "systemd-network\n")
	// networkd applies the customer's netplan to eth1 (accept-ra only, like an installer's spare card) and to eth2 an address.
	e.m.WriteRoot("run/systemd/netif/links/3", "ADMIN_STATE=configuring\nNETWORK_FILE=/run/systemd/network/10-netplan-eth1.network\n")
	e.m.WriteRoot("run/systemd/network/10-netplan-eth1.network", "[Match]\nName=eth1\n\n[Network]\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n")
	e.m.WriteRoot("run/systemd/netif/links/4", "ADMIN_STATE=configured\nNETWORK_FILE=/run/systemd/network/10-netplan-eth2.network\nNETWORK_FILE_DROPINS=\"\"\n")
	e.m.WriteRoot("run/systemd/network/10-netplan-eth2.network", "[Match]\nName=eth2\n\n[Network]\nAddress=10.9.9.9/24\n")
	return e
}

func spanState(t *testing.T, e *sysEnv) api.NetState {
	t.Helper()
	st, err := e.h.Client.StateNet(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func blockOf(st api.NetState, name string) (string, string) {
	for _, i := range st.Interfaces {
		if i.Name == name {
			return i.SpanBlock, i.Role
		}
	}
	return "missing", ""
}

func card(s string) *string { return &s }

func TestContract_NetSpan_SetsAndClearsTheCardWithOneNetworkdFile(t *testing.T) {
	t.Parallel()
	e := startSpan(t)
	st := spanState(t, e)
	for name, want := range map[string]string{"eth0": api.SpanBlockDefaultRoute, "eth1": "", "eth2": api.SpanBlockConfigured} {
		if got, _ := blockOf(st, name); got != want {
			t.Errorf("span_block of %s = %q, want %q", name, got, want)
		}
	}

	e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, err := e.m.ReadRoot(spanFile); err != nil || got != spanWrittenEth1MAC {
		t.Fatalf("the networkd file = %q, %v", got, err)
	}
	if calls := e.m.Calls("networkctl"); len(calls) != 2 || strings.Join(calls[0], " ") != "reload" || strings.Join(calls[1], " ") != "reconfigure eth1" {
		t.Fatalf("networkctl calls %v", calls)
	}
	if len(e.m.Calls("netplan")) != 0 {
		t.Fatal("net.span ran netplan")
	}
	// networkd now applies the host's file to eth1: the state shows it as the SPAN card, and it may still be chosen.
	e.m.WriteRoot("run/systemd/netif/links/3", "NETWORK_FILE=/etc/systemd/network/05-vedette-span.network\n")
	st = spanState(t, e)
	if st.Config.SPAN == nil || *st.Config.SPAN != "eth1" || st.Config.Mgmt != nil {
		t.Fatalf("state/net config %+v", st.Config)
	}
	if b, role := blockOf(st, "eth1"); b != "" || role != api.NetRoleSPAN {
		t.Fatalf("eth1: span_block %q role %q", b, role)
	}
	// The same card again: nothing runs.
	if r := e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, ""); string(r.Result) != `{"changed":false,"confirm":false}` {
		t.Fatalf("result %s", r.Result)
	}
	if len(e.m.Calls("networkctl")) != 2 {
		t.Fatal("an unchanged SPAN card ran networkctl")
	}
	// None: the file goes, eth1 is handed back to the customer's own settings.
	e.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
	if _, err := e.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the networkd file is still there")
	}
	if calls := e.m.Calls("networkctl"); len(calls) != 4 || strings.Join(calls[2], " ") != "reload" || strings.Join(calls[3], " ") != "reconfigure eth1" {
		t.Fatalf("networkctl calls %v", calls)
	}
	if st := spanState(t, e); st.Config.SPAN != nil {
		t.Fatalf("state/net span %v", *st.Config.SPAN)
	}
}

func TestContract_NetSpan_RefusesACardTheBoxNeeds(t *testing.T) {
	t.Parallel()
	e := startSpan(t)
	for _, c := range []struct {
		card, code, says string
	}{
		{"eth0", api.CodeSpanCardInUse, "a default route goes through it"},
		{"eth2", api.CodeSpanCardInUse, "give that card an address, DHCP, a gateway, routes or VLANs"},
		{"nope0", api.CodeIfaceUnknown, "does not exist"},
	} {
		ce := e.refusedWith(t, "net.span", api.NetSpanArgs{Iface: card(c.card)}, http.StatusPreconditionFailed, c.code)
		if !strings.Contains(ce.Message, c.says) {
			t.Errorf("%s: %q", c.card, ce.Message)
		}
	}
	e.refused(t, "net.span", api.NetSpanArgs{Iface: card("-x")}, http.StatusBadRequest, api.CodeInvalidArgs)
	e.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth*")}, http.StatusBadRequest, api.CodeInvalidArgs)
	if len(e.m.AllCalls()) != 0 {
		t.Fatalf("a refused net.span ran a program: %v", e.m.AllCalls())
	}
	if _, err := e.m.ReadRoot(spanFile); err == nil {
		t.Fatal("a refused net.span wrote the file")
	}
}

func TestContract_NetSpan_RefusesWhereItCannotWork(t *testing.T) {
	t.Parallel()
	t.Run("the host manages the network", func(t *testing.T) {
		e := startSpan(t)
		handOver(e)
		e.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanNetworkManaged)
	})
	t.Run("NetworkManager runs", func(t *testing.T) {
		e := startSpan(t)
		e.m.WriteRoot("proc/77/comm", "NetworkManager\n")
		e.m.Rule("nmcli", "", "", 1, "", "") // NetworkManager does not answer: the owner of the card cannot be read
		ce := e.refusedWith(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if !strings.Contains(ce.Message, "NetworkManager did not answer") {
			t.Errorf("message %q", ce.Message)
		}
		if b, _ := blockOf(spanState(t, e), "eth1"); b != api.NetSpanReasonOwnerUnknown {
			t.Errorf("span_block %q", b)
		}
	})
	t.Run("no tool sets the card and the box has not agreed to a rule of the host's", func(t *testing.T) {
		e := startSpan(t)
		e.m.RemoveRoot("proc/412/comm")
		ce := e.refusedWith(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if !strings.Contains(ce.Message, "has not agreed") {
			t.Errorf("message %q", ce.Message)
		}
	})
	t.Run("someone edited the host's file", func(t *testing.T) {
		e := startSpan(t)
		e.m.WriteRoot(spanFile, strings.Replace(spanFileEth1, "DHCP=no", "DHCP=yes", 1))
		e.refused(t, "net.span", api.NetSpanArgs{}, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if st := spanState(t, e); st.Config.SPAN != nil {
			t.Fatalf("an edited file names a SPAN card: %v", *st.Config.SPAN)
		}
	})
}

func TestContract_NetSpan_IsUndoneWhenNetworkdFailsOrTheManagementSideMoves(t *testing.T) {
	t.Parallel()
	t.Run("networkctl reconfigure fails", func(t *testing.T) {
		e := startSpan(t)
		e.m.Rule("networkctl", "reconfigure eth1", "", 1, "!once", "once")
		r := e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusFailed, api.CodeSpanNotApplied)
		if !strings.Contains(r.Error.Message, "The previous setting was put back.") {
			t.Errorf("message %q", r.Error.Message)
		}
		if _, err := e.m.ReadRoot(spanFile); err == nil {
			t.Fatal("the file of a failed change stayed")
		}
	})
	t.Run("the management address moves", func(t *testing.T) {
		e := startSpan(t)
		e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		e.m.WriteRoot("run/systemd/netif/links/3", "NETWORK_FILE=/etc/systemd/network/05-vedette-span.network\n")
		e.m.WriteRoot("run/systemd/network/10-netplan-eth2.network", "[Match]\nName=eth2\n") // eth2 may be chosen now
		e.m.Rule("networkctl", "reload", "", 0, "!mgmt-moved", "mgmt-moved")
		r := e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth2")}, api.StatusFailed, api.CodeSpanNotApplied)
		if !strings.Contains(r.Error.Message, "lost its management address or default route with it (eth0: 192.168.1.50/24)") {
			t.Errorf("message %q", r.Error.Message)
		}
		if got, _ := e.m.ReadRoot(spanFile); got != spanWrittenEth1MAC {
			t.Fatalf("the previous file was not put back: %q", got)
		}
	})
}

// The management card reconfigured for a moment while networkd reloads (measured after a daemon-reload: the router-advertised
// route gone 1.0 s, every default route gone 0.26 s) is not the SPAN change taking management away: the change stays. Nor is a
// management address gained.
func TestContract_NetSpan_AMomentaryGapOrAGainOnTheManagementSideIsNotUndone(t *testing.T) {
	t.Parallel()
	for _, marker := range []string{"mgmt-gap", "mgmt-gain"} {
		t.Run(marker, func(t *testing.T) {
			e := startSpan(t)
			e.m.Rule("networkctl", "reload", "", 0, "!"+marker, marker)
			e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
			if got, _ := e.m.ReadRoot(spanFile); got != spanWrittenEth1MAC {
				t.Fatalf("the file = %q", got)
			}
			if calls := e.m.Calls("networkctl"); len(calls) != 2 {
				t.Fatalf("networkctl ran an undo: %v", calls)
			}
		})
	}
}

// The burned-in addresses of the fake box's cards, as the kernel's link list gives them.
func spanLinks(_ *ops.Config, d *ops.Deps) {
	d.LinkKinds = func() ([]linkclass.NetlinkLink, error) {
		return []linkclass.NetlinkLink{
			{Index: 1, Name: "lo", Type: 772},
			{Index: 2, Name: "eth0", Type: 1, PermMAC: "02:00:00:00:00:01"},
			{Index: 3, Name: "eth1", Type: 1, PermMAC: "02:00:00:00:00:02"},
			{Index: 4, Name: "eth2", Type: 1, PermMAC: "02:00:00:00:00:03"},
		}, nil
	}
}

// The file a later release writes (format 1: the card matched by its burned-in address), left on a box whose host was rolled back
// to this release: it is the host's own file, its card is shown, choosing the same card changes nothing, an undo puts it back byte
// for byte, and "none" removes it.
func TestContract_NetSpan_ReadsTheAddressMatchedFileOfALaterRelease(t *testing.T) {
	t.Parallel()
	const v1 = "# vedette-span format=1\n" +
		"# Written by vedette-host. Do not edit: the host puts this file back.\n" +
		"# The SPAN port (eth1 when written): up, listening only, with no address (Settings > Box network).\n" +
		"[Match]\nPermanentMACAddress=02:00:00:00:00:02\n\n" +
		"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
		"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"
	e := startSpan(t, spanLinks)
	e.m.WriteRoot(spanFile, v1)
	e.m.WriteRoot("run/systemd/netif/links/3", "NETWORK_FILE=/etc/systemd/network/05-vedette-span.network\n")
	e.m.WriteRoot("run/systemd/network/10-netplan-eth2.network", "[Match]\nName=eth2\n") // eth2 may be chosen
	if st := spanState(t, e); st.Config.SPAN == nil || *st.Config.SPAN != "eth1" {
		t.Fatalf("state/net span %v", st.Config.SPAN)
	}
	if r := e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, ""); string(r.Result) != `{"changed":false,"confirm":false}` {
		t.Fatalf("the same card: %s", r.Result)
	}
	e.m.Rule("networkctl", "reload", "", 0, "!mgmt-moved", "mgmt-moved")
	e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth2")}, api.StatusFailed, api.CodeSpanNotApplied)
	if got, _ := e.m.ReadRoot(spanFile); got != v1 {
		t.Fatalf("the undo did not put the file back as it was: %q", got)
	}
	e.m.ClearRules("networkctl")
	e.m.Mark("mgmt-moved", false)
	calls := len(e.m.Calls("networkctl"))
	e.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
	if _, err := e.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the file is still there")
	}
	if c := e.m.Calls("networkctl")[calls:]; len(c) != 2 || strings.Join(c[1], " ") != "reconfigure eth1" {
		t.Fatalf("networkctl calls %v", c)
	}
}

// A file of a format this release does not know (a later release wrote it, then the host was rolled back) is not called edited:
// the refusal says where it comes from, nothing runs, and the state names no SPAN card.
func TestContract_NetSpan_LeavesTheFileOfANewerFormatAlone(t *testing.T) {
	t.Parallel()
	e := startSpan(t, spanLinks)
	newer := "# vedette-span format=2\n[Match]\nPath=pci-0000:03:00.0\n"
	e.m.WriteRoot(spanFile, newer)
	for _, a := range []api.NetSpanArgs{{}, {Iface: card("eth1")}} {
		ce := e.refusedWith(t, "net.span", a, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if !strings.Contains(ce.Message, "written by a later Vedette release (file format 2)") {
			t.Fatalf("refusal %q", ce.Message)
		}
	}
	if len(e.m.AllCalls()) != 0 {
		t.Fatalf("a program ran: %v", e.m.AllCalls())
	}
	if got, _ := e.m.ReadRoot(spanFile); got != newer {
		t.Fatal("the newer file was changed")
	}
	if st := spanState(t, e); st.Config.SPAN != nil {
		t.Fatalf("state/net span %v", *st.Config.SPAN)
	}
}

// The networkctl grammar: exactly the two command lines net.span runs.
func TestNetworkctlArgvIsFixed(t *testing.T) {
	t.Parallel()
	for _, ok := range [][]string{{"reload"}, {"reconfigure", "eth1"}, {"reconfigure", "enp1s0"}} {
		if err := ops.ValidateNetworkctl(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{}, {"reload", "x"}, {"reconfigure"}, {"reconfigure", "-a"}, {"reconfigure", "eth*"}, {"reconfigure", "a b"},
		{"reconfigure", "eth1", "eth2"}, {"down", "eth1"}, {"up", "eth1"}, {"reconfigure", "../x"}, {"reconfigure", strings.Repeat("a", 16)}} {
		if ops.ValidateNetworkctl(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A box whose network was set outside Vedette, and later handed over: the SPAN file net.span wrote then must not stay, or
// systemd-networkd would keep applying it to its card over netplan (the card chosen as the SPAN card or the management card
// would keep the old setting). net.apply removes the host's own file and tells networkd; a file someone changed at that name
// is refused with what to do, and nothing runs.
func TestContract_NetApply_RemovesTheSPANFileOfAnUnmanagedPast(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	n.establish(t)
	calls := len(n.m.AllCalls())

	n.m.WriteRoot(spanFile, strings.Replace(spanFileEth1, "DHCP=no", "DHCP=yes", 1))
	r := n.refusedWith(t, "net.apply", staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")), 412, api.CodeSpanBackendUnsupported)
	if !strings.Contains(r.Message, "Remove it, then apply again.") {
		t.Fatalf("refusal %q", r.Message)
	}
	if got := len(n.m.AllCalls()); got != calls {
		t.Fatalf("a program ran for a refused apply: %v", n.m.AllCalls()[calls:])
	}

	n.m.WriteRoot(spanFile, spanFileEth1)
	n.final(t, "net.apply", staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")), api.StatusSucceeded, "")
	if _, err := n.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the old SPAN file is still there")
	}
	if c := n.m.Calls("networkctl"); len(c) != 2 || strings.Join(c[0], " ") != "reload" || strings.Join(c[1], " ") != "reconfigure eth1" {
		t.Fatalf("networkctl calls %v", c)
	}
	// Applied the same again: no file, nothing more for networkd.
	n.final(t, "net.apply", staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")), api.StatusSucceeded, "")
	if c := n.m.Calls("networkctl"); len(c) != 2 {
		t.Fatalf("networkctl ran again: %v", c)
	}
}
