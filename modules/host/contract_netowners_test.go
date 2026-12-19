package host_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// Who sets the SPAN card: the host keeps it right through the tool that owns it (systemd-networkd, NetworkManager, or a udev rule
// when no tool configures the card), and writes through a tool it did not write for only under the rules of host INV-8b: consent,
// a person's choice, a card that never carried the box's connection, a default route elsewhere, an owner seen steadily. Each
// test is a row of the reconcile matrix of the spec. The fake box is the one of net.span with the fakes of nmcli and udevadm.

const (
	eth1Mac  = "02:00:00:00:00:02"
	nmDevOff = "eth0:ethernet:connected:Wired\neth1:ethernet:disconnected:--\n"
	nmDevOn  = "eth0:ethernet:connected:Wired\neth1:ethernet:connected:vedette-span\n"
	nmOwnOK  = "disabled\ndisabled\n02\\:00\\:00\\:00\\:00\\:02\n"
)

const keyfile = "etc/NetworkManager/system-connections/vedette-span.nmconnection"
const companion = "etc/systemd/network/04-vedette-span-unmanaged.network"
const udevRules = "etc/udev/rules.d/60-vedette-span.rules"

// nmBox makes NetworkManager the owner of eth1: it runs, lists eth1 as managed, and takes the host's profile up when told to.
func nmBox(h *healEnv) {
	h.m.WriteRoot("proc/77/comm", "NetworkManager\n")
	h.m.WriteRoot("sys/class/net/eth1/flags", "0x1003\n")
	h.m.WriteRoot("sys/class/net/eth1/carrier", "1\n")
	h.m.WriteRoot("proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n")
	h.m.RuleText("nmcli", "connection up vedette-span", "", 0, "", "nmup")
	h.m.RuleText("nmcli", "DEVICE,TYPE,STATE,CONNECTION device", nmDevOn, 0, "nmup", "")
	h.m.RuleText("nmcli", "DEVICE,TYPE,STATE,CONNECTION device", nmDevOff, 0, "", "")
	h.m.RuleText("nmcli", "NAME connection show", "Wired\nvedette-span\n", 0, "nmup", "")
	h.m.RuleText("nmcli", "NAME connection show", "Wired\n", 0, "", "")
	h.m.RuleText("nmcli", "802-3-ethernet.mac-address", nmOwnOK, 0, "", "")
}

// ownText is net-own.json of a box that consented by an update, with the given management cards.
func ownText(mgmt ...string) string {
	c := `{"v":1,"at":"2026-11-09T12:00:00Z","via":"update","noticed":false}`
	m := []string{}
	for _, x := range mgmt {
		m = append(m, `{"mac":"`+x+`","at":"2026-11-09T12:00:00Z"}`)
	}
	return `{"v":1,"first_start":"2026-11-09T12:00:00Z","consent":` + c + `,"mgmt":[` + strings.Join(m, ",") + `],"taken":[],"owner":null,"released":null}`
}

func (h *healEnv) putOwn(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.m.State, "net-own.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *healEnv) ownFile() string {
	b, _ := os.ReadFile(filepath.Join(h.m.State, "net-own.json"))
	return string(b)
}

func (h *healEnv) nmcliWrites() int {
	n := 0
	for _, c := range h.m.Calls("nmcli") {
		if len(c) > 0 && (c[0] == "connection") {
			n++
		}
	}
	return n
}

// settle lets the host see the owner long enough to act on it: past the first two minutes, then two looks (the third is the one
// that may write).
func (h *healEnv) settle(t *testing.T) {
	t.Helper()
	h.clock.Advance(3 * time.Minute)
	h.again(t)
	h.again(t)
}

func TestContract_NetOwners_ANetworkManagerCardIsSetByItsProfileAfterTheOwnerIsSteady(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h); h.putIntent(t, intentText(eth1Intent)) })
	// the first look and the second see the owner: nothing is written yet
	if got, _ := h.m.ReadRoot(keyfile); got != "" || h.nmcliWrites() != 0 {
		t.Fatalf("the host wrote in its first look: %q %v", got, h.m.Calls("nmcli"))
	}
	if os := spanOSOf(t, h); os != nil && os.Status == api.NetSpanOSHealed {
		t.Fatalf("span_os %+v", os)
	}
	h.clock.Advance(3 * time.Minute)
	h.again(t)
	if got, _ := h.m.ReadRoot(keyfile); got != "" {
		t.Fatalf("two looks were enough: %q", got)
	}
	h.again(t)
	got, err := h.m.ReadRoot(keyfile)
	if err != nil || !strings.HasPrefix(got, "# vedette-span format=1 owner=nm\n") || !strings.Contains(got, "mac-address=02:00:00:00:00:02") {
		t.Fatalf("keyfile %q %v; span_os %+v", got, err, spanOSOf(t, h))
	}
	if c, err := h.m.ReadRoot(companion); err != nil || !strings.Contains(c, "PermanentMACAddress=02:00:00:00:00:02") {
		t.Fatalf("companion %q %v", c, err)
	}
	if _, err := h.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the networkd file was written for an NetworkManager card")
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
	if os := spanOSOf(t, h); os.Owner != api.NetSpanOwnerNM {
		t.Fatalf("owner %q", os.Owner)
	}
	if !strings.Contains(h.ownFile(), `"kind":"nm"`) {
		t.Fatalf("net-own.json %s", h.ownFile())
	}
	// idempotence: a look at the state it made runs one nmcli read and writes nothing
	calls := len(h.m.AllCalls())
	h.again(t)
	if after := h.m.AllCalls()[calls:]; len(after) != 1 || !strings.HasPrefix(after[0], "nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device") {
		t.Fatalf("a look at a stable state ran %v", after)
	}
}

func TestContract_NetOwners_NoForeignWriteWithoutTheRules(t *testing.T) {
	t.Parallel()
	byAdopted := strings.Replace(intentText(eth1Intent), `"by":"net.span"`, `"by":"adopted"`, 1)
	byProposal := strings.Replace(intentText(eth1Intent), `"by":"net.span"`, `"by":"proposal"`, 1)
	for _, c := range []struct {
		name   string
		pre    func(h *healEnv)
		reason string
	}{
		{"no consent", func(h *healEnv) { _ = os.Remove(h.m.CoreDBPath()); h.putIntent(t, intentText(eth1Intent)) }, api.NetSpanReasonConsent},
		{"a restore core proposed, not a person's choice", func(h *healEnv) { h.putIntent(t, byProposal) }, api.NetSpanReasonNeedsChoice},
		{"an adopted card", func(h *healEnv) { h.putIntent(t, byAdopted) }, api.NetSpanReasonNeedsChoice},
		{"the card carried the box's connection once", func(h *healEnv) {
			h.putOwn(t, ownText(eth1Intent))
			h.putIntent(t, intentText(eth1Intent))
		}, api.NetSpanReasonManagement},
		{"no default route on another card", func(h *healEnv) {
			h.putIntent(t, intentText(eth1Intent))
			h.m.WriteRoot("proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
		}, api.NetSpanReasonNoReference},
		{"the card has no burned-in address", func(h *healEnv) {
			h.putIntent(t, strings.Replace(intentText(eth1Intent), `"perm":true`, `"perm":false`, 1))
		}, api.NetSpanReasonNoHWAddress},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := startHeal(t, func(h *healEnv) { nmBox(h); c.pre(h) })
			h.settle(t)
			h.again(t)
			wantSpanOS(t, h, api.NetSpanOSBlocked, c.reason)
			if got, _ := h.m.ReadRoot(keyfile); got != "" || h.nmcliWrites() != 0 {
				t.Fatalf("a write: %q %v", got, h.m.Calls("nmcli"))
			}
			if _, err := h.m.ReadRoot(companion); err == nil {
				t.Fatal("the companion file was written")
			}
		})
	}
}

func TestContract_NetOwners_ATransientOwnerChangeMovesNothing(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h); h.putIntent(t, intentText(eth1Intent)) })
	h.settle(t)
	h.again(t)
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatalf("no profile: span_os %+v", spanOSOf(t, h))
	}
	// NetworkManager restarts: for two looks nothing runs it. The profile stays, no rule is written, nothing is removed.
	h.m.RemoveRoot("proc/77/comm")
	h.m.WriteRoot("run/systemd/netif/links/3", "ADMIN_STATE=unmanaged\n")
	for range 2 {
		h.again(t)
	}
	if _, err := h.m.ReadRoot(udevRules); err == nil {
		t.Fatal("a udev rule was written in a transient")
	}
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatal("the NetworkManager profile was removed in a transient")
	}
	h.m.WriteRoot("proc/77/comm", "NetworkManager\n")
	h.again(t)
	if got, _ := h.m.ReadRoot(keyfile); got == "" || !strings.Contains(h.ownFile(), `"kind":"nm"`) {
		t.Fatalf("after NetworkManager came back: %q %s", got, h.ownFile())
	}
}

func TestContract_NetOwners_ACardNoToolConfiguresGetsOneUdevRuleThatMustShow(t *testing.T) {
	t.Parallel()
	noTool := func(h *healEnv) {
		h.m.RemoveRoot("proc/412/comm") // networkd does not run: ifupdown, or nothing
		h.putIntent(t, intentText(eth1Intent))
		h.m.WriteRoot("sys/class/net/eth1/flags", "0x1003\n")
		h.m.WriteRoot("proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n")
	}
	// the rule works: once udev is told to trigger (the marker), the card shows no address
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
	t.Run("the effect shows: the rule stays", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { noTool(h); box = h.m; h.m.RuleText("udevadm", "trigger", "", 0, "", "udev") }, quiet)
		h.settle(t)
		h.again(t)
		got, err := h.m.ReadRoot(udevRules)
		if err != nil || !strings.Contains(got, `ATTR{address}=="02:00:00:00:00:02"`) {
			t.Fatalf("rule %q %v; span_os %+v", got, err, spanOSOf(t, h))
		}
		wantSpanOS(t, h, api.NetSpanOSHealed, "")
		if os := spanOSOf(t, h); os.Owner != api.NetSpanOwnerNone {
			t.Fatalf("owner %q", os.Owner)
		}
		var argv []string
		for _, c := range h.m.Calls("udevadm") {
			argv = append(argv, strings.Join(c, " "))
		}
		if strings.Join(argv, "|") != "control --reload|trigger --action=add --subsystem-match=net --attr-match=address=02:00:00:00:00:02" {
			t.Fatalf("udevadm calls %v", argv)
		}
	})
	t.Run("the card still holds an address: the rule is taken back", func(t *testing.T) {
		h := startHeal(t, noTool)
		h.settle(t)
		h.again(t)
		wantSpanOS(t, h, api.NetSpanOSBlocked, api.NetSpanReasonRuleIneffective)
		if got, _ := h.m.ReadRoot(udevRules); got != "" {
			t.Fatalf("an ineffective rule stayed: %q", got)
		}
	})
}

// An ifupdown stanza that is not a plain dhcp or manual one (here a static address) is left alone; the plain ones are taken over
// (contract_netifupdown_test.go).
func TestContract_NetOwners_ACardAnIfupdownStanzaListsIsLeftAlone(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		h.m.RemoveRoot("proc/412/comm")
		h.m.WriteRoot("etc/network/interfaces", "auto eth1\niface eth1 inet static\n  address 10.1.1.2/24\n")
		h.putIntent(t, intentText(eth1Intent))
	})
	h.settle(t)
	wantSpanOS(t, h, api.NetSpanOSBlocked, api.SpanBlockConfigured)
	if len(h.m.AllCalls()) != 0 {
		t.Fatalf("a program ran: %v", h.m.AllCalls())
	}
	if _, err := h.m.ReadRoot(udevRules); err == nil {
		t.Fatal("a rule for a card ifupdown lists")
	}
}

func TestContract_NetOwners_AProfileCalledVedetteSpanThatIsNotTheHostsIsNeverTouched(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		nmBox(h)
		h.m.ClearRules("nmcli")
		h.m.RuleText("nmcli", "DEVICE,TYPE,STATE,CONNECTION device", nmDevOff, 0, "", "")
		h.m.RuleText("nmcli", "NAME connection show", "Wired\nvedette-span\n", 0, "", "")
		h.m.RuleText("nmcli", "802-3-ethernet.mac-address", "auto\nauto\n02\\:00\\:00\\:00\\:00\\:02\n", 0, "", "")
		h.putIntent(t, intentText(eth1Intent))
	})
	h.settle(t)
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSBlocked, api.SpanBlockConfigured)
	if h.nmcliWrites() != 0 {
		t.Fatalf("nmcli: %v", h.m.Calls("nmcli"))
	}
}

func TestContract_NetOwners_ACardAVirtualMachineUsesIsFinalUnlessAPersonChoosesItAnyway(t *testing.T) {
	t.Parallel()
	vm := "<domain><devices><interface type='direct'><source dev='eth1'/></interface></devices></domain>"
	h := startHeal(t, func(h *healEnv) {
		h.m.WriteRoot("etc/libvirt/qemu/vm1.xml", vm)
		h.putIntent(t, intentText(eth1Intent))
	})
	wantSpanOS(t, h, api.NetSpanOSBlocked, api.SpanBlockRoleVM)
	if b, _ := blockOf(spanState(t, h.sysEnv), "eth1"); b != api.SpanBlockRoleVM {
		t.Fatalf("span_block %q", b)
	}
	if _, err := h.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the file was written for a card a virtual machine uses")
	}
	h.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanCardInUse)
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1"), Anyway: true}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("the file = %q", got)
	}
	if !strings.Contains(h.intent(), `"anyway":true`) {
		t.Fatalf("intent %s", h.intent())
	}
	h.clock.Advance(time.Minute)
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSOK, "") // the upkeep does not block it again
	// a block that is not a role is final even with anyway
	h.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth0"), Anyway: true}, http.StatusPreconditionFailed, api.CodeSpanCardInUse)
}

func TestContract_NetOwners_ACoreProposalIsRefusedForAToolTheHostDoesNotWriteFor(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h) })
	h.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1"), Proposal: true}, http.StatusPreconditionFailed, api.CodeSpanNeedsChoice)
	if len(h.m.Calls("nmcli")) > 0 && h.nmcliWrites() != 0 {
		t.Fatal("a write")
	}
	// the same proposal for a systemd-networkd card is accepted and kept as a proposal
	h2 := startHeal(t, nil)
	h2.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1"), Proposal: true}, api.StatusSucceeded, "")
	if !strings.Contains(h2.intent(), `"by":"proposal"`) {
		t.Fatalf("intent %s", h2.intent())
	}
}

func TestContract_NetOwners_APersonsChoiceOnANetworkManagerBoxNeedsConsentAndAReference(t *testing.T) {
	t.Parallel()
	t.Run("no consent", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { nmBox(h); _ = os.Remove(h.m.CoreDBPath()) })
		ce := h.refusedWith(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if !strings.Contains(ce.Message, "has not agreed") {
			t.Fatalf("message %q", ce.Message)
		}
	})
	t.Run("consent: the profile is written at once, the person is there", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { nmBox(h) })
		h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		if got, err := h.m.ReadRoot(keyfile); err != nil || got == "" {
			t.Fatalf("keyfile %q %v", got, err)
		}
		if !strings.Contains(h.intent(), `"by":"net.span"`) || !strings.Contains(h.ownFile(), `"kind":"nm"`) {
			t.Fatalf("intent %s own %s", h.intent(), h.ownFile())
		}
		h.again(t)
		if os := spanState(t, h.sysEnv).SpanOS; os == nil || os.Owner != api.NetSpanOwnerNM || os.Status != api.NetSpanOSOK {
			t.Fatalf("span_os %+v", os)
		}
		// choosing no card takes the host's files away again
		h.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
		if got, _ := h.m.ReadRoot(keyfile); got != "" {
			t.Fatalf("keyfile stayed: %q", got)
		}
		if _, err := h.m.ReadRoot(companion); err == nil {
			t.Fatal("the companion file stayed")
		}
	})
}

func TestContract_NetOwners_GetNetShowsTheOwnerTheConsentAndTheRoles(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		nmBox(h)
		h.m.WriteRoot("etc/containers/networks/lan.json", `{"driver":"macvlan","network_interface":"eth2"}`)
		h.putIntent(t, intentText(eth1Intent))
	})
	st := spanState(t, h.sysEnv)
	if st.Consent == nil || st.Consent.Via != api.NetConsentUpdate || st.Consent.V != 2 {
		t.Fatalf("consent %+v", st.Consent)
	}
	if b, _ := blockOf(st, "eth2"); b != api.SpanBlockConfigured && b != api.SpanBlockRoleContainer {
		t.Fatalf("eth2 span_block %q", b)
	}
	h2 := startHeal(t, func(h *healEnv) { _ = os.Remove(h.m.CoreDBPath()) })
	if st := spanState(t, h2.sysEnv); st.Consent != nil {
		t.Fatalf("consent %+v on a box with none", st.Consent)
	}
}

func TestContract_NetOwners_TheNoWriteWhileSomethingElseWritesRowsOfTheMatrix(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		nmBox(h)
		h.putIntent(t, intentText(eth1Intent))
		h.m.WriteRoot("proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	}, func(_ *ops.Config, d *ops.Deps) { d.NetPending = func() bool { return true } })
	h.settle(t)
	if got, _ := h.m.ReadRoot(keyfile); got != "" || len(h.m.AllCalls()) != 0 {
		t.Fatalf("a write while a change waits for confirmation: %q %v", got, h.m.AllCalls())
	}
}

// The owner of the card changes for good (NetworkManager stops for the rest of the time and networkd holds the card): the host's
// own 04- companion goes in the same write as the 05- file, so the new file takes effect at once; the earlier owner's keyfile
// goes only after the new owner is seen in place twice more, and with NetworkManager stopped that needs no nmcli.
func TestContract_NetOwners_ASwitchFromNetworkManagerToNetworkdWritesTheFileAtOnceAndCleansTheOldFilesLater(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h); h.putIntent(t, intentText(eth1Intent)) })
	h.settle(t)
	h.again(t)
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatalf("no profile: span_os %+v", spanOSOf(t, h))
	}
	if _, err := h.m.ReadRoot(companion); err != nil {
		t.Fatal("no companion")
	}
	h.m.RemoveRoot("proc/77/comm")
	h.m.WriteRoot("proc/78/comm", "systemd-network\n")
	h.m.WriteRoot("run/systemd/netif/links/3", "ADMIN_STATE=unmanaged\n")
	h.settle(t)
	h.again(t)
	if got, err := h.m.ReadRoot(spanFile); err != nil || got != spanWrittenEth1Perm {
		t.Fatalf("the networkd file: %q %v; own %s; span_os %+v", got, err, h.ownFile(), spanOSOf(t, h))
	}
	if _, err := h.m.ReadRoot(companion); err == nil {
		t.Fatal("the companion stayed next to the networkd file")
	}
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatal("the earlier owner's keyfile went before the new owner was seen in place")
	}
	for range 4 {
		h.again(t)
	}
	if got, _ := h.m.ReadRoot(keyfile); got != "" {
		t.Fatalf("the keyfile stayed: own %s", h.ownFile())
	}
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("the networkd file went: %q", got)
	}
	if strings.Contains(h.ownFile(), `"prev"`) && !strings.Contains(h.ownFile(), `"prev":""`) {
		t.Fatalf("the earlier owner is still recorded: %s", h.ownFile())
	}
}

// The other way: a card networkd holds is taken over by NetworkManager; the networkd file goes once NetworkManager is in place.
func TestContract_NetOwners_ASwitchFromNetworkdToNetworkManagerRemovesTheNetworkdFileLater(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		h.putIntent(t, intentText(eth1Intent))
		h.m.WriteRoot("proc/78/comm", "systemd-network\n")
	})
	h.settle(t)
	h.again(t)
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("no networkd file: %q; span_os %+v", got, spanOSOf(t, h))
	}
	nmBox(h)
	h.m.RemoveRoot("run/systemd/netif/links/3")
	h.putOwn(t, strings.Replace(h.ownFile(), `"consent":null`, `"consent":{"v":1,"at":"2026-11-09T12:00:00Z","via":"update","noticed":false}`, 1))
	for range 8 {
		h.settle(t)
		h.again(t)
		if got, _ := h.m.ReadRoot(spanFile); got == "" {
			break
		}
	}
	if got, _ := h.m.ReadRoot(spanFile); got != "" {
		t.Fatalf("the networkd file stayed: own %s span_os %+v", h.ownFile(), spanOSOf(t, h))
	}
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatal("no NetworkManager profile")
	}
}

// A person who clears the SPAN card between a switch and its cleanup leaves none of the earlier owner's files behind.
func TestContract_NetOwners_ClearingTheCardAfterASwitchAlsoRemovesTheEarlierOwnersFiles(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h); h.putIntent(t, intentText(eth1Intent)) })
	h.settle(t)
	h.again(t)
	h.m.RemoveRoot("proc/77/comm")
	h.m.WriteRoot("proc/78/comm", "systemd-network\n")
	h.m.WriteRoot("run/systemd/netif/links/3", "ADMIN_STATE=unmanaged\n")
	h.settle(t)
	h.again(t)
	if got, _ := h.m.ReadRoot(spanFile); got == "" {
		t.Fatalf("no switch: %s", h.ownFile())
	}
	h.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
	for _, f := range []string{spanFile, keyfile, companion} {
		if got, _ := h.m.ReadRoot(f); got != "" {
			t.Fatalf("%s stayed: %q", f, got)
		}
	}
}

// GET net is a read: it runs no program (NET-1), however long ago the upkeep last looked at NetworkManager.
func TestContract_NetOwners_GetNetRunsNoProgramAndServesWhatTheUpkeepRead(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h); h.putIntent(t, intentText(eth1Intent)) })
	h.settle(t)
	h.clock.Advance(time.Hour) // far past any cache age
	calls := len(h.m.AllCalls())
	st := spanState(t, h.sysEnv)
	spanState(t, h.sysEnv)
	if after := h.m.AllCalls()[calls:]; len(after) != 0 {
		t.Fatalf("GET net ran %v", after)
	}
	if os := st.SpanOS; os == nil || os.Owner != api.NetSpanOwnerNM {
		t.Fatalf("span_os %+v", st.SpanOS)
	}
}
