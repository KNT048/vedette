package host_test

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// A card an ifupdown stanza lists: when only its own plain stanza names it, the host takes the stanza over (comments it out with a
// marker, stops what ifupdown started, gives the card the udev rule), under every rule of host INV-8b, and puts it back on any
// failure, on Stop managing, on the package's release and at the start after a crash. Each test is a row of the reconcile matrix
// of the spec (PR 3b). The fake box is the one of the owners tests.

const (
	interfacesFile = "etc/network/interfaces"
	ifupBase       = "auto lo\niface lo inet loopback\n\nauto eth1\niface eth1 inet dhcp\n    pre-up /bin/true\n    metric 100\n\nallow-hotplug eth0\niface eth0 inet dhcp\n"
	ifupTaken      = "auto lo\niface lo inet loopback\n\n#vedette-taken# auto eth1\n#vedette-taken# iface eth1 inet dhcp\n" +
		"#vedette-taken#     pre-up /bin/true\n#vedette-taken#     metric 100\n\nallow-hotplug eth0\niface eth0 inet dhcp\n"
)

// ifupBox makes the stanza the card's listing and nothing else configure it.
func ifupBox(h *healEnv, text string) {
	h.m.RemoveRoot("proc/412/comm") // systemd-networkd does not run
	h.m.WriteRoot(interfacesFile, text)
	h.m.WriteRoot("sys/class/net/eth1/flags", "0x1003\n")
	h.m.WriteRoot("proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n")
	h.m.RuleText("udevadm", "trigger", "", 0, "", "udev")
}

// quietAfterUdev gives the card no address once udev was told to trigger: the rule shows its effect.
func quietAfterUdev(box *interface {
	Marked(string) bool
	WriteRoot(string, string)
}) func(*ops.Config, *ops.Deps) {
	return func(_ *ops.Config, d *ops.Deps) {
		prior := d.Interfaces
		d.Interfaces = func() ([]ops.HostIface, error) {
			l, err := prior()
			if *box != nil && (*box).Marked("udev") {
				(*box).WriteRoot("proc/sys/net/ipv6/conf/eth1/disable_ipv6", "1\n") // the rule's SYSCTL, as udev applies it
				for i := range l {
					if l[i].Name == "eth1" {
						l[i].Addrs = nil
					}
				}
			}
			return l, err
		}
	}
}

func ifupCalls(h *healEnv) []string {
	var out []string
	for _, b := range []string{"ifdown", "ifup"} {
		for _, c := range h.m.Calls(b) {
			out = append(out, b+" "+strings.Join(c, " "))
		}
	}
	return out
}

func takenItems(h *healEnv) string { return h.ownFile() }

func TestContract_NetIfupdown_APlainStanzaIsTakenOverAfterTheOwnerIsSteadyAndThenLeftAlone(t *testing.T) {
	t.Parallel()
	var box interface {
		Marked(string) bool
		WriteRoot(string, string)
	}
	h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); box = h.m; h.putIntent(t, intentText(eth1Intent)) }, quietAfterUdev(&box))
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase || len(ifupCalls(h)) != 0 {
		t.Fatalf("the host wrote in its first look: %q %v", got, ifupCalls(h))
	}
	h.clock.Advance(3 * time.Minute)
	h.again(t)
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
		t.Fatalf("two looks were enough: %q", got)
	}
	h.again(t)
	if got, err := h.m.ReadRoot(interfacesFile); err != nil || got != ifupTaken {
		t.Fatalf("file %q %v; span_os %+v", got, err, spanOSOf(t, h))
	}
	if c := ifupCalls(h); strings.Join(c, "|") != "ifdown eth1" {
		t.Fatalf("calls %v", c)
	}
	if r, err := h.m.ReadRoot(udevRules); err != nil || !strings.Contains(r, `ATTR{address}=="02:00:00:00:00:02"`) {
		t.Fatalf("rule %q %v", r, err)
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
	if os := spanOSOf(t, h); os.Owner != api.NetSpanOwnerIfupdown {
		t.Fatalf("owner %q", os.Owner)
	}
	if own := takenItems(h); !strings.Contains(own, `"state":"done"`) || !strings.Contains(own, `"file":"/etc/network/interfaces"`) || !strings.Contains(own, `"kind":"ifupdown"`) {
		t.Fatalf("net-own.json %s", own)
	}
	if !notes(t, h, "net.span:ifupdown_taken") {
		t.Fatalf("audit %v", auditCodes(t, h.h))
	}
	// a look at the state it made: no program runs, nothing is written
	calls := len(h.m.AllCalls())
	h.again(t)
	h.again(t)
	if after := h.m.AllCalls()[calls:]; len(after) != 0 {
		t.Fatalf("a look at a stable state ran %v", after)
	}
	// the rule is removed by hand: only the rule comes back, the stanza stays commented and ifdown does not run again
	if err := os.Remove(h.m.Root + "/" + udevRules); err != nil {
		t.Fatal(err)
	}
	h.again(t)
	if r, _ := h.m.ReadRoot(udevRules); r == "" {
		t.Fatal("the rule did not come back")
	}
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupTaken || strings.Join(ifupCalls(h), "|") != "ifdown eth1" {
		t.Fatalf("file %q calls %v", got, ifupCalls(h))
	}
}

func TestContract_NetIfupdown_NoWriteWithoutTheRules(t *testing.T) {
	t.Parallel()
	byAdopted := strings.Replace(intentText(eth1Intent), `"by":"net.span"`, `"by":"adopted"`, 1)
	byProposal := strings.Replace(intentText(eth1Intent), `"by":"net.span"`, `"by":"proposal"`, 1)
	for _, c := range []struct {
		name   string
		pre    func(h *healEnv)
		reason string
	}{
		{"no consent", func(h *healEnv) { _ = os.Remove(h.m.CoreDBPath()); h.putIntent(t, intentText(eth1Intent)) }, api.NetSpanReasonConsent},
		{"a restore core proposed", func(h *healEnv) { h.putIntent(t, byProposal) }, api.NetSpanReasonNeedsChoice},
		{"an adopted card", func(h *healEnv) { h.putIntent(t, byAdopted) }, api.NetSpanReasonNeedsChoice},
		{"the card carried the box's connection once", func(h *healEnv) {
			h.putOwn(t, ownText(true, "", eth1Intent))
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
			h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); c.pre(h) })
			h.settle(t)
			h.again(t)
			wantSpanOS(t, h, api.NetSpanOSBlocked, c.reason)
			if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase || len(h.m.AllCalls()) != 0 {
				t.Fatalf("a write: %q %v", got, h.m.AllCalls())
			}
			if _, err := h.m.ReadRoot(udevRules); err == nil {
				t.Fatal("a rule was written")
			}
		})
	}
}

// Everything the scan does not fully understand stays blocked, configured, with no program run and no file written.
func TestContract_NetIfupdown_ANonPlainListingIsLeftAlone(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"a static stanza":         "auto eth1\niface eth1 inet static\n  address 10.1.1.2/24\n",
		"a bridge port":           "auto eth1\niface eth1 inet manual\nauto br0\niface br0 inet dhcp\n  bridge_ports eth1\n",
		"a shared auto line":      "auto eth0 eth1\niface eth0 inet dhcp\niface eth1 inet dhcp\n",
		"inet dhcp, inet6 static": "auto eth1\niface eth1 inet dhcp\niface eth1 inet6 static\n  address fd00::2/64\n",
		"CRLF":                    "auto eth1\r\niface eth1 inet dhcp\r\n",
		"a mapping":               "mapping eth*\n  script /bin/x\nauto eth1\niface eth1 inet dhcp\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := startHeal(t, func(h *healEnv) { ifupBox(h, text); h.putIntent(t, intentText(eth1Intent)) })
			h.settle(t)
			wantSpanOS(t, h, api.NetSpanOSBlocked, api.SpanBlockConfigured)
			if got, _ := h.m.ReadRoot(interfacesFile); got != text || len(h.m.AllCalls()) != 0 {
				t.Fatalf("a program ran or a file changed: %q %v", got, h.m.AllCalls())
			}
		})
	}
}

// The guard: a card that does not show the rule's effect, or a management side that lost something while the card settled, undoes
// the change: the stanza is back byte for byte and ifup ran on the card.
func TestContract_NetIfupdown_TheGuardPutsTheStanzaBack(t *testing.T) {
	t.Parallel()
	t.Run("the card does not show the effect", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); h.putIntent(t, intentText(eth1Intent)) }) // the card keeps an address
		h.settle(t)
		h.again(t)
		wantSpanOS(t, h, api.NetSpanOSBlocked, api.NetSpanReasonRuleIneffective)
		if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
			t.Fatalf("file %q", got)
		}
		if c := ifupCalls(h); len(c) < 2 || c[len(c)-1] != "ifup eth1" {
			t.Fatalf("calls %v", c)
		}
		if _, err := h.m.ReadRoot(udevRules); err == nil {
			t.Fatal("the rule stayed")
		}
		if strings.Contains(takenItems(h), `"tool":"ifupdown"`) {
			t.Fatalf("an item is left: %s", takenItems(h))
		}
	})
	t.Run("the management side loses its default route", func(t *testing.T) {
		var box interface {
			Marked(string) bool
			WriteRoot(string, string)
		}
		var hp *healEnv
		lost := false
		h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); hp, box = h, h.m; h.putIntent(t, intentText(eth1Intent)) }, quietAfterUdev(&box),
			func(_ *ops.Config, d *ops.Deps) {
				d.Sleep = func(ctx context.Context, _ time.Duration) bool {
					if hp != nil && box.Marked("udev") && !lost {
						lost = true
						hp.m.RemoveRoot("proc/net/route") // the default route of the management card goes while the card settles
					}
					return ctx.Err() == nil
				}
			})
		h.settle(t)
		if !lost {
			t.Fatal("the take-over never reached the settle guard")
		}
		wantSpanOS(t, h, api.NetSpanOSBlocked, "not_applied")
		if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
			t.Fatalf("file %q", got)
		}
		if c := ifupCalls(h); c[len(c)-1] != "ifup eth1" || strings.Contains(takenItems(h), `"tool":"ifupdown"`) {
			t.Fatalf("calls %v own %s", c, takenItems(h))
		}
	})
}

func TestContract_NetIfupdown_AFailedChangeByAPersonLeavesTheStanzaAndRunsIfup(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase) }) // the card keeps an address: the effect never shows
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusFailed, api.CodeSpanNotApplied)
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
		t.Fatalf("file %q", got)
	}
	if c := ifupCalls(h); len(c) < 2 || c[0] != "ifdown eth1" || c[len(c)-1] != "ifup eth1" {
		t.Fatalf("calls %v", c)
	}
	if strings.Contains(h.intent(), `"mac"`) {
		t.Fatalf("the choice was kept: %s", h.intent())
	}
}

func TestContract_NetIfupdown_APersonsChoiceTakesTheStanzaOverAtOnceAndChoosingNoneRestoresIt(t *testing.T) {
	t.Parallel()
	t.Run("no consent", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); _ = os.Remove(h.m.CoreDBPath()) })
		h.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusPreconditionFailed, api.CodeSpanBackendUnsupported)
		if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase || len(h.m.AllCalls()) != 0 {
			t.Fatalf("a write: %q %v", got, h.m.AllCalls())
		}
	})
	t.Run("a proposal is refused", func(t *testing.T) {
		h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase) })
		h.refused(t, "net.span", api.NetSpanArgs{Iface: card("eth1"), Proposal: true}, http.StatusPreconditionFailed, api.CodeSpanNeedsChoice)
	})
	t.Run("consent: taken at once, restored by choosing none", func(t *testing.T) {
		var box interface {
			Marked(string) bool
			WriteRoot(string, string)
		}
		h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); box = h.m }, quietAfterUdev(&box))
		h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		if got, _ := h.m.ReadRoot(interfacesFile); got != ifupTaken {
			t.Fatalf("file %q", got)
		}
		if !strings.Contains(h.intent(), `"by":"net.span"`) || !strings.Contains(h.ownFile(), `"kind":"ifupdown"`) || !strings.Contains(h.ownFile(), `"state":"done"`) {
			t.Fatalf("intent %s own %s", h.intent(), h.ownFile())
		}
		h.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
		if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
			t.Fatalf("file %q", got)
		}
		if _, err := h.m.ReadRoot(udevRules); err == nil {
			t.Fatal("the rule stayed")
		}
		if c := ifupCalls(h); c[len(c)-1] != "ifup eth1" || strings.Contains(h.ownFile(), `"tool":"ifupdown"`) {
			t.Fatalf("calls %v own %s", c, h.ownFile())
		}
	})
}

func TestContract_NetIfupdown_StopManagingAndThePackageReleasePutTheStanzaBack(t *testing.T) {
	t.Parallel()
	var box interface {
		Marked(string) bool
		WriteRoot(string, string)
	}
	h := startHeal(t, func(h *healEnv) { ifupBox(h, ifupBase); box = h.m }, quietAfterUdev(&box))
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupTaken {
		t.Fatalf("file %q", got)
	}
	// the package's release keeps the choice: the stanza is back, the host takes it over again at its next steady look
	if err := h.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase || strings.Contains(h.ownFile(), `"tool":"ifupdown"`) {
		t.Fatalf("file %q own %s", got, h.ownFile())
	}
	if _, err := h.m.ReadRoot(udevRules); err == nil {
		t.Fatal("the rule stayed")
	}
	if !strings.Contains(h.intent(), `"mac":"`+eth1Intent+`"`) {
		t.Fatalf("the intent was not kept: %s", h.intent())
	}
	h.settle(t)
	h.again(t)
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupTaken {
		t.Fatalf("not taken again: %q; span_os %+v", got, spanOSOf(t, h))
	}
	// Stop managing: the same restore, and the card is forgotten
	h.final(t, "net.release", struct{}{}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase || strings.Contains(h.ownFile(), `"tool":"ifupdown"`) {
		t.Fatalf("file %q own %s", got, h.ownFile())
	}
	if c := ifupCalls(h); c[len(c)-1] != "ifup eth1" || !strings.Contains(h.intent(), `"spans":[]`) {
		t.Fatalf("calls %v intent %s", c, h.intent())
	}
	h.clock.Advance(time.Hour)
	h.again(t)
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
		t.Fatalf("the host took the stanza over after Stop managing: %q", got)
	}
}

func TestContract_NetIfupdown_AHostKilledInTheMiddleRestoresAtStart(t *testing.T) {
	t.Parallel()
	item := `{"id":"abc","tool":"ifupdown","file":"/etc/network/interfaces","card":"eth1","mac":"` + eth1Intent +
		`","sha_before":"","sha_after":"","mode":384,"uid":0,"gid":0,"state":"pending"}`
	own := strings.Replace(ownText(true, ""), `"taken":[]`, `"taken":[`+item+`]`, 1)
	h := startHeal(t, func(h *healEnv) {
		ifupBox(h, ifupTaken)
		h.m.WriteRoot(udevRules, "# Written by vedette-host. Do not edit: the host rewrites this file.\n")
		h.putOwn(t, own)
	})
	if got, _ := h.m.ReadRoot(interfacesFile); got != ifupBase {
		t.Fatalf("file %q", got)
	}
	if c := ifupCalls(h); len(c) != 1 || c[0] != "ifup eth1" {
		t.Fatalf("calls %v", c)
	}
	if _, err := h.m.ReadRoot(udevRules); err == nil {
		t.Fatal("the rule of the unfinished change stayed")
	}
	if strings.Contains(h.ownFile(), `"tool":"ifupdown"`) || !notes(t, h, "net.span:ifupdown_recovered") {
		t.Fatalf("own %s audit %v", h.ownFile(), auditCodes(t, h.h))
	}
}
