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

// Stop managing (net.release) and the package's release on remove: the host puts back what it changed for the SPAN card.

func TestContract_NetRelease_StopManagingPutsTheCardBackAndForgetsIt(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("the file = %q", got)
	}
	h.final(t, "net.release", struct{}{}, api.StatusSucceeded, "")
	if _, err := h.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the file stayed")
	}
	if !strings.Contains(h.intent(), `"spans":[]`) {
		t.Fatalf("intent %s", h.intent())
	}
	if !strings.Contains(h.ownFile(), `"released":{"mac":"`+eth1Intent+`"`) || !strings.Contains(h.ownFile(), `"consent":{"v":2`) {
		t.Fatalf("net-own.json %s", h.ownFile())
	}
	calls := len(h.m.AllCalls())
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSReleased, "")
	if os := spanOSOf(t, h); os.MAC != eth1Intent || os.Card != "eth1" {
		t.Fatalf("span_os %+v", os)
	}
	h.clock.Advance(time.Hour)
	h.again(t)
	if got, _ := h.m.ReadRoot(spanFile); got != "" || len(h.m.AllCalls()) != calls {
		t.Fatalf("the host put the file back after Stop managing: %q %v", got, h.m.AllCalls()[calls:])
	}
	// "Manage this card again" is a plain choice: it writes and clears released
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm || strings.Contains(h.ownFile(), `"released":{`) {
		t.Fatalf("file %q own %s", got, h.ownFile())
	}
	// nothing chosen: nothing to release
	h.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
	if r := h.final(t, "net.release", struct{}{}, api.StatusSucceeded, ""); string(r.Result) != `{"changed":false,"confirm":false}` {
		t.Fatalf("result %s", r.Result)
	}
}

func TestContract_NetRelease_RefusedOnABoxTheHostManages(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { handOver(h.sysEnv) })
	h.refused(t, "net.release", struct{}{}, http.StatusPreconditionFailed, api.CodeSpanNetworkManaged)
}

func TestContract_NetRelease_TakesNetworkManagersProfileAndTheCompanionFileAway(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { nmBox(h) })
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(keyfile); got == "" {
		t.Fatal("no profile")
	}
	h.final(t, "net.release", struct{}{}, api.StatusSucceeded, "")
	if got, _ := h.m.ReadRoot(keyfile); got != "" {
		t.Fatalf("keyfile stayed: %q", got)
	}
	if _, err := h.m.ReadRoot(companion); err == nil {
		t.Fatal("companion stayed")
	}
	deleted := false
	for _, c := range h.m.Calls("nmcli") {
		deleted = deleted || strings.Join(c, " ") == "connection delete vedette-span"
		if len(c) > 1 && c[1] == "modify" {
			t.Fatalf("nmcli modify: %v", c)
		}
	}
	if !deleted {
		t.Fatalf("the profile was not deleted: %v", h.m.Calls("nmcli"))
	}
}

// The package's release (vedette-host -release-network on remove): the files go, the choice and the consent stay, and a host that
// starts on the same state (a reinstall that keeps its data) puts the card back.
func TestContract_NetRelease_AReleaseOnRemoveKeepsTheChoiceAndAReinstallSetsTheCardAgain(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	own := h.ownFile()
	if err := h.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the file stayed")
	}
	if !strings.Contains(h.intent(), eth1Intent) || h.ownFile() != own {
		t.Fatalf("the choice or the consent changed: %s / %s", h.intent(), h.ownFile())
	}
	h.o.Close()
	h2 := &healEnv{sysEnv: h.sysEnv, ran: make(chan struct{}), tick: make(chan struct{})}
	o2 := h.m.Ops(h.clock.Now, spanLinks, func(_ *ops.Config, d *ops.Deps) {
		d.Interfaces, d.SpanWait = (&spanBox{m: h.m}).interfaces, h2.wait
		d.NetPoll, d.NetWait = time.Millisecond, 30*time.Millisecond
	})
	o2.Start(context.Background(), h.h.Server)
	t.Cleanup(o2.Close)
	h2.look(t)
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("the card was not set again: %q", got)
	}
}

// The package's release with no intent and no recorded owner (the files were lost) still takes the host's own keyfile away: it
// names its card itself, and with NetworkManager stopped no nmcli is needed.
func TestContract_NetRelease_ARemoveWithNoIntentStillTakesTheHostsKeyfileAway(t *testing.T) {
	t.Parallel()
	h := startHeal(t, nil)
	h.m.WriteRoot(keyfile, "# vedette-span format=1 owner=nm\n[connection]\nid=vedette-span\n\n[ethernet]\nmac-address=02:00:00:00:00:02\n")
	h.m.WriteRoot(companion, "# vedette-span-companion format=1\n[Match]\nPermanentMACAddress=02:00:00:00:00:02\n\n[Link]\nUnmanaged=yes\n")
	if err := h.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{keyfile, companion} {
		if got, _ := h.m.ReadRoot(f); got != "" {
			t.Fatalf("%s stayed: %q", f, got)
		}
	}
	if len(h.m.Calls("nmcli")) != 0 {
		t.Fatalf("nmcli ran with NetworkManager stopped: %v", h.m.Calls("nmcli"))
	}
}

// The keep-network marker an update (install.sh --uninstall --keep-data) leaves: the release keeps the card's file, no tool runs for
// the card, and a host that starts again on the same state finds the file as it was.
func TestContract_NetRelease_AFreshKeepNetworkMarkerKeepsTheCardsFilesAcrossTheUpdate(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	before, _ := h.m.ReadRoot(spanFile)
	if before != spanWrittenEth1Perm {
		t.Fatalf("the file = %q", before)
	}
	marker := "var/lib/vedette-install/keep-network"
	h.m.WriteRoot(marker, "")
	now := h.clock.Now()
	if err := os.Chtimes(h.m.Root+"/"+marker, now, now); err != nil {
		t.Fatal(err)
	}
	tools := func() int {
		n := 0
		for _, b := range []string{"networkctl", "nmcli", "udevadm"} {
			n += len(h.m.Calls(b))
		}
		return n
	}
	calls := tools()
	if err := h.o.ReleaseNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after, _ := h.m.ReadRoot(spanFile); after != before {
		t.Fatalf("the file changed: %q", after)
	}
	if _, err := os.Lstat(h.m.Root + "/" + marker); !os.IsNotExist(err) {
		t.Fatalf("the marker stayed: %v", err)
	}
	if tools() != calls {
		t.Fatalf("a tool ran for the card: %d calls before, %d after", calls, tools())
	}
	if !h.o.NetworkKept() {
		t.Fatal("the release did not say it kept the files")
	}
}
