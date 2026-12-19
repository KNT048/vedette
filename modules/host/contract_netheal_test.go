package host_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// The host keeps the SPAN setting a person chose in step with the box: net-intent.json in its state directory outlives a reinstall
// (--keep-data), and every look compares it with the networkd file. The fake box is the one of net.span (startSpan); the looks are
// counted through Deps.SpanWait, which is called after every look and releases the next one only when the test says so.

const intentFile = "net-intent.json"

type healEnv struct {
	*sysEnv
	ran, tick chan struct{}
}

func (h *healEnv) wait(ctx context.Context) bool {
	select {
	case h.ran <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	select {
	case <-h.tick:
		return true
	case <-ctx.Done():
		return false
	}
}

// look waits for the look that is running (or the one just released) to end.
func (h *healEnv) look(t *testing.T) {
	t.Helper()
	select {
	case <-h.ran:
	case <-time.After(10 * time.Second):
		t.Fatal("the SPAN upkeep did not finish a look")
	}
}

// again releases the next look and waits for it.
func (h *healEnv) again(t *testing.T) {
	t.Helper()
	select {
	case h.tick <- struct{}{}:
	case <-time.After(10 * time.Second):
		t.Fatal("the SPAN upkeep is not waiting")
	}
	h.look(t)
}

func (h *healEnv) intent() string {
	b, _ := os.ReadFile(filepath.Join(h.m.State, intentFile))
	return string(b)
}

func intentText(mac string) string {
	return `{"v":1,"spans":[{"mac":"` + mac + `","perm":true,"name_hint":"eth1","set_at":"2026-11-09T12:00:00Z","by":"net.span"}],"writes":[]}`
}

const eth1Intent = "02:00:00:00:00:02"

// startHeal starts the span box with the upkeep running; pre prepares the box (files, intent) before the host starts.
func startHeal(t *testing.T, pre func(h *healEnv), muts ...mut) *healEnv {
	t.Helper()
	h := &healEnv{ran: make(chan struct{}), tick: make(chan struct{})}
	h.sysEnv = startSpan(t, append([]mut{spanLinks, func(_ *ops.Config, d *ops.Deps) { d.SpanWait = h.wait }}, muts...)...)
	h.m.WriteRoot("run/systemd/network/10-netplan-eth2.network", "[Match]\nName=eth2\n") // eth2 may be the SPAN card
	if pre != nil {
		pre(h)
	}
	h.o.Start(context.Background(), h.h.Server)
	t.Cleanup(h.o.Close)
	h.look(t)
	return h
}

func (h *healEnv) putIntent(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.m.State, intentFile), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func spanOSOf(t *testing.T, h *healEnv) *api.NetSpanOS { return spanState(t, h.sysEnv).SpanOS }

func wantSpanOS(t *testing.T, h *healEnv, status, reason string) {
	t.Helper()
	got := spanOSOf(t, h)
	if got == nil || got.Status != status || got.Reason != reason {
		t.Fatalf("span_os = %+v, want %s/%s", got, status, reason)
	}
}

func notes(t *testing.T, h *healEnv, code string) bool {
	t.Helper()
	return hasCode(auditCodes(t, h.h), code)
}

func TestContract_NetHeal_APutsTheFileBackByItselfAndThenLeavesItAlone(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	if got, err := h.m.ReadRoot(spanFile); err != nil || got != spanWrittenEth1Perm {
		t.Fatalf("the file = %q, %v; span_os %+v", got, err, spanOSOf(t, h))
	}
	if c := h.m.Calls("networkctl"); len(c) != 2 || strings.Join(c[0], " ") != "reload" || strings.Join(c[1], " ") != "reconfigure eth1" {
		t.Fatalf("networkctl calls %v", c)
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
	if os := spanOSOf(t, h); os.Card != "eth1" || os.MAC != eth1Intent {
		t.Fatalf("span_os %+v", os)
	}
	if !notes(t, h, "net.span:span_healed") {
		t.Fatalf("audit %v", auditCodes(t, h.h))
	}
	if !strings.Contains(h.intent(), `"writes":["`) {
		t.Fatalf("the write was not recorded: %s", h.intent())
	}
	calls := len(h.m.AllCalls())
	h.again(t)
	if len(h.m.AllCalls()) != calls {
		t.Fatalf("a look at a file in place ran a program: %v", h.m.AllCalls()[calls:])
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "") // the repair stands; since does not move
}

func TestContract_NetHeal_ASecondRepairMovesSinceEvenThoughTheStatusIsTheSame(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	first := spanOSOf(t, h)
	if first == nil || first.Status != api.NetSpanOSHealed {
		t.Fatalf("span_os %+v", first)
	}
	h.m.RemoveRoot(spanFile)
	h.clock.Advance(11 * time.Minute)
	h.again(t)
	second := spanOSOf(t, h)
	if second == nil || second.Status != api.NetSpanOSHealed || second.Since == first.Since {
		t.Fatalf("span_os after the second repair %+v, first %+v", second, first)
	}
}

func TestContract_NetHeal_BAReinstallThatRemovedTheFileIsRepairedAtStart(t *testing.T) {
	t.Parallel()
	e := startSpan(t, spanLinks)
	e.m.WriteRoot("run/systemd/network/10-netplan-eth2.network", "[Match]\nName=eth2\n")
	e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got := string(must(os.ReadFile(filepath.Join(e.m.State, intentFile)))); !strings.Contains(got, `"mac":"`+eth1Intent+`"`) {
		t.Fatalf("net.span kept no intent: %s", got)
	}
	// install.sh --uninstall --keep-data removes the networkd file and the host's state stays; a new host process starts.
	e.m.RemoveRoot(spanFile)
	e.m.ClearRules("networkctl")
	h2 := &healEnv{sysEnv: e, ran: make(chan struct{}), tick: make(chan struct{})}
	box := &spanBox{m: e.m}
	o2 := e.m.Ops(e.clock.Now, spanLinks, func(_ *ops.Config, d *ops.Deps) {
		d.Interfaces, d.SpanWait = box.interfaces, h2.wait
		d.NetPoll, d.NetWait = time.Millisecond, 30*time.Millisecond
	})
	o2.Start(context.Background(), e.h.Server)
	t.Cleanup(o2.Close)
	h2.look(t)
	if got, err := e.m.ReadRoot(spanFile); err != nil || got != spanWrittenEth1Perm {
		t.Fatalf("the file after the restart = %q, %v", got, err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestContract_NetHeal_CAdoptsTheCardOfAFileThatIsAlreadyThere(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.m.WriteRoot(spanFile, spanFileEth1) })
	in := h.intent()
	if !strings.Contains(in, `"by":"adopted"`) || !strings.Contains(in, `"mac":"`+eth1Intent+`"`) || !strings.Contains(in, `"perm":true`) || !strings.Contains(in, `"name_hint":"eth1"`) {
		t.Fatalf("intent %s", in)
	}
	if len(h.m.AllCalls()) != 0 {
		t.Fatalf("adoption ran a program: %v", h.m.AllCalls())
	}
	wantSpanOS(t, h, api.NetSpanOSOK, "")
}

func TestContract_NetHeal_DACardThatTookAnotherNameGetsTheFile(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		h.putIntent(t, intentText("02:00:00:00:00:03")) // the card the person chose is eth2 now
		h.m.WriteRoot(spanFile, spanFileEth1)           // the file still names eth1
	})
	if got, _ := h.m.ReadRoot(spanFile); got != spanWritten("eth2", "PermanentMACAddress", "02:00:00:00:00:03") {
		t.Fatalf("the file = %q", got)
	}
	var argv []string
	for _, c := range h.m.Calls("networkctl") {
		argv = append(argv, strings.Join(c, " "))
	}
	if strings.Join(argv, "|") != "reload|reconfigure eth1|reconfigure eth2" {
		t.Fatalf("networkctl calls %v", argv)
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
}

func TestContract_NetHeal_ENeverWhereItMustNot(t *testing.T) {
	t.Parallel()
	edited := strings.Replace(spanFileEth1, "DHCP=no", "DHCP=yes", 1)
	newer := "# vedette-span format=2\n[Match]\nPath=pci-0000:03:00.0\n"
	withIntent := func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) }
	for _, c := range []struct {
		name         string
		pre          func(h *healEnv)
		mut          []mut
		status, why  string
		file         string // the file's text afterwards ("" = none)
		nullStatus   bool
		wantNoWrites bool
	}{
		{name: "the host manages the network", pre: func(h *healEnv) { withIntent(h); handOver(h.sysEnv) }, nullStatus: true},
		{name: "NetworkManager runs", pre: func(h *healEnv) {
			withIntent(h)
			h.m.WriteRoot("proc/77/comm", "NetworkManager\n")
			h.m.Rule("nmcli", "", "", 1, "", "")
		},
			status: api.NetSpanOSBlocked, why: api.NetSpanReasonOwnerUnknown},
		{name: "the card is gone", pre: func(h *healEnv) {
			h.putIntent(t, intentText("02:00:00:00:00:09"))
			h.m.WriteRoot(spanFile, spanFileEth1)
		}, status: api.NetSpanOSCardMissing, file: spanFileEth1},
		{name: "an edited file, the box has not agreed to more", pre: func(h *healEnv) {
			withIntent(h)
			h.m.WriteRoot(spanFile, edited)
			_ = os.Remove(h.m.CoreDBPath()) // no proof of an earlier release: no consent
		},
			status: api.NetSpanOSBlocked, why: "edited", file: edited},
		{name: "a later release's file", pre: func(h *healEnv) { withIntent(h); h.m.WriteRoot(spanFile, newer) },
			status: api.NetSpanOSBlocked, why: "newer_file", file: newer},
		{name: "the card has a default route", pre: func(h *healEnv) {
			withIntent(h)
			h.m.WriteRoot("proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n")
		}, status: api.NetSpanOSBlocked, why: api.SpanBlockDefaultRoute},
		{name: "the card holds an address", pre: withIntent, mut: []mut{func(_ *ops.Config, d *ops.Deps) {
			prior := d.Interfaces
			d.Interfaces = func() ([]ops.HostIface, error) {
				l, err := prior()
				for i := range l {
					if l[i].Name == "eth1" {
						l[i].Addrs = append(l[i].Addrs, netip.MustParsePrefix("10.1.1.1/24"))
					}
				}
				return l, err
			}
		}}, status: api.NetSpanOSBlocked, why: api.SpanBlockHasAddress},
		{name: "a change waits for confirmation", pre: withIntent, mut: []mut{func(_ *ops.Config, d *ops.Deps) { d.NetPending = func() bool { return true } }},
			nullStatus: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := startHeal(t, c.pre, c.mut...)
			if c.nullStatus {
				if got := spanOSOf(t, h); got != nil {
					t.Fatalf("span_os = %+v, want null", got)
				}
			} else {
				wantSpanOS(t, h, c.status, c.why)
			}
			if got, _ := h.m.ReadRoot(spanFile); got != c.file {
				t.Fatalf("the file = %q, want %q", got, c.file)
			}
			for _, c := range h.m.AllCalls() {
				if !strings.HasPrefix(c, "nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device") { // the read of the owner is not a change
					t.Fatalf("a program ran: %v", h.m.AllCalls())
				}
			}
			if strings.Contains(h.intent(), `"writes":["`) {
				t.Fatalf("a write was recorded: %s", h.intent())
			}
		})
	}
}

func TestContract_NetHeal_FStopsAfterThreeWritesInTenMinutesUntilTheCardIsChosenAgain(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)) })
	// Something removes the file after every write.
	for i := 1; i <= 2; i++ {
		h.m.RemoveRoot(spanFile)
		h.again(t)
		if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
			t.Fatalf("write %d: file %q", i+1, got)
		}
	}
	h.m.RemoveRoot(spanFile)
	calls := len(h.m.AllCalls())
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSContested, "")
	h.again(t)
	// The guard is sticky: ten quiet minutes do not open it.
	h.clock.Advance(11 * time.Minute)
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSContested, "")
	if !strings.Contains(h.intent(), `"contested":true`) {
		t.Fatalf("the contested mark was not kept: %s", h.intent())
	}
	if _, err := h.m.ReadRoot(spanFile); err == nil || len(h.m.AllCalls()) != calls {
		t.Fatalf("a fourth write: %v", h.m.AllCalls()[calls:])
	}
	// A person's choice starts over: net.span for the same card writes the file and clears the count.
	h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if strings.Contains(h.intent(), `"writes":["`) || strings.Contains(h.intent(), "contested") {
		t.Fatalf("net.span kept the writes: %s", h.intent())
	}
	h.m.RemoveRoot(spanFile)
	h.again(t)
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
}

func TestContract_NetHeal_GAWriteThatLosesManagementIsUndone(t *testing.T) {
	t.Parallel()
	h := startHeal(t, func(h *healEnv) {
		h.putIntent(t, intentText(eth1Intent))
		h.m.Rule("networkctl", "reload", "", 0, "!mgmt-moved", "mgmt-moved")
	})
	if _, err := h.m.ReadRoot(spanFile); err == nil {
		t.Fatal("the file of an undone write stayed")
	}
	wantSpanOS(t, h, api.NetSpanOSBlocked, "not_applied")
	if !notes(t, h, "net.span:span_heal_undone") {
		t.Fatalf("audit %v", auditCodes(t, h.h))
	}
	if !strings.Contains(h.intent(), `"writes":["`) {
		t.Fatalf("the undone write was not counted: %s", h.intent())
	}
}

func TestContract_NetHeal_HNetSpanKeepsTheChoiceAndTheGateRefusesWritesWhileItHeals(t *testing.T) {
	t.Parallel()
	t.Run("net.span records and clears the intent", func(t *testing.T) {
		e := startSpan(t, spanLinks)
		e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		var in struct {
			V     int `json:"v"`
			Spans []struct {
				MAC      string `json:"mac"`
				NameHint string `json:"name_hint"`
				By       string `json:"by"`
				Perm     bool   `json:"perm"`
			} `json:"spans"`
			Writes []string `json:"writes"`
		}
		read := func() {
			in.Spans = nil
			if err := json.Unmarshal(must(os.ReadFile(filepath.Join(e.m.State, intentFile))), &in); err != nil {
				t.Fatal(err)
			}
		}
		read()
		if in.V != 1 || len(in.Spans) != 1 || in.Spans[0].MAC != eth1Intent || !in.Spans[0].Perm || in.Spans[0].NameHint != "eth1" || in.Spans[0].By != "net.span" || len(in.Writes) != 0 {
			t.Fatalf("intent %+v", in)
		}
		// The same card again changes nothing and still records it; none empties the intent.
		e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		e.final(t, "net.span", api.NetSpanArgs{}, api.StatusSucceeded, "")
		read()
		if in.V != 1 || len(in.Spans) != 0 {
			t.Fatalf("intent after none %+v", in)
		}
	})
	t.Run("a card with no burned-in address is kept by its current one", func(t *testing.T) {
		e := startSpan(t)
		e.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
		b := string(must(os.ReadFile(filepath.Join(e.m.State, intentFile))))
		if !strings.Contains(b, `"perm":false`) || !strings.Contains(b, `"mac":"`+eth1Intent+`"`) {
			t.Fatalf("intent %s", b)
		}
	})
	t.Run("write commands are refused while the host puts the file back", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		h := &healEnv{ran: make(chan struct{}), tick: make(chan struct{})}
		h.sysEnv = startSpan(t, spanLinks, func(_ *ops.Config, d *ops.Deps) {
			d.SpanWait = h.wait
			prior := d.Sleep
			d.Sleep = func(ctx context.Context, dur time.Duration) bool {
				if dur == time.Millisecond { // the settle of the write
					once.Do(func() { close(entered) })
					select {
					case <-release:
					case <-ctx.Done():
						return false
					}
				}
				if prior != nil {
					return prior(ctx, dur)
				}
				return ctx.Err() == nil
			}
		})
		h.putIntent(t, intentText(eth1Intent))
		h.o.Start(context.Background(), h.h.Server)
		t.Cleanup(h.o.Close)
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the host did not start to write")
		}
		ce := h.refusedWith(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, http.StatusConflict, api.CodeBusy)
		if !strings.Contains(ce.Message, "putting its SPAN port setting back") {
			t.Fatalf("message %q", ce.Message)
		}
		close(release)
		h.look(t)
		h.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	})
}

// net.apply hands the SPAN card to netplan: the old choice must not come back if the box is unmanaged again later.
func TestContract_NetHeal_INetApplyEmptiesTheIntentWhenItRemovesTheFile(t *testing.T) {
	t.Parallel()
	n := startNet(t)
	n.establish(t)
	n.m.WriteRoot(spanFile, spanFileEth1)
	if err := os.WriteFile(filepath.Join(n.m.State, intentFile), []byte(intentText(eth1Intent)), 0o600); err != nil {
		t.Fatal(err)
	}
	n.final(t, "net.apply", staticArgs("10.0.0.5/24", "10.0.0.1", span("eth1")), api.StatusSucceeded, "")
	got, err := os.ReadFile(filepath.Join(n.m.State, intentFile))
	if err != nil || string(got) != `{"v":1,"spans":[],"writes":[]}` {
		t.Fatalf("intent %s, %v", got, err)
	}
}

// With the box's consent an edited file of the host's is put back, after a copy of the edit is kept; a later release's file never.
func TestContract_NetHeal_JAnEditedFileIsReplacedAfterABackupWhenTheBoxAgreed(t *testing.T) {
	t.Parallel()
	edited := strings.Replace(spanFileEth1, "DHCP=no", "DHCP=yes", 1)
	h := startHeal(t, func(h *healEnv) { h.putIntent(t, intentText(eth1Intent)); h.m.WriteRoot(spanFile, edited) })
	if got, _ := h.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("the file = %q; span_os %+v", got, spanOSOf(t, h))
	}
	wantSpanOS(t, h, api.NetSpanOSHealed, "")
	ents, err := os.ReadDir(filepath.Join(h.m.State, "backups", "net"))
	if err != nil || len(ents) != 1 || !strings.HasSuffix(ents[0].Name(), ".span") {
		t.Fatalf("backups %v %v", ents, err)
	}
	if b, _ := os.ReadFile(filepath.Join(h.m.State, "backups", "net", ents[0].Name())); string(b) != edited {
		t.Fatalf("the backup is %q", b)
	}
	// a person's choice replaces an edited file too
	h2 := startHeal(t, func(h *healEnv) { h.m.WriteRoot(spanFile, edited) })
	h2.final(t, "net.span", api.NetSpanArgs{Iface: card("eth1")}, api.StatusSucceeded, "")
	if got, _ := h2.m.ReadRoot(spanFile); got != spanWrittenEth1Perm {
		t.Fatalf("net.span left %q", got)
	}
}
