//go:build realdata

package capture

// A before/after comparison on two real recordings made at the same time on one box: its SPAN card and its own LAN card (holding
// the discovery membership). Never in CI: the recordings are private and are named by environment variables.
//
//	VEDETTE_REALDATA_SPAN=span.pcap VEDETTE_REALDATA_LAN=lan.pcap \
//	VEDETTE_REALDATA_OWN="<mac>,<mac>;<ip>/<bits>" VEDETTE_REALDATA_ONLY_LAN="<mac>,<mac>" \
//	go test -tags realdata -run TestRealCaptureBeforeAfter -v ./modules/sensor-passive/capture/
//
// Before: the SPAN card alone, as a SPAN box captures without the discovery card. After: both cards into one Engine. The SPAN
// metadata must be the same item for item, every observation of before must still be there, devices_seen must be the union of
// the devices each card shows alone, and the devices of VEDETTE_REALDATA_ONLY_LAN (announced only to members, or the box's own
// switch port) must be found only after.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/knt048/vedette/core/observe"
)

func readAll(t *testing.T, path string, lan bool) []Packet {
	t.Helper()
	src, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	var out []Packet
	for {
		p, err := src.Next(context.Background())
		switch {
		case errors.Is(err, io.EOF):
			return out
		case errors.Is(err, ErrDropped):
			continue
		case err != nil:
			t.Fatal(err)
		}
		p.Lan = lan
		out = append(out, p)
	}
}

func TestRealCaptureBeforeAfter(t *testing.T) {
	spanPath, lanPath, ownSpec := os.Getenv("VEDETTE_REALDATA_SPAN"), os.Getenv("VEDETTE_REALDATA_LAN"), os.Getenv("VEDETTE_REALDATA_OWN")
	if spanPath == "" || lanPath == "" || ownSpec == "" {
		t.Skip("VEDETTE_REALDATA_SPAN, VEDETTE_REALDATA_LAN and VEDETTE_REALDATA_OWN name the private recordings")
	}
	macs, prefix, _ := strings.Cut(ownSpec, ";")
	cfg := engineConfig{Span: true, Extract: Extract{DNS: true, TLSSNI: true, HTTPHost: true, Flows: true}, OwnMACs: strings.Split(macs, ",")}
	for p := range strings.SplitSeq(prefix, ",") {
		pf := netip.MustParsePrefix(p)
		cfg.OwnIPs, cfg.OwnPrefixes = append(cfg.OwnIPs, pf.Addr()), append(cfg.OwnPrefixes, pf)
	}
	span, lan := readAll(t, spanPath, false), readAll(t, lanPath, true)
	// the recording of the LAN card is unfiltered: keep what the kernel filter of OpenLAN keeps (no query socket was open)
	var prog []bpf.Instruction
	for _, in := range lanFilterFor(0) {
		prog = append(prog, bpf.RawInstruction{Op: in.Op, Jt: in.Jt, Jf: in.Jf, K: in.K}.Disassemble())
	}
	vm, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}
	recorded := len(lan)
	lan = slices.DeleteFunc(lan, func(p Packet) bool { n, err := vm.Run(p.Data); return err != nil || n == 0 })
	t.Logf("LAN card: %d frames recorded, %d through the kernel filter", recorded, len(lan))
	both := append(slices.Clone(span), lan...)
	sort.SliceStable(both, func(i, j int) bool { return both[i].At.Before(both[j].At) })
	end := both[len(both)-1].At.Add(time.Minute)
	cfg.Clock = func() time.Time { return end }
	run := func(frames []Packet) (*Engine, []observe.Observation, []MetaItem) {
		e, err := newEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range frames {
			e.Handle(p)
		}
		if c := e.Counters(); c["observations_dropped"]+c["metadata_dropped"]+c["flows_dropped"] != 0 {
			t.Fatalf("the queue overflowed (counters %v): compare shorter recordings", c)
		}
		o, m := e.Drain(end, true)
		return e, o, m
	}
	before, obsBefore, metaBefore := run(span)
	after, obsAfter, metaAfter := run(both)
	lanOnly, _, _ := run(lan)

	kinds := func(items []MetaItem) map[MetaKind]int {
		k := map[MetaKind]int{}
		for _, it := range items {
			k[it.Kind]++
		}
		return k
	}
	t.Logf("frames: SPAN %d, LAN %d", len(span), len(lan))
	t.Logf("metadata per kind: before %v, after %v", kinds(metaBefore), kinds(metaAfter))
	if a, b := metaKeys(metaBefore), metaKeys(metaAfter); !slices.Equal(a, b) { // flows come out of a map: compare as sorted lists
		t.Errorf("the SPAN metadata changed: %d items before, %d after", len(a), len(b))
	}
	setBefore, setAfter := obsSet(obsBefore), obsSet(obsAfter)
	missing := 0
	for k := range setBefore {
		if !setAfter[k] {
			missing++
			t.Errorf("lost: %s", k)
		}
	}
	t.Logf("observations: before %d (%d distinct), after %d (%d distinct), lost %d", len(obsBefore), len(setBefore), len(obsAfter), len(setAfter), missing)
	var gained []string
	for k := range setAfter {
		if !setBefore[k] {
			gained = append(gained, k)
		}
	}
	sort.Strings(gained)
	for _, k := range gained {
		t.Logf("after only: %s", k)
	}
	union := map[mac]bool{}
	for m := range before.seen {
		union[m] = true
	}
	for m := range lanOnly.seen {
		union[m] = true
	}
	t.Logf("devices_seen: before %d, LAN card alone %d, after %d, union %d", len(before.seen), len(lanOnly.seen), len(after.seen), len(union))
	if len(after.seen) != len(union) {
		t.Errorf("devices_seen %d after, the union of the two cards is %d", len(after.seen), len(union))
	}
	pb, ob, lb := before.Stats(end)
	pa, oa, la := after.Stats(end)
	if pb != pa || ob != oa || !lb.Equal(la) {
		t.Errorf("SPAN statistics changed: before pps %d other %d last %v, after %d %d %v", pb, ob, lb, pa, oa, la)
	}
	for m := range strings.SplitSeq(os.Getenv("VEDETTE_REALDATA_ONLY_LAN"), ",") {
		if m == "" {
			continue
		}
		n := func(obs []observe.Observation) int {
			c := 0
			for _, o := range obs {
				if o.AssetHint.MAC == m {
					c++
				}
			}
			return c
		}
		if n(obsBefore) != 0 || n(obsAfter) == 0 {
			t.Errorf("%s: %d observations before, %d after: want none before and some after", m, n(obsBefore), n(obsAfter))
		}
	}
}

// metaKeys renders metadata items in a fixed order.
func metaKeys(items []MetaItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, fmt.Sprintf("%+v", it))
	}
	sort.Strings(out)
	return out
}
