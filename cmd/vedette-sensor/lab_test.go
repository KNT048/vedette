//go:build lab && linux

package main

// The lab test of the passive sensor's own pieces on a VM whose links were built by a distribution's own tool: the real Runner with
// the real membership, query socket, extra LAN reader, LLDP reader and SPAN guard, the real /sys and netlink, a stub in place of
// core. Run as root (CAP_NET_RAW) and never in CI (the tag). Environment:
//
//	LAB_CARD      the card core "names" (the listened card)
//	LAB_SPAN      1: it is the SPAN card
//	LAB_SECS      how long to run (default 20; 70 or more to see the first question)
//	LAB_MEMBER    the card the discovery group must be joined on at the end ("none": no membership)
//
// It logs, every 5 s, the cards of the heartbeat, the counters and the membership as the kernel shows it (/proc/net/igmp), so a
// run that moves a link between beats shows the guard at work. The frames the sensor sends are read on the VM's host side by the
// lab's own capture, never here.

import (
	"bufio"
	"context"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/capture"
)

type labLink struct {
	cfg    sensorlink.Config
	mu     sync.Mutex
	beat   *sensorlink.PassiveHeartbeat
	posted atomic.Int64
}

func (l *labLink) Config(ctx context.Context, etag string, wait time.Duration) (sensorlink.ConfigReply, error) {
	if etag == "lab" {
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		return sensorlink.ConfigReply{NotModified: true, ETag: "lab"}, nil
	}
	return sensorlink.ConfigReply{ETag: "lab", Config: l.cfg}, nil
}

func (l *labLink) PostObservations(_ context.Context, req *sensorlink.ObservationsRequest) (sensorlink.ObservationsReply, error) {
	l.posted.Add(int64(len(req.Items)))
	return sensorlink.ObservationsReply{AckSeq: req.Seq}, nil
}

func (l *labLink) PassiveHeartbeat(_ context.Context, hb *sensorlink.PassiveHeartbeat) (string, error) {
	l.mu.Lock()
	l.beat = hb
	l.mu.Unlock()
	return strings.Repeat("c", 32), nil
}

// members reads /proc/net/igmp: the devices that hold 239.255.255.250 (FAFFFFEF).
func members(t *testing.T) []string {
	f, err := os.Open("/proc/net/igmp")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []string
	dev := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && !strings.HasPrefix(line, "Idx") {
			if fields := strings.Fields(line); len(fields) > 1 {
				dev = strings.TrimSuffix(fields[1], ":")
			}
			continue
		}
		if strings.Contains(strings.ToUpper(line), "FAFFFFEF") {
			out = append(out, dev)
		}
	}
	return out
}

func TestLabSensorPieces(t *testing.T) {
	card := os.Getenv("LAB_CARD")
	if card == "" {
		t.Skip("LAB_CARD is not set")
	}
	secs := 20
	if v, err := strconv.Atoi(os.Getenv("LAB_SECS")); err == nil && v > 0 {
		secs = v
	}
	link := &labLink{cfg: sensorlink.Config{Interface: card, Span: os.Getenv("LAB_SPAN") == "1", Filters: []sensorlink.Filter{}}}
	r, err := capture.New(capture.Config{Link: link, Interfaces: osInterfaces(slog.New(slog.NewTextHandler(os.Stderr, nil))), Join: capture.JoinDiscoveryGroup, OpenLAN: capture.OpenLAN, OpenLLDP: capture.OpenLLDP,
		OpenAsker: capture.OpenAsker, Links: sysLinks, Version: "lab", Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		HeartbeatEvery: 5 * time.Second, FlushEvery: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(secs)*time.Second)
	defer cancel()
	go func() { _ = r.Run(ctx) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var last []string // the membership at the last look before the run ends (the end closes it)
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-tick.C:
			link.mu.Lock()
			hb := link.beat
			link.mu.Unlock()
			if hb != nil {
				var names []string
				for _, i := range hb.Interfaces {
					names = append(names, i.Name)
				}
				last = members(t)
				t.Logf("heartbeat cards %v, drops %v, membership %v", names, hb.Drops, last)
			}
		}
	}
	t.Logf("last membership %v, %d observation items posted", last, link.posted.Load())
	if want := os.Getenv("LAB_MEMBER"); want != "" {
		if (want == "none" && len(last) != 0) || (want != "none" && !(len(last) == 1 && last[0] == want)) {
			t.Errorf("membership on %v, want %s", last, want)
		}
	}
}
