package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/linkclass"
	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/capture"
)

// passiveFlags are the options of `vedette-sensor passive`.
type passiveFlags struct{ core, creds, replay *string }

// newPassiveFlags builds the flag set of `passive`. The test that checks the Exec= line of the sensor Quadlet unit (host/ops owns
// the unit text) parses it with this same constructor, so a flag renamed here without the unit following fails a test.
func newPassiveFlags(stdout io.Writer) (*flag.FlagSet, passiveFlags) {
	fs := flag.NewFlagSet("vedette-sensor passive", flag.ContinueOnError)
	fs.SetOutput(stdout)
	return fs, passiveFlags{
		core:  fs.String("core", "https://127.0.0.1:8444", "address of core's sensor listener"),
		creds: fs.String("creds", "/var/lib/vedette-creds/sensor.pem", "credentials bundle written by core (read only)"),
		// ponytail: development only (the compose dev stack), no unit passes it; a recording is read in place of a card.
		replay: fs.String("replay", "", "development only, never in a unit: read this pcap or pcapng recording (a developer's own capture or a public dev fixture, never a customer's) instead of a card, whichever card core names (or none)"),
	}
}

// nowSource moves a recording to the present: core refuses observations whose time is outside its window, and a recording is old.
// Every packet keeps its distance from the first one (the flood limiter of the capture counts packets per second, so squeezing a
// recording into one instant would be dropped as a flood).
type nowSource struct {
	capture.Source
	shift time.Duration
	set   bool
}

func (n *nowSource) Next(ctx context.Context) (capture.Packet, error) {
	p, err := n.Source.Next(ctx)
	if err == nil {
		if !n.set {
			n.shift, n.set = time.Since(p.At), true
		}
		p.At = p.At.Add(n.shift)
	}
	return p, err
}

// replayLink is the link of `passive --replay`: the same as the real one, except that a configuration which names no card is told to
// capture from "replay". The dev stack has no vedette-host, so nothing in core can choose a card; a card core does name is ignored
// as well, because the recording is opened whatever the name.
type replayLink struct{ beatLink }

func (r replayLink) Config(ctx context.Context, etag string, wait time.Duration) (sensorlink.ConfigReply, error) {
	rep, err := r.beatLink.Config(ctx, etag, wait)
	if err == nil && !rep.NotModified && rep.Config.Interface == "" {
		rep.Config.Interface = "replay"
	}
	return rep, err
}

// runPassive is `vedette-sensor passive --core URL --creds FILE`: the capture of the sensor container. It captures on the card
// core names in its configuration, with the filters core sends, reports what it heard, and says hello every 30 seconds with
// the cards of this machine. It serves no port, sends nothing to a device by unicast and nothing on a SPAN card; on the
// box's own LAN card it is a member of the discovery multicast group (the kernel sends the IGMP reports to the switch) and asks
// who is there about every 30 minutes with fixed questions to multicast groups (SSDP M-SEARCH, WS-Discovery Probe, mDNS query;
// INV-1, INV-2).
func runPassive(ctx context.Context, args []string, stdout io.Writer, logger *slog.Logger) error {
	fs, f := newPassiveFlags(stdout)
	coreURL, creds := f.core, f.creds
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	cfg := capture.Config{Interfaces: osInterfaces(logger), Version: version, Log: logger}
	if *f.replay == "" { // a recording has no LAN to be a member of
		cfg.Join, cfg.OpenLAN, cfg.OpenLLDP, cfg.OpenAsker = capture.JoinDiscoveryGroup, capture.OpenLAN, capture.OpenLLDP, capture.OpenAsker
		cfg.Links = sysLinks
	}
	if rec := *f.replay; rec != "" { // fail at start, not in the capture's retry loop
		src, err := capture.OpenFile(rec)
		if err != nil {
			return err
		}
		_ = src.Close()
		cfg.Open = func(string) (capture.Source, error) {
			s, err := capture.OpenFile(rec)
			if err != nil {
				return nil, err
			}
			return &nowSource{Source: s}, nil
		}
	}
	client, err := sensorlink.NewClient(sensorlink.ClientOptions{BaseURL: *coreURL, CredsPath: *creds})
	if err != nil {
		return err
	}
	cfg.Link = withBeat(client, heartbeatPath, logger)
	// SPAN metadata goes to core's bad-address matching (nothing of it is kept but the matches), posted from its own goroutine
	meta := capture.NewLinkMetadata(client, nil)
	cfg.Meta = meta
	go func() { _ = meta.Run(ctx) }()
	if *f.replay != "" {
		cfg.Link = replayLink{withBeat(client, heartbeatPath, logger)}
	}
	r, err := capture.New(cfg)
	if err != nil {
		return err
	}
	return r.Run(ctx)
}

// sysLinks decides which links of this machine are cards, by what the kernel says about them (core/linkclass: sysfs and one
// netlink dump, the container sees the host's /sys and shares its network). It also reads the lower chain for the SPAN guard.
var sysLinks = linkclass.New(linkclass.Config{Netlink: linkclass.SystemNetlink})

// osLink is what this machine says about one link before it is classified.
type osLink struct {
	name     string
	index    int
	mac      net.HardwareAddr
	up       bool
	loopback bool
	addrs    []netip.Prefix // IPv4 only
}

// osInterfaces lists the links of this machine (the container shares the network of the host): name, MAC, link, IPv4 prefixes,
// IPv4 default route and, from the kernel, what each one is (Interface.Kind: "" is a link that is not a card). Every link with a
// 6-byte MAC is listed, because every one of them is "the box itself" (INV-6); the capture decides what goes into the heartbeat
// and which card holds the discovery membership.
func osInterfaces(log *slog.Logger) func(context.Context) ([]capture.Interface, error) {
	return func(context.Context) ([]capture.Interface, error) { return listInterfaces(log) }
}

func listInterfaces(log *slog.Logger) ([]capture.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	routes := map[string]uint32{}
	if f, err := os.Open(procNetRoute); err == nil { // no file (not Linux): no card has a default route
		routes = defaultRoutes(f)
		_ = f.Close()
	}
	links := make([]osLink, 0, len(all))
	for _, i := range all {
		l := osLink{name: i.Name, index: i.Index, mac: i.HardwareAddr, up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0, loopback: i.Flags&net.FlagLoopback != 0}
		if addrs, err := i.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
					l.addrs = append(l.addrs, p)
				}
			}
		}
		links = append(links, l)
	}
	return interfacesOf(sysLinks, links, routes, log)
}

var classifyOnce, truncatedOnce, netlinkOnce sync.Once

// interfacesOf classifies the links and builds the list the capture works from.
func interfacesOf(cl *linkclass.Classifier, links []osLink, routes map[string]uint32, log *slog.Logger) ([]capture.Interface, error) {
	in := make(map[string]linkclass.AddrInfo, len(links))
	for _, l := range links {
		a := linkclass.AddrInfo{}
		for _, p := range l.addrs {
			if !p.Addr().IsLoopback() {
				a.AnyIPv4 = true
			}
			if localnet.Addr(p.Addr()) {
				a.InternalIPv4 = true
			}
		}
		_, a.DefaultRoute = routes[l.name]
		in[l.name] = a
	}
	res, err := cl.Classify(in)
	if err != nil { // no sysfs (not Linux, a development host): nothing is a card, the heartbeat still goes out
		classifyOnce.Do(func() {
			log.Warn("vedette-sensor: the kernel's link facts cannot be read, no link is treated as a card", "error", err)
		})
		res = &linkclass.Result{}
	}
	if res.Truncated {
		truncatedOnce.Do(func() {
			log.Warn("vedette-sensor: more links need classifying than one pass reads, the rest are not treated as cards", "limit", linkclass.MaxClassified)
		})
	}
	if res.NetlinkErr != nil {
		netlinkOnce.Do(func() {
			log.Warn("vedette-sensor: the kernel's link list cannot be read, team, Open vSwitch and container links are not recognised as cards", "error", res.NetlinkErr)
		})
	}
	var out []capture.Interface
	for _, l := range links {
		if l.loopback || len(l.mac) != 6 {
			continue
		}
		cls := res.Links[l.name]
		c := capture.Interface{Name: l.name, MAC: l.mac.String(), Link: l.up, Index: l.index, Addresses: l.addrs,
			Kind: cls.Kind, Master: cls.Master, Upper: cls.Upper, ContainerSide: cls.ContainerSide}
		c.RouteMetric, c.DefaultRoute = routes[l.name]
		out = append(out, c)
	}
	return out, nil
}

// procNetRoute is the kernel's IPv4 routing table of this network namespace (the host's: the container runs on the host network).
const procNetRoute = "/proc/net/route"

// The route flags of /proc/net/route (linux/route.h).
const (
	rtfUp     = 0x0001
	rtfReject = 0x0200
)

// defaultRoutes reads /proc/net/route and returns, per card, the lowest metric of its IPv4 default routes that are up and not
// reject routes. The table is read up to 1 MiB and 4096 lines; a line that does not parse is skipped (it gives no default route).
func defaultRoutes(r io.Reader) map[string]uint32 {
	out := map[string]uint32{}
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for n := 0; sc.Scan() && n < 4096; n++ {
		f := strings.Fields(sc.Text())
		if n == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || !sensorlink.ValidIfaceName(f[0]) {
			continue // the header, a malformed line, or not a default route
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 16)
		metric, err2 := strconv.ParseUint(f[6], 10, 32)
		if err1 != nil || err2 != nil || flags&rtfUp == 0 || flags&rtfReject != 0 {
			continue
		}
		m32 := uint32(metric)
		if m, ok := out[f[0]]; !ok || m32 < m {
			out[f[0]] = m32
		}
	}
	return out
}
