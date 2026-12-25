package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/modreg"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/honeypot"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/notify/channel"
)

// The two folders under -honeypot-dir: core writes ConfigDir (opencanary.conf, honeytokens.json; the container mounts it read-only
// into the honeypot container), the container writes LogDir (opencanary.jsonl; core only reads it).
const (
	HoneypotConfigDir = "config"
	HoneypotLogDir    = "log"
)

// newHoneypot builds the honeypot service once, in buildServices (deps.Honeypot): the job, the HTTP handler and the
// inventory subscription share it. The inventory must be built first. It subscribes its reaction on d.Bus.
func newHoneypot(d *deps) (*honeypot.Service, error) {
	if d.Inventory == nil {
		return nil, errors.New("honeypot needs the inventory service")
	}
	cfg := honeypot.Config{DB: d.DB, Audit: d.Audit, Secrets: d.Secrets, Inventory: honeypotInventory{inv: d.Inventory, hostNet: d.HostNet, boxNet: boxNetFor(d.HostSocket), decoys: func(ctx context.Context) []netip.Addr {
		if d.Honeypot == nil {
			return nil
		}
		return d.Honeypot.DecoyIPs(ctx)
	}, box: d.BoxName}, Host: newHoneypotHost(d),
		Clock: d.Clock, Log: d.Log, Location: orgLocationAt(*d), BoxURL: d.BaseURL, // URL tokens carry the Box address
		Incidents: incidentResolvedSince(d)} // a connection after its hit's incident was resolved starts a new hit
	if d.HoneypotDir != "" { // two folders: core writes config/ (the container mounts it read-only), the container writes log/
		cfg.ConfigDir, cfg.LogDir = filepath.Join(d.HoneypotDir, HoneypotConfigDir), filepath.Join(d.HoneypotDir, HoneypotLogDir)
	}
	if d.Reg != nil {
		cfg.Modules = d.Reg
	}
	cfg.TestAlert = honeypotTestAlerts{d}
	if d.Bus != nil {
		cfg.Events = d.Bus
	}
	svc, err := honeypot.New(cfg)
	if err != nil {
		return nil, err
	}
	if d.Bus != nil {
		svc.Subscribe(d.Bus)
	}
	return svc, nil
}

// honeypotJobs is the Jobs func of the honeypot entry in wiredModules: the run loop (applies the state to the host,
// tails the OpenCanary log; it blocks until the module is turned off, the scheduler starts it again if it fails early)
// and the daily retention.
func honeypotJobs(d deps) []jobs.Job {
	if d.Honeypot == nil {
		return nil
	}
	return []jobs.Job{
		{Module: "honeypot", Name: "run", Every: 15 * time.Second, Run: d.Honeypot.Run, LongLived: "follows the traps' log while the module is on"},
		{Module: "honeypot", Name: "prune", Every: 24 * time.Hour, Housekeeping: true, Run: func(ctx context.Context) error {
			_, err := d.Honeypot.Prune(ctx)
			return err
		}},
	}
}

// honeypotEnsureOff is the EnsureOff func of the honeypot entry in wiredModules.
func honeypotEnsureOff(d deps) modreg.Teardown {
	if d.Honeypot == nil {
		return nil
	}
	return d.Honeypot.EnsureOff
}

// notAnAppliance is the Host of a core without -host-socket (dev, a bare box): nothing can listen, and the module
// says why. With a socket, honeypotHost (honeypothost.go) talks to vedette-host.
type notAnAppliance struct{}

const notApplianceReason = "this machine is not an appliance: there is no vedette-host to run the honeypot container"

var errNoHost = errors.New("honeypot: there is no vedette-host on this machine")

func (notAnAppliance) Status(context.Context) (honeypot.HostStatus, error) {
	return honeypot.HostStatus{Reason: notApplianceReason}, nil
}
func (notAnAppliance) AddDecoyIP(context.Context, netip.Addr, honeypot.DecoySpec) error {
	return errNoHost
}
func (notAnAppliance) RemoveDecoyIP(context.Context, netip.Addr) error { return errNoHost }
func (notAnAppliance) StartContainer(context.Context, bool) error      { return errNoHost }
func (notAnAppliance) StopContainer(context.Context) error             { return errNoHost }

// honeypotInventory implements honeypot.Inventory over inventory.Service, converting to the module's types so the
// honeypot never imports the inventory.
type honeypotInventory struct {
	inv *inventory.Service
	// hostNet is deps.HostNet: the appliance's own addresses from vedette-host (nil without a host).
	hostNet *hostNetCache
	// boxNet is the box's own network from the host (nil without a host).
	boxNet *boxNetReader
	// decoys are the addresses the traps answer on: the host reports them among the box's addresses, but a decoy is never the box's own address.
	decoys func(context.Context) []netip.Addr
	box    *boxHostName // deps.BoxName: the box's name while the inventory has no box row (nil: "vedette")
}

func (a honeypotInventory) Devices(ctx context.Context) ([]honeypot.Device, error) {
	l, err := a.inv.AllDevices(ctx) // uncapped: a decoy must never be offered the address of a device the capped list forgot
	if err != nil {
		return nil, err
	}
	out := make([]honeypot.Device, 0, len(l))
	for _, d := range l {
		ip, _ := netip.ParseAddr(d.IP) // "—" (no IP known) gives the zero Addr
		x := honeypot.Device{ID: d.ID, IP: ip, Name: d.IP, Kind: d.Kind, Approved: d.Approved, IsBox: d.IsBox}
		if d.Hostname != nil {
			x.Hostname, x.Name = *d.Hostname, *d.Hostname
		}
		if n := d.NameOrHost(); n != nil { // the name in Vedette wins on the pages; Hostname stays the observed one
			x.Name = *n
		}
		if d.OS != nil {
			x.OS = d.OS.Value
		}
		if d.MAC != nil {
			x.MAC = strings.ToLower(*d.MAC)
		}
		for _, s := range d.Services {
			x.Ports = append(x.Ports, s.Port)
		}
		out = append(out, x)
	}
	return out, nil
}

// ForgetBoxOwned lets the honeypot have the inventory delete the device rows made of its own decoys (honeypot ghostForgetter).
func (a honeypotInventory) ForgetBoxOwned(ctx context.Context, since map[netip.Addr]time.Time) (int, error) {
	return a.inv.ForgetBoxOwned(ctx, since)
}

func (a honeypotInventory) LANRanges(ctx context.Context) ([]netip.Prefix, error) {
	st, err := a.inv.Settings(ctx)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, r := range st.LANRanges {
		if p, err := netip.ParsePrefix(r); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// Box is the box device of the inventory; when it has no IP there (nothing has reported one yet) the address of one of
// its own interfaces inside a declared LAN range stands in, so the scanner of the box can still be told from a hit.
func (a honeypotInventory) Box(ctx context.Context) (honeypot.Box, error) {
	b, err := a.boxAddress(ctx)
	if err != nil {
		return b, err
	}
	var ip netip.Addr
	b.Network, ip = a.boxNet.get(ctx)
	if !b.IP.IsValid() {
		b.IP = ip // the inventory does not know the box's address yet: the host does
	}
	return b, nil
}

// boxNetReader is the network of the box's own interface as vedette-host reports it (state/net: the management card's IPv4
// address with its prefix length), cached for boxNetTTL. The scan ranges do not say where the box lives: they can be two
// single addresses or absent. A nil reader (no host) knows nothing.
type boxNetReader struct {
	api netStateReader
	mu  sync.Mutex
	at  time.Time
	net netip.Prefix // host bits cleared
	ip  netip.Addr
}

const boxNetTTL = 20 * time.Second

var boxNetReaders sync.Map // host socket path -> *boxNetReader: the Logs page and the honeypot share one read

// boxNetFor is the shared reader of the host at socket; nil when the install has no host.
func boxNetFor(socket string) *boxNetReader {
	if socket == "" {
		return nil
	}
	if r, ok := boxNetReaders.Load(socket); ok {
		return r.(*boxNetReader) //nolint:forcetypeassert // only this function stores
	}
	r, _ := boxNetReaders.LoadOrStore(socket, &boxNetReader{api: hostclient.New(socket)})
	return r.(*boxNetReader) //nolint:forcetypeassert // only this function stores
}

// get is the box's network and its own address in it; the zero values when the host does not say (no host, unreachable,
// no usable address). A failed read keeps the last answer.
func (r *boxNetReader) get(ctx context.Context) (netip.Prefix, netip.Addr) {
	if r == nil || r.api == nil {
		return netip.Prefix{}, netip.Addr{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.at.IsZero() && time.Since(r.at) < boxNetTTL {
		return r.net, r.ip
	}
	st, err := r.api.StateNet(ctx)
	if err != nil {
		return r.net, r.ip
	}
	r.at = time.Now()
	r.net, r.ip = boxNetworkOf(st)
	return r.net, r.ip
}

// boxNetworkOf picks the box's own IPv4 address and network from the host's state: the management card first, else the
// first card holding a local IPv4 address with a prefix shorter than /32. Decoy addresses (held on the same card) are never it.
func boxNetworkOf(st api.NetState) (netip.Prefix, netip.Addr) {
	decoy := map[netip.Addr]bool{}
	for _, d := range st.Decoys {
		if a, err := netip.ParseAddr(d.IP); err == nil {
			decoy[a] = true
		}
	}
	mgmt := ""
	if st.Config.Mgmt != nil {
		mgmt = st.Config.Mgmt.Iface
	}
	var first, preferred netip.Prefix
	for _, c := range st.Interfaces {
		for _, s := range c.Addresses {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() || p.Bits() >= 32 || decoy[p.Addr()] || !localnet.Prefix(p.Masked()) {
				continue
			}
			if !first.IsValid() {
				first = p
			}
			if !preferred.IsValid() && (c.Name == mgmt || mgmt == "" && c.Role == api.NetRoleManagement) {
				preferred = p
			}
		}
	}
	if !preferred.IsValid() {
		preferred = first
	}
	return preferred.Masked(), preferred.Addr()
}

// boxAddress is the box's name and IP: the inventory row's, else an interface address inside a declared range.
func (a honeypotInventory) boxAddress(ctx context.Context) (honeypot.Box, error) {
	host, ip, found, err := a.inv.BoxName(ctx)
	if err != nil {
		return honeypot.Box{}, err
	}
	b := honeypot.Box{Name: a.box.Name(ctx)} // no box row yet: the name the row will get (#471), never the container's
	if found {
		if host != "" {
			b.Name = host
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			b.IP = a
		}
	}
	if b.IP.IsValid() {
		return b, nil
	}
	ranges, err := a.LANRanges(ctx)
	if err != nil {
		return b, err
	}
	// The appliance's own cards (vedette-host) come first: core's container only sees its bridge.
	var cand []netip.Addr
	var decoys []netip.Addr
	if a.decoys != nil {
		decoys = a.decoys(ctx)
	}
	for _, ip := range hostIPv4s(ctx, a.hostNet) {
		if !slices.Contains(decoys, ip) {
			cand = append(cand, ip)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil && len(cand) == 0 {
		return b, fmt.Errorf("honeypot: read the box addresses: %w", err)
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Is4() {
			cand = append(cand, p.Addr())
		}
	}
	for _, ip := range cand {
		for _, r := range ranges {
			if r.Contains(ip) {
				b.IP = ip
				return b, nil
			}
		}
	}
	return b, nil
}

// orgLocationAt is honeypot's Config.Location: the organization time zone of core's general settings, read at every use
// with the caller's context. nil (the module uses UTC) when core is not built or the read fails or names an unknown zone.
func orgLocationAt(d deps) func(ctx context.Context) *time.Location { return orgTimeZone(&d) }

// orgTimeZone is the organization time zone every module writes the times people read in (orgtime.Source): d.Core is read at
// each use, so a module built before core (inventory) gets the zone once core exists, and a change in Settings › General
// applies at once. nil when core is not built, the read fails or the name is unknown: orgtime then writes UTC.
func orgTimeZone(d *deps) orgtime.Source {
	return func(ctx context.Context) *time.Location {
		if d.Core == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		name, err := d.Core.OrgTimeZone(ctx)
		if err != nil {
			return nil
		}
		loc, err := time.LoadLocation(name)
		if err != nil {
			return nil
		}
		return loc
	}
}

// honeypotTestAlerts implements honeypot.TestAlerter with notify: a test hit sends the alert its real hit would send, marked Test,
// through the alert channels that are on, and says what each did. notify is read when asked (it may be built after honeypot); with the
// notify module off no channel sends anything, as for a real hit.
type honeypotTestAlerts struct{ d *deps }

// testAlertChannelNames are the channels' names as the Alert channels page shows them.
var testAlertChannelNames = map[channel.Type]string{channel.Telegram: "Telegram", channel.Slack: "Slack", channel.Zalo: "Zalo OA",
	channel.ZaloPersonal: "Zalo personal", channel.Email: "Email", channel.Webhook: "Webhook"}

func (a honeypotTestAlerts) TestAlert(ctx context.Context, h honeypot.HitEventData) ([]honeypot.TestAlertResult, error) {
	if a.d.DB == nil || a.d.Reg != nil && !a.d.Reg.Enabled("notify") {
		return nil, nil
	}
	res, err := newNotify(a.d).SendTrapTest(ctx, notify.TrapHit{ID: h.ID, TS: h.TS, Kind: string(h.Kind), Service: h.Service, SrcIP: h.SrcIP,
		Label: h.Label, Decoy: h.Decoy})
	if err != nil {
		return nil, err
	}
	out := make([]honeypot.TestAlertResult, 0, len(res))
	for _, r := range res {
		out = append(out, honeypot.TestAlertResult{Channel: string(r.Channel), Name: cmp.Or(testAlertChannelNames[r.Channel], string(r.Channel)),
			OK: r.OK, Skipped: r.Skipped, Detail: r.Detail})
	}
	return out, nil
}
