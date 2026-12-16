package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The SPAN card of a box whose network the installer did not hand over (net.span). The customer's own netplan (or
// systemd-networkd files) set the network; the host owns exactly one systemd-networkd file, 05-vedette-span.network in
// /etc/systemd/network, that names one card and brings it up with no address at all: no DHCP, no link-local address, no
// router advertisements. systemd-networkd applies the first .network file that matches a link, in name order across /etc,
// /run and /usr/lib, so 05- wins over netplan's generated 10-netplan-*.network for that card and leaves every other card
// alone. No netplan file is written and netplan generate never runs. The card must carry nothing the box needs (spanBlock),
// and after the change the management side is looked at again: a default route or an address that moved undoes the change.

const (
	spanNetDir     = "etc/systemd/network"
	spanNetName    = "05-vedette-span.network"
	maxNetworkFile = 64 << 10
	maxLinkState   = 16 << 10
	maxProcScan    = 1 << 16
	// spanSettlePolls is how many NetPoll steps the management side is watched after networkctl: networkd applies a
	// reconfigure in the background, so a move would show within a second or two.
	spanSettlePolls = 3
)

// networkdDirs are the directories systemd-networkd reads .network files from; a link's NETWORK_FILE outside them is not
// trusted (the card counts as configured).
var networkdDirs = []string{"etc/systemd/network", "run/systemd/network", "usr/local/lib/systemd/network", "usr/lib/systemd/network", "lib/systemd/network"}

// renderSpanNetwork is the whole file for card; card is a validIfaceName (no glob character, no space, no newline).
func renderSpanNetwork(card string) []byte {
	return []byte("# Written by vedette-host. Do not edit: the host rewrites this file.\n" +
		"# The SPAN port: up, listening only, with no address (Settings > Box network > Interfaces).\n" +
		"[Match]\nName=" + card + "\n\n" +
		"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
		"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n")
}

// readSpanNetwork is the card the host's file names: fileOK with the card when the file is byte for byte what the host
// renders, fileAbsent when there is none, fileBroken for anything else (a link, a file someone edited).
func (o *Ops) readSpanNetwork() (string, fileState) {
	r, err := os.OpenRoot(o.path(spanNetDir))
	if errors.Is(err, os.ErrNotExist) {
		return "", fileAbsent
	}
	if err != nil {
		return "", fileBroken
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, spanNetName, maxNetworkFile)
	if st != fileOK {
		return "", st
	}
	_, rest, ok := bytes.Cut(b, []byte("\nName="))
	if !ok {
		return "", fileBroken
	}
	card, _, _ := bytes.Cut(rest, []byte("\n"))
	if !validIfaceName(string(card)) || !bytes.Equal(renderSpanNetwork(string(card)), b) {
		return "", fileBroken
	}
	return string(card), fileOK
}

// spanBackend is why no card of this box can be the SPAN port through net.span: NetworkManager runs, or systemd-networkd
// does not. It reads the names of the running processes (/proc/<pid>/comm) and runs nothing.
func (o *Ops) spanBackend() string {
	entries, err := os.ReadDir(o.path("proc"))
	if err != nil {
		return api.SpanBlockNoNetworkd
	}
	networkd := false
	for i, e := range entries {
		if i >= maxProcScan {
			break
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(o.path("proc/" + e.Name() + "/comm"))
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(b)) {
		case "NetworkManager":
			return api.SpanBlockNetworkManager
		case "systemd-network": // the kernel cuts comm to 15 bytes: systemd-networkd
			networkd = true
		}
	}
	if !networkd {
		return api.SpanBlockNoNetworkd
	}
	return ""
}

// defaultRouteIfaces are the cards that carry any default route, IPv4 (every table line of /proc/net/route with destination and
// mask 0, UP) or IPv6: the cards the box reaches its network by.
func (o *Ops) defaultRouteIfaces() map[string]bool {
	out := map[string]bool{}
	if f, err := os.Open(o.path("proc/net/route")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 512), 4096)
		for n := 0; sc.Scan() && n < maxRouteLines; n++ {
			x := strings.Fields(sc.Text())
			if len(x) < 8 || x[1] != "00000000" || x[7] != "00000000" {
				continue
			}
			if flags, err := strconv.ParseUint(x[3], 16, 32); err == nil && flags&rtfUp != 0 {
				out[x[0]] = true
			}
		}
		_ = f.Close()
	}
	for _, r := range o.defaultRoutes6() {
		out[r.Iface] = true
	}
	return out
}

// spanBlock is why card h cannot be the SPAN port, "" when it can. backend is spanBackend's answer, counted only when the
// network is not the host's (a managed box sets its SPAN card through net.apply, which needs neither).
func (o *Ops) spanBlock(sys *sysfs, h HostIface, routes map[string]bool, backend string, unmanaged bool) string {
	switch {
	case !sys.physical(h.Name):
		return api.SpanBlockNotPhysical
	case sys.exists(h.Name, "wireless") || sys.exists(h.Name, "phy80211"):
		return api.SpanBlockWireless
	case routes[h.Name]:
		return api.SpanBlockDefaultRoute
	case slices.ContainsFunc(h.Addrs, func(p netip.Prefix) bool { return !p.Addr().IsLinkLocalUnicast() }):
		return api.SpanBlockHasAddress
	case sys.exists(h.Name, "master") || sys.hasUpper(h.Name):
		return api.SpanBlockMember
	}
	if !unmanaged {
		return ""
	}
	if backend != "" {
		return backend
	}
	return o.networkdBlock(h)
}

// networkdBlock reads which .network file systemd-networkd applies to h (its link state file names it, and its drop-ins) and
// refuses a card that file gives an address, DHCP, a gateway, routes or a role in a bond, bridge, VLAN or tunnel. The host's
// own file and a card networkd says it leaves alone (ADMIN_STATE=unmanaged: no file matches it) are fine. It runs only when
// systemd-networkd does (spanBackend), and networkd keeps a record for every link it has looked at, so a card with no record
// yet (just plugged in, the box still starting) or a record it cannot read counts as configured: never guessed quiet.
func (o *Ops) networkdBlock(h HostIface) string {
	if h.Index <= 0 {
		return api.SpanBlockConfigured
	}
	r, err := os.OpenRoot(o.path("run/systemd/netif/links"))
	if err != nil {
		return api.SpanBlockConfigured
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, strconv.Itoa(h.Index), maxLinkState)
	if st != fileOK {
		return api.SpanBlockConfigured
	}
	// The file is networkd's own record (it calls it private): read only the keys systemd has written since v2xx, and when it names
	// no .network file for a link networkd does configure, count the card as configured rather than guess.
	var files []string
	admin := ""
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "ADMIN_STATE":
			admin = v
		case "NETWORK_FILE":
			files = append(files, v)
		case "NETWORK_FILE_DROPINS", "NETWORK_FILE_DROP_INS":
			files = append(files, strings.Fields(strings.Trim(v, `"`))...)
		}
	}
	if len(files) == 0 && admin != "unmanaged" {
		return api.SpanBlockConfigured // networkd has not settled on the link, or names no file in a format this host does not know
	}
	for _, f := range files {
		if f == "/"+spanNetDir+"/"+spanNetName {
			continue
		}
		if !o.networkFileQuiet(f) {
			return api.SpanBlockConfigured
		}
	}
	return ""
}

// networkFileQuiet reads one systemd-networkd file (an absolute path inside networkdDirs, read without following a link) and
// reports whether it leaves the card without an address, DHCP, gateway, route, router advertisement it sends, or any device
// built on it.
func (o *Ops) networkFileQuiet(abs string) bool {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return false
	}
	dir, name := path.Split(strings.TrimPrefix(abs, "/"))
	if !slices.Contains(networkdDirs, strings.TrimSuffix(dir, "/")) && !isDropInDir(strings.TrimSuffix(dir, "/")) {
		return false
	}
	r, err := os.OpenRoot(o.path(strings.TrimSuffix(dir, "/")))
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, name, maxNetworkFile)
	return st == fileOK && quietNetwork(b)
}

// isDropInDir: <a networkd directory>/<name>.network.d, where drop-ins live.
func isDropInDir(d string) bool {
	parent, last := path.Split(d)
	return strings.HasSuffix(last, ".network.d") && slices.Contains(networkdDirs, strings.TrimSuffix(parent, "/"))
}

// loudKeys are the [Network] keys that make a card carry traffic of the box, or build a device on it.
var loudKeys = []string{"Address", "Gateway", "Bond", "Bridge", "VLAN", "MACVLAN", "MACVTAP", "IPVLAN", "IPVTAP", "VXLAN", "Tunnel",
	"VRF", "Xfrm", "BatmanAdvanced", "IPoIB"}

// quietNetwork parses a .network file (INI: [Section] and Key=Value lines, # and ; comments) and reports whether it is quiet:
// no [Address] or [Route] section with a key, none of loudKeys in [Network], DHCP, DHCPServer and IPv6SendRA off.
func quietNetwork(b []byte) bool {
	section := ""
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section = strings.Trim(line, "[] \t")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.ToLower(strings.TrimSpace(v))
		switch section {
		case "Address", "Route", "RoutingPolicyRule", "NextHop":
			return false
		case "Network":
			if slices.Contains(loudKeys, k) {
				return false
			}
			if (k == "DHCP" || k == "DHCPServer" || k == "IPv6SendRA") && !slices.Contains([]string{"", "no", "false", "0", "off"}, v) {
				return false
			}
		}
	}
	return true
}

// mgmtSnapshot is what the box reaches its network by: the cards of the default routes with their IPv4 addresses that are not
// link-local, and the IPv6 default routes. net.span compares it before and after.
func (o *Ops) mgmtSnapshot() string {
	routes := o.defaultRouteIfaces()
	ifaces, _ := o.d.Interfaces()
	var parts []string
	for name := range routes {
		var addrs []string
		for _, h := range ifaces {
			if h.Name != name {
				continue
			}
			for _, p := range h.Addrs {
				if p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
					addrs = append(addrs, p.String())
				}
			}
		}
		slices.Sort(addrs)
		parts = append(parts, name+"="+strings.Join(addrs, ","))
	}
	for _, r := range o.defaultRoutes6() {
		parts = append(parts, "v6:"+r.Iface+">"+r.Gateway)
	}
	slices.Sort(parts)
	return strings.Join(parts, ";")
}

func (o *Ops) cmdNetSpan() server.Command {
	return server.Define(server.Spec[api.NetSpanArgs]{
		Name: api.CmdNetSpan, Write: true, Timeout: 60 * time.Second,
		Validate: func(a *api.NetSpanArgs) error {
			if a.Iface != nil && !validIfaceName(*a.Iface) {
				return server.Invalid("iface", "must be an interface name or null")
			}
			return nil
		},
		Check: o.checkNetSpan,
		Run:   o.runNetSpan,
	})
}

// checkNetSpan is the read-only Check of net.span; it runs under the write lock, right before the run.
func (o *Ops) checkNetSpan(_ context.Context, a api.NetSpanArgs) error {
	if u, _ := o.netBackend(); u == nil {
		return refuse412(api.CodeSpanNetworkManaged, "Vedette manages this box's network: its SPAN port is set with the rest of the network.")
	}
	if _, st := o.readSpanNetwork(); st == fileBroken {
		return refuse412(api.CodeSpanBackendUnsupported, "/"+spanNetDir+"/"+spanNetName+" is not the file Vedette wrote (it was changed or replaced). Remove it, then choose the SPAN port again.")
	}
	if a.Iface == nil {
		return nil
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return errors.New("ops: list the interfaces: " + err.Error())
	}
	i := slices.IndexFunc(ifaces, func(h HostIface) bool { return h.Name == *a.Iface && !h.Loopback })
	if i < 0 {
		return refuse412(api.CodeIfaceUnknown, "That network card does not exist on this machine.")
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	if b := o.spanBlock(sys, ifaces[i], o.defaultRouteIfaces(), o.spanBackend(), true); b != "" {
		return spanRefusal(b, *a.Iface)
	}
	return nil
}

// spanRefusal is the 412 of a card spanBlock refuses, in words that say what to do.
func spanRefusal(block, card string) *server.Refusal {
	switch block {
	case api.SpanBlockNotPhysical:
		return refuse412(api.CodeSPANNotPhysical, "The SPAN card must be a physical network card, not a VLAN, bridge, bond or virtual interface.")
	case api.SpanBlockHasAddress:
		return refuse412(api.CodeSPANHasAddress, "That card holds an address now. The SPAN card has no address, so choose a card that does not carry traffic for this box.")
	case api.SpanBlockNetworkManager:
		return refuse412(api.CodeSpanBackendUnsupported, "NetworkManager runs on this box, so Vedette does not set its cards. Set "+card+" up without an address in NetworkManager (or mark it unmanaged and bring it up), then choose it again.")
	case api.SpanBlockNoNetworkd:
		return refuse412(api.CodeSpanBackendUnsupported, "systemd-networkd does not run on this box, so Vedette cannot set its cards. Bring "+card+" up without an address in the box's own network settings (with ifupdown: iface "+card+" inet manual, up ip link set dev "+card+" up), then choose it again.")
	case api.SpanBlockWireless:
		return refuse412(api.CodeSpanCardInUse, "That is a Wi-Fi card. A switch mirror needs a wired card.")
	case api.SpanBlockDefaultRoute:
		return refuse412(api.CodeSpanCardInUse, "The box reaches its network through that card (a default route goes through it), so it cannot be the SPAN port.")
	case api.SpanBlockMember:
		return refuse412(api.CodeSpanCardInUse, "A bond, bridge or VLAN is built on that card, so it cannot be the SPAN port.")
	default: // configured
		return refuse412(api.CodeSpanCardInUse, "The box's own network settings give that card an address, DHCP, a gateway, routes or VLANs, so it carries traffic for the box. Choose a card the settings leave without an address.")
	}
}

func (o *Ops) runNetSpan(ctx context.Context, rc *server.RunContext, a api.NetSpanArgs) (any, error) {
	want := ""
	if a.Iface != nil {
		want = *a.Iface
	}
	cur, _ := o.readSpanNetwork()
	if cur == want {
		rc.Log("The box already has this SPAN port; nothing to change.")
		return api.NetApplyResult{}, nil
	}
	before := o.mgmtSnapshot()
	put := func(card string) error {
		if card == "" {
			return o.removeIn(spanNetDir, spanNetName)
		}
		return o.writeIn(spanNetDir, spanNetName, renderSpanNetwork(card), 0o644)
	}
	apply := func(ctx context.Context) error {
		if _, code, err := o.exec(ctx, binNetworkctl, "reload"); err != nil || code != 0 {
			return errors.New("networkctl reload failed")
		}
		for _, c := range []string{cur, want} {
			if c == "" || !o.cardExists(c) {
				continue // a card that is gone has nothing to reconfigure
			}
			if _, code, err := o.exec(ctx, binNetworkctl, "reconfigure", c); err != nil || code != 0 {
				return errors.New("networkctl reconfigure failed")
			}
		}
		return nil
	}
	undo := func(why string) (any, error) {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), netStepTimeout)
		defer cancel()
		undone := put(cur) == nil && apply(uctx) == nil
		o.log.WarnContext(ctx, "the SPAN port change was undone", "why", why, "undone", undone)
		msg := "The SPAN port was not changed: " + why + " The previous setting was put back."
		if !undone {
			msg = "The SPAN port could not be changed: " + why + " Putting the previous setting back failed too; the details are in the box log."
		}
		return nil, fail(api.CodeSpanNotApplied, msg)
	}
	rc.Log("Writing the SPAN port setting.")
	if err := put(want); err != nil {
		o.log.ErrorContext(ctx, "could not write the SPAN network file", "error", err.Error())
		return nil, fail(api.CodeSpanNotApplied, "The SPAN port setting could not be written. Nothing was changed.")
	}
	if err := apply(ctx); err != nil {
		return undo("systemd-networkd did not take it.")
	}
	for range spanSettlePolls {
		if !sleepCtx(ctx, o.d.NetPoll) {
			return undo("the change was interrupted.")
		}
		if o.mgmtSnapshot() != before {
			return undo("the box's management address or default route changed with it.")
		}
	}
	return api.NetApplyResult{Changed: true}, nil
}

// cardExists reports whether the system lists a non-loopback interface of that name now.
func (o *Ops) cardExists(name string) bool {
	ifaces, err := o.d.Interfaces()
	return err == nil && slices.ContainsFunc(ifaces, func(h HostIface) bool { return h.Name == name && !h.Loopback })
}
