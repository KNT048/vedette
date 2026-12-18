package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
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
	// After networkctl the management side is looked at every NetPoll, spanSettleLooks times at most, and judged at the end: undone only
	// for something it lost that is still lost then. It may stop early, after at least spanSettlePolls looks, when the last two lost
	// nothing. A daemon-reload makes netplan's generator rewrite its files in /run, and the next networkctl reload then reconfigures
	// the management card too (DHCP lease dropped and taken again, the router-advertised route gone for about a second): measured
	// on Ubuntu 24.04 and Debian 13 as 1.0 s and 0.26 s gaps that a look at fixed instants read as "management moved".
	spanSettlePolls = 3
	spanSettleLooks = 10 // with the default NetPoll of 1 s: 10 s

	// spanFormatHeader starts the first line of every text of the file from format 1 on; a text without it is format 0.
	spanFormatHeader = "# vedette-span format="
	// spanFormatRead is the newest format this host reads; a file of a newer one is a later Vedette's (the host was rolled back):
	// left as it is and named, never called edited. This host still writes format 0.
	spanFormatRead = 1
)

// networkdDirs are the directories systemd-networkd reads .network files from; a link's NETWORK_FILE outside them is not
// trusted (the card counts as configured).
var networkdDirs = []string{"etc/systemd/network", "run/systemd/network", "usr/local/lib/systemd/network", "usr/lib/systemd/network", "lib/systemd/network"}

// spanLinkNetwork is the part of the file every format shares: up, no address, no link-local address, no router advertisement.
const spanLinkNetwork = "[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
	"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"

// renderSpanNetwork is the whole file for card (format 0, matched by name); card is a validIfaceName (no glob character, no
// space, no newline).
func renderSpanNetwork(card string) []byte {
	return []byte("# Written by vedette-host. Do not edit: the host rewrites this file.\n" +
		"# The SPAN port: up, listening only, with no address (Settings > Box network > Interfaces).\n" +
		"[Match]\nName=" + card + "\n\n" + spanLinkNetwork)
}

// renderSpanNetworkMAC is format 1: the card matched by its burned-in address (key spanKeyPerm) or, for a card without one, by
// its current address (spanKeyMAC), so a card that moves to another slot or name keeps the setting and a card that takes the old
// name does not get it. hint is the card's name when written (a validIfaceName), in a comment only. A later release writes it;
// this one reads it, so a host rolled back from that release still knows the file.
func renderSpanNetworkMAC(key, mac, hint string) []byte {
	return []byte(spanFormatHeader + "1\n" +
		"# Written by vedette-host. Do not edit: the host puts this file back.\n" +
		"# The SPAN port (" + hint + " when written): up, listening only, with no address (Settings > Box network).\n" +
		"[Match]\n" + key + "=" + mac + "\n\n" + spanLinkNetwork)
}

const (
	spanKeyPerm = "PermanentMACAddress"
	spanKeyMAC  = "MACAddress"
)

// spanFile is the host's SPAN file as read: Raw are its bytes (nil when absent), Card the card it applies to now ("" when no card
// of the box matches it: a card unplugged, or a format this host does not read), MAC the address a format-1 file matches, Newer the
// format number of a file from a later Vedette (0 otherwise).
type spanFile struct {
	Raw    []byte
	Card   string
	MAC    string
	Format int
	Newer  int
}

// readSpanNetwork reads the host's file: fileOK when its bytes are exactly a text the host renders, in any format it reads (the
// card resolved by name, or by address among the cards now), fileAbsent when there is none, fileBroken for anything else (a link, a
// file someone edited, or a later Vedette's file, which sets Newer).
func (o *Ops) readSpanNetwork() (spanFile, fileState) {
	r, err := os.OpenRoot(o.path(spanNetDir))
	if errors.Is(err, os.ErrNotExist) {
		return spanFile{}, fileAbsent
	}
	if err != nil {
		return spanFile{}, fileBroken
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, spanNetName, maxNetworkFile)
	if st != fileOK {
		return spanFile{}, st
	}
	sf, ok := parseSpanNetwork(b)
	if !ok {
		return sf, fileBroken
	}
	if sf.MAC != "" {
		sf.Card = o.cardByMAC(sf.MAC, sf.Format == 1 && bytes.Contains(b, []byte("\n"+spanKeyPerm+"=")))
	}
	return sf, fileOK
}

// parseSpanNetwork is readSpanNetwork on bytes, without the card lookup of a format-1 file: ok only for a text the host renders
// byte for byte. A file whose first line names a format above spanFormatRead comes back not ok with Newer set.
func parseSpanNetwork(b []byte) (spanFile, bool) {
	sf := spanFile{Raw: b}
	first, _, _ := bytes.Cut(b, []byte("\n"))
	if v, ok := bytes.CutPrefix(first, []byte(spanFormatHeader)); ok {
		n, err := strconv.Atoi(string(v))
		switch {
		case err != nil || n < 1:
			return sf, false
		case n > spanFormatRead:
			sf.Newer = n
			return sf, false
		}
		sf.Format = n
		_, rest, ok := bytes.Cut(b, []byte("\n[Match]\n"))
		if !ok {
			return sf, false
		}
		line, _, _ := bytes.Cut(rest, []byte("\n"))
		key, mac, ok := strings.Cut(string(line), "=")
		_, hintRest, okHint := bytes.Cut(b, []byte("\n# The SPAN port ("))
		hint, _, _ := bytes.Cut(hintRest, []byte(" "))
		if !ok || !okHint || (key != spanKeyPerm && key != spanKeyMAC) || !validMAC(mac) || !validIfaceName(string(hint)) ||
			!bytes.Equal(renderSpanNetworkMAC(key, mac, string(hint)), b) {
			return sf, false
		}
		sf.MAC = mac
		return sf, true
	}
	_, rest, ok := bytes.Cut(b, []byte("\nName="))
	if !ok {
		return sf, false
	}
	card, _, _ := bytes.Cut(rest, []byte("\n"))
	if !validIfaceName(string(card)) || !bytes.Equal(renderSpanNetwork(string(card)), b) {
		return sf, false
	}
	sf.Card = string(card)
	return sf, true
}

// validMAC is a unicast Ethernet address as net.HardwareAddr prints it (six lower-case hex pairs with colons), not all zeros.
func validMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	return err == nil && len(hw) == 6 && hw.String() == s && hw[0]&1 == 0 && !bytes.Equal(hw, make(net.HardwareAddr, 6))
}

// cardByMAC is the one physical card that holds mac now: by its burned-in address (the kernel's link list) when perm, else by its
// current address. A VLAN, bridge or macvlan on the card shares its address, so only links the kernel calls plain Ethernet NICs
// count. "" when no card does, when two do, or when the burned-in addresses cannot be read: never guessed.
func (o *Ops) cardByMAC(mac string, perm bool) string {
	var names []string
	if perm {
		if o.d.LinkKinds == nil {
			return ""
		}
		links, err := o.d.LinkKinds()
		if err != nil {
			return ""
		}
		for _, l := range links {
			if l.PermMAC == mac && l.Kind == "" && l.Type == 1 && validIfaceName(l.Name) {
				names = append(names, l.Name)
			}
		}
	} else {
		ifaces, err := o.d.Interfaces()
		if err != nil {
			return ""
		}
		for _, h := range ifaces {
			if !h.Loopback && h.MAC == mac {
				names = append(names, h.Name)
			}
		}
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	names = slices.DeleteFunc(names, func(n string) bool { return !sys.physical(n) })
	if len(names) != 1 {
		return ""
	}
	return names[0]
}

// spanFileRefusal is the 412 for a SPAN file the host may not replace: a later Vedette's file, or one that is not the host's text.
// what ends the sentence: what the person does once the file is gone.
func spanFileRefusal(sf spanFile, what string) *server.Refusal {
	if sf.Newer > 0 {
		return refuse412(api.CodeSpanBackendUnsupported, "/"+spanNetDir+"/"+spanNetName+" was written by a later Vedette release (file format "+
			strconv.Itoa(sf.Newer)+") and this release does not read it, so it is left as it is. Update Vedette again, or remove the file, then "+what+".")
	}
	return refuse412(api.CodeSpanBackendUnsupported, "/"+spanNetDir+"/"+spanNetName+" is not the file Vedette wrote (it was changed or replaced). Remove it, then "+what+".")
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

// defaultRouteIfaces are the cards that carry any default route, IPv4 or IPv6: the cards the box reaches its network by.
func (o *Ops) defaultRouteIfaces() map[string]bool {
	out := o.defaultRoute4Ifaces()
	for _, r := range o.defaultRoutes6() {
		out[r.Iface] = true
	}
	return out
}

// defaultRoute4Ifaces are the cards of every IPv4 default route (each table line of /proc/net/route with destination and mask 0, UP).
func (o *Ops) defaultRoute4Ifaces() map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(o.path("proc/net/route"))
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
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

// cardFacts is what one card gives the box: whether it carries an IPv4 and an IPv6 default route (any gateway), and its IPv4
// addresses that are not link-local. Gateway identity, route order and lease times are not facts: they change without harm.
type cardFacts struct {
	V4Default bool
	V6Default bool
	V4        []netip.Prefix
}

// netFacts are the facts of every card but loopback, by name.
type netFacts map[string]cardFacts

// netFacts reads them now.
func (o *Ops) netFacts() netFacts {
	r4 := o.defaultRoute4Ifaces()
	r6 := map[string]bool{}
	for _, r := range o.defaultRoutes6() {
		r6[r.Iface] = true
	}
	ifaces, _ := o.d.Interfaces()
	out := netFacts{}
	for _, h := range ifaces {
		if h.Loopback {
			continue
		}
		f := cardFacts{V4Default: r4[h.Name], V6Default: r6[h.Name]}
		for _, p := range h.Addrs {
			if p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				f.V4 = append(f.V4, p)
			}
		}
		out[h.Name] = f
	}
	// A route on a card the interface list does not show (it went between the two reads) still counts.
	for _, m := range []map[string]bool{r4, r6} {
		for name := range m {
			if _, ok := out[name]; !ok {
				out[name] = cardFacts{V4Default: r4[name], V6Default: r6[name]}
			}
		}
	}
	return out
}

// mgmtReference is the part of f a SPAN change must not take away: the cards that carry a default route. A box with no default
// route at all is judged by the IPv4 addresses of its other cards (every card but the ones the change is about), so it is never
// changed blind.
func (f netFacts) mgmtReference(change ...string) netFacts {
	ref := netFacts{}
	for name, c := range f {
		if c.V4Default || c.V6Default {
			ref[name] = c
		}
	}
	if len(ref) > 0 {
		return ref
	}
	for name, c := range f {
		if len(c.V4) > 0 && !slices.Contains(change, name) {
			ref[name] = cardFacts{V4: c.V4}
		}
	}
	return ref
}

// lostFrom lists what f (a reference) had that now lacks, sorted: a default route of a family on a card that had one, an address a card held.
// Gains and changes are not losses: a repair that gives management an address must not be undone.
func (f netFacts) lostFrom(now netFacts) []string {
	var out []string
	for name, a := range f {
		b := now[name]
		if a.V4Default && !b.V4Default {
			out = append(out, name+": its IPv4 default route")
		}
		if a.V6Default && !b.V6Default {
			out = append(out, name+": its IPv6 default route")
		}
		for _, p := range a.V4 {
			if !slices.Contains(b.V4, p) {
				out = append(out, name+": "+p.String())
			}
		}
	}
	slices.Sort(out)
	return out
}

// settleLoss watches the management side after a change, one look per NetPoll, and answers what is still lost at the end (nil:
// nothing). It ends early, after at least spanSettlePolls looks, once the last two looks lost nothing; otherwise it looks
// spanSettleLooks times and judges the last look, so a gap of a second while networkd reconfigures the management card is not a loss.
// ok is false when ctx ended first. look reads the facts (netFacts in production).
func (o *Ops) settleLoss(ctx context.Context, ref netFacts, look func() netFacts) (lost []string, ok bool) {
	clean := 0
	for i := 1; i <= spanSettleLooks; i++ {
		if !o.d.Sleep(ctx, o.d.NetPoll) {
			return nil, false
		}
		lost = ref.lostFrom(look())
		if len(lost) > 0 {
			clean = 0
			continue
		}
		clean++
		if i >= spanSettlePolls && clean >= 2 {
			return nil, true
		}
	}
	return lost, true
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
	if sf, st := o.readSpanNetwork(); st == fileBroken {
		return spanFileRefusal(sf, "choose the SPAN port again")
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
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	want := ""
	if a.Iface != nil {
		want = *a.Iface
	}
	prev, st := o.readSpanNetwork()
	cur := prev.Card
	if (st == fileAbsent && want == "") || (st == fileOK && want != "" && cur == want) {
		rc.Log("The box already has this SPAN port; nothing to change.")
		o.recordSpanIntent(ctx, want)
		return api.NetApplyResult{}, nil
	}
	rc.Log("Writing the SPAN port setting.")
	var next []byte
	if want != "" {
		next = renderSpanNetwork(want)
	}
	if f := o.changeSpan(ctx, prev.Raw, next, cur, want); f != nil {
		if f.WriteFailed {
			return nil, fail(api.CodeSpanNotApplied, "The SPAN port setting could not be written. Nothing was changed.")
		}
		msg := "The SPAN port was not changed: " + f.Why + " The previous setting was put back."
		if !f.Undone {
			msg = "The SPAN port could not be changed: " + f.Why + " Putting the previous setting back failed too; the details are in the box log."
		}
		return nil, fail(api.CodeSpanNotApplied, msg)
	}
	o.recordSpanIntent(ctx, want)
	return api.NetApplyResult{Changed: true}, nil
}

// spanFailure is a SPAN change that did not stay: Why is a sentence for the person, Lost what the management side lost, Undone whether
// the previous file is back, WriteFailed that the file could not even be written (nothing changed).
type spanFailure struct {
	Why         string
	Lost        []string
	Undone      bool
	WriteFailed bool
}

// changeSpan is the one way the host changes its SPAN file: prev are the bytes there now (nil: no file), next the bytes to put (nil:
// remove), cur and want the cards before and after ("" for none). It writes, tells networkd (networkctl reload, then reconfigure
// of each card that exists), watches the management side settle (settleLoss), and puts prev back, byte for byte, when networkd did
// not take it or management lost something. The caller holds spanMu. nil means the change stands.
func (o *Ops) changeSpan(ctx context.Context, prev, next []byte, cur, want string) *spanFailure {
	ref := o.netFacts().mgmtReference(cur, want)
	put := func(b []byte) error {
		if b == nil {
			return o.removeIn(spanNetDir, spanNetName)
		}
		return o.writeIn(spanNetDir, spanNetName, b, 0o644)
	}
	apply := func(ctx context.Context) error {
		if _, code, err := o.exec(ctx, binNetworkctl, "reload"); err != nil || code != 0 {
			return errors.New("networkctl reload failed")
		}
		for i, c := range []string{cur, want} {
			if c == "" || !o.cardExists(c) || (i == 1 && c == cur) {
				continue // a card that is gone has nothing to reconfigure
			}
			if _, code, err := o.exec(ctx, binNetworkctl, "reconfigure", c); err != nil || code != 0 {
				return errors.New("networkctl reconfigure failed")
			}
		}
		return nil
	}
	undo := func(why string, lost []string) *spanFailure {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), netStepTimeout)
		defer cancel()
		undone := put(prev) == nil && apply(uctx) == nil // the file as it was, byte for byte, in whatever format
		o.log.WarnContext(ctx, "the SPAN port change was undone", "why", why, "lost", strings.Join(lost, "; "), "undone", undone)
		return &spanFailure{Why: why, Lost: lost, Undone: undone}
	}
	if err := put(next); err != nil {
		o.log.ErrorContext(ctx, "could not write the SPAN network file", "error", err.Error())
		return &spanFailure{WriteFailed: true}
	}
	if err := apply(ctx); err != nil {
		return undo("systemd-networkd did not take it.", nil)
	}
	lost, ok := o.settleLoss(ctx, ref, o.netFacts)
	if !ok {
		return undo("the change was interrupted.", nil)
	}
	if len(lost) > 0 {
		return undo("the box lost its management address or default route with it ("+strings.Join(lost, "; ")+").", lost)
	}
	return nil
}

// cardExists reports whether the system lists a non-loopback interface of that name now.
func (o *Ops) cardExists(name string) bool {
	ifaces, err := o.d.Interfaces()
	return err == nil && slices.ContainsFunc(ifaces, func(h HostIface) bool { return h.Name == name && !h.Loopback })
}
