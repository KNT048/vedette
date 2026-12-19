package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
	"github.com/knt048/vedette/internal/release"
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
	// left as it is and named, never called edited. This host writes format 1 unless the release it would roll back to reads
	// only format 0 (spanTextFor).
	spanFormatRead = 1
	// spanFormat0Last is the last release whose host reads only format 0: a host that may roll back to it (versions.json previous)
	// keeps writing format 0, so the release it goes back to still knows the file as its own.
	spanFormat0Last = "1.2.2"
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
// name does not get it. hint is the card's name when written (a validIfaceName), in a comment only.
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

// spanBlock is why card h cannot be the SPAN port by what the box shows of it, "" when it can: not a physical card, a Wi-Fi card, a
// default route, an address, a role in a bond, bridge or VLAN, and (on a box whose network is not the host's) a virtual machine or
// container network built on it (spanRoles). Which tool configures the card is ownerBlock's question.
func (o *Ops) spanBlock(sys *sysfs, h HostIface, routes map[string]bool, unmanaged bool) string {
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
	return o.roles().block(sys, h.Name)
}

// cardBlock is spanBlock and then the owner's block (ownerView.Block: configured, owner_unknown; for systemd-networkd the file
// that configures the card). anyway lets a person take a card a role block names (api.SpanBlockAnywayAllowed). The view says who
// owns the card when nothing blocks it.
func (o *Ops) cardBlock(sys *sysfs, h HostIface, routes map[string]bool, look *ownerLook, unmanaged, anyway bool) (string, ownerView) {
	b := o.spanBlock(sys, h, routes, unmanaged)
	if b != "" && (!anyway || !api.SpanBlockAnywayAllowed(b)) {
		return b, ownerView{}
	}
	if !unmanaged {
		return "", ownerView{}
	}
	view := look.detect(h)
	switch {
	case view.Block != "":
		return view.Block, view
	case view.Kind == api.NetSpanOwnerNetworkd:
		return o.networkdBlock(h), view
	}
	return "", view
}

// networkdBlock reads which .network file systemd-networkd applies to h (its link state file names it, and its drop-ins) and
// refuses a card that file gives an address, DHCP, a gateway, routes or a role in a bond, bridge, VLAN or tunnel. The host's
// own file is fine. It is asked only of a card networkd has a file for (ownerView).
func (o *Ops) networkdBlock(h HostIface) string {
	link := o.networkdLink(h)
	if !link.Known {
		return api.SpanBlockConfigured
	}
	for _, f := range link.Files {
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
func (o *Ops) checkNetSpan(ctx context.Context, a api.NetSpanArgs) error {
	if o.spanByNetplan() {
		return refuse412(api.CodeSpanNetworkManaged, "Vedette manages this box's network: its SPAN port is set with the rest of the network.")
	}
	own, ost := o.readNetOwn()
	consent := ost == intentOK && own.hasConsent()
	if sf, st := o.readSpanNetwork(); st == fileBroken && (sf.Newer > 0 || !consent || len(sf.Raw) == 0) {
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
	lctx, cancel := context.WithTimeout(ctx, spanReadTimeout)
	defer cancel()
	h := ifaces[i]
	b, view := o.cardBlock(sys, h, o.defaultRouteIfaces(), o.newOwnerLook(lctx), true, a.Anyway)
	if b != "" {
		return spanRefusal(b, *a.Iface)
	}
	s, ok := o.intentFor(*a.Iface, spanByPerson)
	if ok && own.inMgmt(s.MAC, h.MAC) {
		return refuse412(api.CodeSpanCardInUse, "The box reaches its network, or did, through that card, so it cannot be the SPAN port.")
	}
	if view.Kind == api.NetSpanOwnerNetworkd {
		return nil
	}
	switch {
	case a.Proposal:
		return refuse412(api.CodeSpanNeedsChoice, "The box needs your choice before it sets that card: it is configured by another tool than the one Vedette sets on its own.")
	case !consent:
		return refuse412(api.CodeSpanBackendUnsupported, "This box has not agreed that Vedette changes network settings it did not write, so it cannot set "+*a.Iface+". Set that card up without an address in the box's own network settings, then choose it again.")
	case !ok || !s.Perm || h.MAC != s.MAC:
		return refuse412(api.CodeSpanCardInUse, "That card has no burned-in address the box can rely on (it is missing or was changed), so Vedette cannot keep it set.")
	case !o.hasReference(*a.Iface):
		return refuse412(api.CodeSpanCardInUse, "The box has no default route on another card yet, so Vedette does not change this card now. Try again once the box's own connection is up.")
	}
	return nil
}

// hasReference says whether a default route, IPv4 or IPv6, runs through a card other than the ones named: the box's own connection,
// which a foreign tool's change is judged against. Another card's address alone is not a connection.
func (o *Ops) hasReference(except ...string) bool {
	for name, f := range o.netFacts() {
		if (f.V4Default || f.V6Default) && !slices.Contains(except, name) {
			return true
		}
	}
	return false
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
	case api.NetSpanReasonOwnerUnknown:
		return refuse412(api.CodeSpanBackendUnsupported, "The box could not read which tool sets "+card+" (NetworkManager did not answer). Try again in a minute.")
	case api.SpanBlockRoleVM:
		return refuse412(api.CodeSpanCardInUse, "A virtual machine on this box uses that card. Choose another card, or choose it anyway if it is meant to be the SPAN port.")
	case api.SpanBlockRoleContainer:
		return refuse412(api.CodeSpanCardInUse, "A container network on this box is built on that card. Choose another card, or choose it anyway if it is meant to be the SPAN port.")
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
	defer o.settleNetReads(ctx) // after the unlock: GET net serves the owner this run made
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	defer o.forgetOwners()
	want := ""
	if a.Iface != nil {
		want = *a.Iface
	}
	own, ost := o.readNetOwn()
	prev, _ := o.readSpanNetwork()
	by := spanByPerson
	if a.Proposal {
		by = spanByProposal
	}
	var view ownerView
	mac := ""
	if want != "" {
		h, _ := o.hostIface(want)
		lctx, cancel := context.WithTimeout(ctx, spanReadTimeout)
		view = o.newOwnerLook(lctx).detect(h)
		cancel()
		if s, ok := o.intentFor(want, by); ok {
			mac = s.MAC
		}
	}
	if want == "" {
		if f := o.removeSpanAll(ctx, &own, prev, ""); f != nil {
			return nil, spanFailureError(f)
		}
		o.recordSpanIntent(ctx, "", by, false)
		o.keepOwn(&own, ost, func(n *netOwn) { n.Owner, n.Released = nil, nil })
		return api.NetApplyResult{Changed: true}, nil
	}
	need := o.needOf(ctx, view, want, mac, ost == intentOK && own.hasConsent())
	sameOwner := own.Owner != nil && own.Owner.MAC == mac && own.Owner.Kind == view.Kind
	if need.Need == "" && need.Blocked == "" && (sameOwner || view.Kind == api.NetSpanOwnerNetworkd) {
		rc.Log("The box already has this SPAN port; nothing to change.")
		o.recordSpanIntent(ctx, want, by, a.Anyway)
		o.keepOwn(&own, ost, func(n *netOwn) { n.confirm(mac, view.Kind); n.Released = nil })
		return api.NetApplyResult{}, nil
	}
	rc.Log("Writing the SPAN port setting.")
	if f := o.removeStale(ctx, &own, view.Kind, mac, prev); f != nil {
		return nil, spanFailureError(f)
	}
	if need.Need == "edited" {
		if err := o.backupSpanFile(prev.Raw); err != nil {
			o.log.ErrorContext(ctx, "could not keep a copy of the edited SPAN file; it is not replaced", "error", err.Error())
			return nil, fail(api.CodeSpanNotApplied, "The SPAN port setting could not be written. Nothing was changed.")
		}
	}
	if f := o.spanChange(ctx, view.Kind, want, mac, prev, need, &own); f != nil {
		return nil, spanFailureError(f)
	}
	o.recordSpanIntent(ctx, want, by, a.Anyway)
	o.keepOwn(&own, ost, func(n *netOwn) {
		n.confirm(mac, view.Kind)
		n.Owner.Seen, n.Owner.Ticks = view.Kind, ownerTicksCap
		n.Released = nil
	})
	return api.NetApplyResult{Changed: true}, nil
}

// keepOwn applies f to net-own.json and stores it, when the file is one this host reads (there is none to keep before the consent
// step wrote it, or when it is not a text this host reads).
func (o *Ops) keepOwn(n *netOwn, ost intentState, f func(*netOwn)) {
	if ost != intentOK {
		return
	}
	f(n)
	if err := o.writeNetOwn(*n); err != nil {
		o.log.Warn("could not keep the owner of the SPAN card", "error", err.Error())
	}
}

// spanFailureError is the run failure of a SPAN change that did not stay.
func spanFailureError(f *spanFailure) error {
	if f.WriteFailed {
		return fail(api.CodeSpanNotApplied, "The SPAN port setting could not be written. Nothing was changed.")
	}
	msg := "The SPAN port was not changed: " + f.Why + " The previous setting was put back."
	if !f.Undone {
		msg = "The SPAN port could not be changed: " + f.Why + " Putting the previous setting back failed too; the details are in the box log."
	}
	return fail(api.CodeSpanNotApplied, msg)
}

// spanFailure is a SPAN change that did not stay: Why is a sentence for the person, Lost what the management side lost, Undone whether
// the previous setting is back, WriteFailed that the file could not even be written (nothing changed), Ineffective that the card
// did not show the effect of the host's rule.
type spanFailure struct {
	Why         string
	Lost        []string
	Undone      bool
	WriteFailed bool
	Ineffective bool
}

// spanWrite is one change of the SPAN setting under the guard (guardedSpanWrite): Put writes files (a failure changes nothing),
// Apply tells the tool, Verify (optional) checks the effect, Undo puts the previous setting back. Tool names the tool in the
// sentence of a failure. Ref is the part of the management side the change must not take away.
type spanWrite struct {
	Ref    netFacts
	Tool   string
	Put    func() error
	Apply  func(context.Context) error
	Verify func(context.Context) error
	Undo   func(context.Context) error
}

// guardedSpanWrite is the one way the host changes the box for the SPAN card, whatever tool owns it: write, apply, verify the
// effect, watch the management side settle (settleLoss), and undo when the tool did not take it, the effect is missing or
// management lost something. The caller holds spanMu. nil means the change stands.
func (o *Ops) guardedSpanWrite(ctx context.Context, w spanWrite) *spanFailure {
	undo := func(why string, lost []string, ineffective bool) *spanFailure {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), netStepTimeout)
		defer cancel()
		undone := w.Undo == nil || w.Undo(uctx) == nil
		o.log.WarnContext(ctx, "the SPAN port change was undone", "why", why, "lost", strings.Join(lost, "; "), "undone", undone)
		return &spanFailure{Why: why, Lost: lost, Undone: undone, Ineffective: ineffective}
	}
	if w.Put != nil {
		if err := w.Put(); err != nil {
			o.log.ErrorContext(ctx, "could not write the SPAN setting", "error", err.Error())
			return &spanFailure{WriteFailed: true}
		}
	}
	if err := w.Apply(ctx); err != nil {
		o.log.WarnContext(ctx, "the SPAN setting was not taken", "tool", w.Tool, "error", err.Error())
		return undo(w.Tool+" did not take it.", nil, false)
	}
	if w.Verify != nil {
		if err := w.Verify(ctx); err != nil {
			return undo("the card does not show the setting ("+w.Tool+").", nil, errors.Is(err, errRuleIneffective))
		}
	}
	lost, ok := o.settleLoss(ctx, w.Ref, o.netFacts)
	if !ok {
		return undo("the change was interrupted.", nil, false)
	}
	if len(lost) > 0 {
		return undo("the box lost its management address or default route with it ("+strings.Join(lost, "; ")+").", lost, false)
	}
	return nil
}

// changeSpan is the systemd-networkd path of guardedSpanWrite: prev are the bytes of the host's file there now (nil: no file), next
// the bytes to put (nil: remove), cur and want the cards before and after ("" for none). It tells networkd (networkctl reload, then
// reconfigure of each card that exists) and puts prev back, byte for byte, on a failure.
func (o *Ops) changeSpan(ctx context.Context, prev, next []byte, cur, want string) *spanFailure {
	put := func(b []byte) error {
		if b == nil {
			return o.removeIn(spanNetDir, spanNetName)
		}
		return o.writeIn(spanNetDir, spanNetName, b, 0o644)
	}
	// The host's own companion file (04-, Unmanaged=yes) sorts before the 05- file and would keep the card away from it: a switch
	// to networkd removes it in the same write and puts it back if the change is undone. A file that is not the host's stays.
	var companion []byte
	if next != nil {
		if cur, st := o.readNoFollowIn(spanNetDir, companionName, maxNetworkFile); st == fileOK && bytes.HasPrefix(cur, []byte(companionHeader)) {
			companion = cur
		}
	}
	putAll := func(b []byte) error {
		if companion != nil {
			if err := o.removeIn(spanNetDir, companionName); err != nil {
				return err
			}
			if err := put(b); err != nil {
				return errors.Join(err, o.writeIn(spanNetDir, companionName, companion, 0o644))
			}
			return nil
		}
		return put(b)
	}
	undoAll := func() error {
		err := put(prev)
		if companion != nil {
			err = errors.Join(err, o.writeIn(spanNetDir, companionName, companion, 0o644))
		}
		return err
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
	return o.guardedSpanWrite(ctx, spanWrite{
		Ref:   o.netFacts().mgmtReference(cur, want),
		Tool:  "systemd-networkd",
		Put:   func() error { return putAll(next) },
		Apply: apply,
		Undo:  func(ctx context.Context) error { return errors.Join(undoAll(), apply(ctx)) }, // the file as it was, byte for byte, in whatever format
	})
}

// spanChange sets the card for the owner in view. need is what needOf found (it tells an NetworkManager change that only needs the
// profile up, or only the companion file, from a full one).
func (o *Ops) spanChange(ctx context.Context, kind, card, mac string, prev spanFile, need spanNeed, own *netOwn) *spanFailure {
	switch kind {
	case api.NetSpanOwnerNM:
		w := spanWrite{Ref: o.netFacts().mgmtReference(card), Tool: "NetworkManager"}
		switch need.Need {
		case "inactive": // another profile holds the card: take the host's up; nothing to undo (the profile was there before)
			w.Apply = func(ctx context.Context) error { return o.upNM(ctx, card) }
		case "companion":
			w.Apply = func(ctx context.Context) error { return o.applyCompanion(ctx, mac) }
			w.Undo = o.removeCompanion
		default:
			w.Apply = func(ctx context.Context) error { return o.applyNM(ctx, card, mac) }
			w.Undo = func(ctx context.Context) error { return o.removeNM(ctx, mac) }
		}
		return o.guardedSpanWrite(ctx, w)
	case api.NetSpanOwnerIfupdown:
		if need.Need == needTakeover {
			return o.takeOver(ctx, card, mac, need.Ifup.Edits, own)
		}
		fallthrough // the stanzas are commented out already: only the rule is missing
	case api.NetSpanOwnerNone:
		return o.guardedSpanWrite(ctx, spanWrite{
			Ref: o.netFacts().mgmtReference(card), Tool: "udev",
			Apply:  func(ctx context.Context) error { return o.applyUdev(ctx, []string{mac}) },
			Verify: func(ctx context.Context) error { return o.waitEffect(ctx, card) },
			Undo:   o.removeUdev,
		})
	}
	return o.changeSpan(ctx, prev.Raw, o.spanTextFor(card), prev.Card, card)
}

// spanTextFor is the text of the host's networkd file for card: format 1, matched by the card's burned-in address when it has one
// that no other card of the box shares, else by its current address under the same rule (cardByMAC resolves it back to card), so
// a renamed or moved card keeps the setting. Format 0 (by name) when neither resolves back to the card, and on a box whose host
// may roll back to a release that reads only format 0 (versions.json previous at or below spanFormat0Last, or unreadable as a
// version): that release would call a format-1 file edited.
func (o *Ops) spanTextFor(card string) []byte {
	if !o.rollbackReadsFormat1() {
		return renderSpanNetwork(card)
	}
	if o.d.LinkKinds != nil {
		if links, err := o.d.LinkKinds(); err == nil {
			for _, l := range links {
				if l.Name == card && l.Kind == "" && l.Type == 1 && validMAC(l.PermMAC) && o.cardByMAC(l.PermMAC, true) == card {
					return renderSpanNetworkMAC(spanKeyPerm, l.PermMAC, card)
				}
			}
		}
	}
	if ifaces, err := o.d.Interfaces(); err == nil {
		for _, h := range ifaces {
			if h.Name == card && !h.Loopback && validMAC(h.MAC) && o.cardByMAC(h.MAC, false) == card {
				return renderSpanNetworkMAC(spanKeyMAC, h.MAC, card)
			}
		}
	}
	return renderSpanNetwork(card)
}

// rollbackReadsFormat1 says whether the host release this box would roll back to reads a format-1 file: no earlier release is
// kept (a fresh install, or an install.sh update, which has no automatic way back), or the kept one is newer than spanFormat0Last.
// A versions.json that cannot be read says nothing about the way back: format 0, the text every release reads.
func (o *Ops) rollbackReadsFormat1() bool {
	v, st := o.loadSUVersions()
	if st == jUnreadable {
		if _, err := os.Lstat(suDir(o.cfg.StateDir)); errors.Is(err, os.ErrNotExist) {
			st = jAbsent // the host never kept a package: nothing to roll back to
		}
	}
	switch {
	case st == jAbsent:
		return true
	case st != jOK:
		return false
	case v.Previous == nil:
		return true
	}
	c, err := release.CompareVersions(v.Previous.Version, spanFormat0Last)
	return err == nil && c > 0
}

// waitEffect waits up to NetWait for the card to show the udev rule's effect (UP, IPv6 off, no address).
func (o *Ops) waitEffect(ctx context.Context, card string) error {
	n := max(int(o.d.NetWait/max(o.d.NetPoll, time.Millisecond)), 1)
	for i := 0; ; i++ {
		if err := o.checkUdevEffect(card); err == nil {
			return nil
		}
		if i >= n || !o.d.Sleep(ctx, o.d.NetPoll) {
			return errRuleIneffective
		}
	}
}

// removeKind takes one owner's files for the card away: systemd-networkd's file (through the guard), NetworkManager's profile
// and companion file, the udev rule, or (ifupdown) the marker on the stanzas, put back with ifup. It leaves what is not the host's.
func (o *Ops) removeKind(ctx context.Context, kind, mac string, sf spanFile, own *netOwn) *spanFailure {
	switch kind {
	case api.NetSpanOwnerIfupdown:
		// The stanzas go back (ifup runs), then the rule goes; the rule acts only when the card appears, so the order is free.
		if err := o.restoreTaken(ctx, own, func(it takenItem) bool { return mac == "" || it.MAC == mac }); err != nil {
			return &spanFailure{Why: "the box could not put the card's network settings back: " + err.Error()}
		}
		if mac == "" { // every card: what the marker still shows goes back too, whatever the records say
			if err := o.restoreByMarker(ctx); err != nil {
				return &spanFailure{Why: "the box could not put the card's network settings back: " + err.Error()}
			}
		}
		if err := o.removeUdev(ctx); err != nil {
			return &spanFailure{Why: "the udev rule could not be removed: " + err.Error()}
		}
	case api.NetSpanOwnerNM:
		if err := o.removeNM(ctx, mac); err != nil {
			return &spanFailure{Why: "NetworkManager did not let go of the profile: " + err.Error()}
		}
	case api.NetSpanOwnerNone:
		if err := o.removeUdev(ctx); err != nil {
			return &spanFailure{Why: "the udev rule could not be removed: " + err.Error()}
		}
	default:
		if sf.Raw != nil && sf.Card != "" {
			return o.changeSpan(ctx, sf.Raw, nil, sf.Card, "")
		}
	}
	return nil
}

// removeStale removes what an earlier choice left: the files of another owner, or of another card of the same owner.
func (o *Ops) removeStale(ctx context.Context, own *netOwn, kind, mac string, prev spanFile) *spanFailure {
	if kind != api.NetSpanOwnerNetworkd {
		if f := o.removeKind(ctx, api.NetSpanOwnerNetworkd, "", prev, own); f != nil {
			return f
		}
	}
	if ow := own.Owner; ow != nil && ow.Kind != "" && ow.Kind != api.NetSpanOwnerNetworkd && (ow.Kind != kind || ow.MAC != mac) {
		if f := o.removeKind(ctx, ow.Kind, ow.MAC, prev, own); f != nil {
			return f
		}
	}
	return o.removePrevOwner(ctx, own, kind, mac, prev)
}

// removePrevOwner removes the files of the owner a switch left and cleanPrev has not removed yet, so a person who changes or
// clears the SPAN card between the switch and the cleanup leaves nothing of the earlier owner behind.
func (o *Ops) removePrevOwner(ctx context.Context, own *netOwn, kind, mac string, prev spanFile) *spanFailure {
	ow := own.Owner
	if ow == nil || ow.Prev == "" || ow.Prev == api.NetSpanOwnerNetworkd {
		return nil
	}
	if ow.Prev == kind && ow.MAC == mac {
		return nil // the card is going to that owner: its files are the new ones
	}
	return o.removeKind(ctx, ow.Prev, ow.MAC, prev, own)
}

// removeSpanAll is net.span with no card: every file of the host for the card goes.
func (o *Ops) removeSpanAll(ctx context.Context, own *netOwn, prev spanFile, _ string) *spanFailure {
	if f := o.removeKind(ctx, api.NetSpanOwnerNetworkd, "", prev, own); f != nil {
		return f
	}
	if f := o.removeKind(ctx, api.NetSpanOwnerIfupdown, "", prev, own); f != nil { // whoever the owner is: the records or the marker may be left
		return f
	}
	if ow := own.Owner; ow != nil && ow.Kind != "" && ow.Kind != api.NetSpanOwnerNetworkd && ow.Kind != api.NetSpanOwnerIfupdown {
		if f := o.removeKind(ctx, ow.Kind, ow.MAC, prev, own); f != nil {
			return f
		}
	}
	return o.removePrevOwner(ctx, own, "", "", prev)
}

const (
	spanBackupDir   = "backups/net"
	spanBackupFiles = 20
	spanBackupBytes = 5 << 20
	spanReadTimeout = 20 * time.Second
)

// backupSpanFile keeps a copy of an edited SPAN file before the host replaces it (<state>/backups/net/<sha256>.span, 20 files and
// 5 MiB at most; the oldest go first).
func (o *Ops) backupSpanFile(b []byte) error {
	sum := sha256.Sum256(b)
	dir := o.stateFile(spanBackupDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFileIn(dir, hex.EncodeToString(sum[:])+".span", b); err != nil {
		return err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type kept struct {
		name string
		at   time.Time
		size int64
	}
	var all []kept
	var total int64
	for _, e := range ents {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && strings.HasSuffix(e.Name(), ".span") {
			all = append(all, kept{e.Name(), info.ModTime(), info.Size()})
			total += info.Size()
		}
	}
	slices.SortFunc(all, func(a, b kept) int { return a.at.Compare(b.at) })
	for len(all) > 1 && (len(all) > spanBackupFiles || total > spanBackupBytes) {
		_ = os.Remove(filepath.Join(dir, all[0].name))
		total -= all[0].size
		all = all[1:]
	}
	return nil
}

// writeFileIn writes name (0600) in the directory dir through a root on it: no link is followed.
func writeFileIn(dir, name string, b []byte) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicIn(r, name, b, 0o600)
}

// cardExists reports whether the system lists a non-loopback interface of that name now.
func (o *Ops) cardExists(name string) bool {
	ifaces, err := o.d.Interfaces()
	return err == nil && slices.ContainsFunc(ifaces, func(h HostIface) bool { return h.Name == name && !h.Loopback })
}
