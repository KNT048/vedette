package ops

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The netplan side of the network commands. The host owns exactly one netplan file,
// 90-vedette.yaml, and renders it from the typed structs below with yaml.v3: no string is ever
// pasted into YAML, and every value is validated first. This file only renders and reads back
// what the host itself rendered; writing and applying belong to net.apply (slice 3-4).
//
// The host never parses a netplan file it did not write: parseNetplan accepts a file only when
// rendering what it understood gives back the very same bytes.

const (
	netplanName   = "90-vedette.yaml"
	netplanHeader = "# Written by vedette-host. Do not edit: the host rewrites this file.\n"
	maxNetplan    = 64 << 10

	maxDNS    = 3 // spec 6.5: mgmt.dns holds at most three
	maxSearch = 6
)

var (
	// ifaceNameRE narrows the kernel's interface-name rule (1 to 15 bytes, no '/', ':' or space, not
	// "." or "..") to a safe alphabet with an alphanumeric first character: a name can never look
	// like an option, a YAML indicator or a path.
	ifaceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$`)
	// dnsNameRE is the repository name regex (host-api section 6.5, security rules).
	dnsNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

// validIfaceName reports whether s is an interface name the host will put in a file or an argv.
func validIfaceName(s string) bool { return ifaceNameRE.MatchString(s) }

// NetplanMgmt is the management card: DHCP or a static IPv4 address.
type NetplanMgmt struct {
	Iface   string
	Mode    string // api.NetModeDHCP or api.NetModeStatic
	Address netip.Prefix
	Gateway netip.Addr
	DNS     []netip.Addr
	Search  []string
}

// NetplanConfig is everything the host writes: the management card and, optionally, the SPAN card.
type NetplanConfig struct {
	Mgmt NetplanMgmt
	SPAN string // "" for none
}

// fieldError says which argument of net.apply is wrong; the command turns it into args details.
type fieldError struct{ Field, Reason string }

func (e *fieldError) Error() string { return "netplan: " + e.Field + ": " + e.Reason }

func bad(field, reason string) error { return &fieldError{Field: field, Reason: reason} }

// ipv4Parts returns the address as a number, for the network and broadcast tests.
func ipv4Num(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// unicast4 is a usable IPv4 host address: not 0.x, not multicast or class E, not loopback or link-local.
func unicast4(a netip.Addr) bool {
	return a.IsValid() && a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224
}

// hostInSubnet reports whether a lies in p and is neither its network nor its broadcast address.
func hostInSubnet(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) {
		return false
	}
	mask := ^uint32(0) << (32 - p.Bits())
	n := ipv4Num(a)
	return n&^mask != 0 && n&^mask != ^mask
}

func (c NetplanConfig) validate() error {
	m := c.Mgmt
	if !validIfaceName(m.Iface) {
		return bad("mgmt.iface", "is not a valid interface name")
	}
	switch m.Mode {
	case api.NetModeDHCP:
		if m.Address.IsValid() || m.Gateway.IsValid() {
			return bad("mgmt.address", "must be empty with dhcp")
		}
	case api.NetModeStatic:
		a := m.Address
		switch {
		case !a.IsValid() || !a.Addr().Is4() || a.Bits() < 8 || a.Bits() > 30:
			return bad("mgmt.address", "must be an IPv4 address with a prefix between 8 and 30")
		case !unicast4(a.Addr()) || !hostInSubnet(a.Masked(), a.Addr()):
			return bad("mgmt.address", "must be a unicast host address, not a network or broadcast address")
		}
		if g := m.Gateway; g.IsValid() {
			switch {
			case !unicast4(g) || !hostInSubnet(a.Masked(), g):
				return bad("mgmt.gateway", "must be a host address inside the subnet of mgmt.address")
			case g == a.Addr():
				return bad("mgmt.gateway", "must not be the address of the box")
			}
		}
	default:
		return bad("mgmt.mode", "must be dhcp or static")
	}
	if len(m.DNS) > maxDNS {
		return bad("mgmt.dns", "holds at most 3 servers")
	}
	for _, d := range m.DNS {
		if !d.IsValid() || d.Zone() != "" || d.Is4In6() || !d.IsGlobalUnicast() {
			return bad("mgmt.dns", "must be unicast addresses that are not loopback or link-local")
		}
	}
	if len(m.Search) > maxSearch {
		return bad("mgmt.search", "holds at most 6 domains")
	}
	for _, s := range m.Search {
		if !dnsNameRE.MatchString(s) {
			return bad("mgmt.search", "must be names made of letters, digits, '.', '_' and '-'")
		}
	}
	if c.SPAN != "" {
		if !validIfaceName(c.SPAN) {
			return bad("span.iface", "is not a valid interface name")
		}
		if c.SPAN == m.Iface {
			return bad("span.iface", "must differ from mgmt.iface")
		}
	}
	return nil
}

// The typed shape of the file. Field order is the output order.
type netplanDoc struct {
	Network netplanNetwork `yaml:"network"`
}

type netplanNetwork struct {
	Version   int                   `yaml:"version"`
	Renderer  string                `yaml:"renderer"`
	Ethernets map[string]netplanEth `yaml:"ethernets"`
}

type netplanEth struct {
	DHCP4       bool           `yaml:"dhcp4"`
	DHCP6       *bool          `yaml:"dhcp6,omitempty"`
	AcceptRA    *bool          `yaml:"accept-ra,omitempty"`
	LinkLocal   *[]string      `yaml:"link-local,omitempty"` // a non-nil pointer to an empty list renders "[]": no link-local address
	Addresses   []string       `yaml:"addresses,omitempty"`
	Routes      []netplanRoute `yaml:"routes,omitempty"`
	Nameservers *netplanNS     `yaml:"nameservers,omitempty"`
	Optional    bool           `yaml:"optional,omitempty"` // the SPAN card: boot does not wait for it
}

type netplanRoute struct {
	To  string `yaml:"to"`
	Via string `yaml:"via"`
}

type netplanNS struct {
	Addresses []string `yaml:"addresses,omitempty"`
	Search    []string `yaml:"search,omitempty"`
}

// renderNetplan validates c and returns the text of 90-vedette.yaml. The management card takes
// its address (or DHCP), default route and name servers. The SPAN card is brought up with no
// address of any kind (no DHCP, no router advertisements, no link-local) and is optional at boot;
// promiscuous mode is not a netplan key: the sensor sets it on its own socket.
func renderNetplan(c NetplanConfig) ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	m := c.Mgmt
	mg := netplanEth{}
	if m.Mode == api.NetModeDHCP {
		mg.DHCP4 = true
	} else {
		mg.Addresses = []string{m.Address.String()}
		if m.Gateway.IsValid() {
			mg.Routes = []netplanRoute{{To: "default", Via: m.Gateway.String()}}
		}
	}
	if len(m.DNS) > 0 || len(m.Search) > 0 {
		ns := &netplanNS{Search: slices.Clone(m.Search)}
		for _, d := range m.DNS {
			ns.Addresses = append(ns.Addresses, d.String())
		}
		mg.Nameservers = ns
	}
	doc := netplanDoc{Network: netplanNetwork{Version: 2, Renderer: "networkd", Ethernets: map[string]netplanEth{m.Iface: mg}}}
	if c.SPAN != "" {
		off, none := false, []string{}
		doc.Network.Ethernets[c.SPAN] = netplanEth{DHCP6: &off, AcceptRA: &off, LinkLocal: &none, Optional: true}
	}
	var buf bytes.Buffer
	buf.WriteString(netplanHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("ops: render netplan: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("ops: render netplan: %w", err)
	}
	return buf.Bytes(), nil
}

var errNotOurs = errors.New("netplan: not a file the host rendered")

// parseNetplan reads back a file the host wrote. It decodes strictly into the typed shape,
// rebuilds the configuration, validates it and renders it again: anything but the exact bytes the
// host would have written is refused, so a hand-edited or foreign file never yields a configuration.
func parseNetplan(data []byte) (NetplanConfig, error) {
	if len(data) > maxNetplan {
		return NetplanConfig{}, errNotOurs
	}
	var doc netplanDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return NetplanConfig{}, errNotOurs
	}
	var cfg NetplanConfig
	haveMgmt := false
	for name, e := range doc.Network.Ethernets {
		if e.Optional {
			if cfg.SPAN != "" {
				return NetplanConfig{}, errNotOurs
			}
			cfg.SPAN = name
			continue
		}
		if haveMgmt {
			return NetplanConfig{}, errNotOurs
		}
		haveMgmt = true
		m, err := mgmtFromEth(name, e)
		if err != nil {
			return NetplanConfig{}, err
		}
		cfg.Mgmt = m
	}
	if !haveMgmt {
		return NetplanConfig{}, errNotOurs
	}
	again, err := renderNetplan(cfg)
	if err != nil || !bytes.Equal(again, data) {
		return NetplanConfig{}, errNotOurs
	}
	return cfg, nil
}

func mgmtFromEth(name string, e netplanEth) (NetplanMgmt, error) {
	m := NetplanMgmt{Iface: name, Mode: api.NetModeDHCP}
	if !e.DHCP4 {
		m.Mode = api.NetModeStatic
		if len(e.Addresses) != 1 {
			return m, errNotOurs
		}
		p, err := netip.ParsePrefix(e.Addresses[0])
		if err != nil {
			return m, errNotOurs
		}
		m.Address = p
		switch len(e.Routes) {
		case 0:
		case 1:
			g, err := netip.ParseAddr(e.Routes[0].Via)
			if err != nil || e.Routes[0].To != "default" {
				return m, errNotOurs
			}
			m.Gateway = g
		default:
			return m, errNotOurs
		}
	}
	if e.Nameservers != nil {
		for _, s := range e.Nameservers.Addresses {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return m, errNotOurs
			}
			m.DNS = append(m.DNS, a)
		}
		m.Search = e.Nameservers.Search
	}
	return m, nil
}

// netplanDirs are the directories netplan reads (spec 6.5). The host writes only the first two,
// and only the file 90-vedette.yaml in them.
var netplanDirs = []string{"etc/netplan", "run/netplan", "lib/netplan"}

// CheckBackend is the backend half of the Check of net.apply and net.restore: 412 net_backend_unsupported unless the box's
// management state is own_file (netManagement): the leave marker, netplan missing, any netplan file other than the host's own,
// another network tool (ifupdown, NetworkManager) that configures the box's cards, or a box the host never took over (no own
// 90-vedette.yaml, no installer marker) each refuse. The host never reads the other netplan files here; it only lists the
// directories. Its own file must be a regular file: a symlink at that name is refused too. It only reads.
func (o *Ops) CheckBackend() *server.Refusal {
	if u, msg := o.netBackend(); u != nil {
		return refuse412("net_backend_unsupported", msg)
	}
	return nil
}

// leaveMarker is the file an administrator puts on a test machine whose network the host must never change (a machine reached over
// SSH whose connection nobody may cut). The host and the installer never write or remove it.
const leaveMarker = "etc/vedette-leave-network"

// leaveMarked says whether the leave marker is there. Anything at the name counts, a link or a folder too: the marker only ever
// takes rights away.
func (o *Ops) leaveMarked() bool {
	_, err := os.Lstat(o.path(leaveMarker))
	return err == nil
}

// netBackend is what CheckBackend decides, for GET /v1/state/net too: nil when the host may change the network (the management
// state own_file), otherwise why not and the sentence of the refusal. The leave marker comes first; then netplan must accept the
// host (netplanBackend), no other tool may configure a card (a netplan file of the host's next to an ifupdown stanza or
// NetworkManager gives the card two configurations: two addresses, two default routes), and the host must have taken the network
// over (handedOver): on a box with empty netplan folders the card is set by something the host does not write for (a file in
// /etc/systemd/network, cloud-init, the boot command line), and a 90-vedette.yaml next to it would configure the card twice. It
// only reads.
func (o *Ops) netBackend() (*api.NetUnmanaged, string) {
	if o.leaveMarked() {
		return &api.NetUnmanaged{Reason: api.NetUnmanagedLeft, Files: []string{}},
			"This machine carries /" + leaveMarker + " (a test machine): Vedette does not change its management card, its DNS servers or its network file."
	}
	if u, msg := o.netplanBackend(); u != nil {
		return u, msg
	}
	if u, msg := o.otherNetTool(); u != nil {
		return u, msg
	}
	if !o.handedOver() {
		return &api.NetUnmanaged{Reason: api.NetUnmanagedNoNetplan, Files: []string{}},
			"netplan holds no network file on this machine, so something else sets its network. The host changes the management address only where its own netplan file sets it."
	}
	return nil, ""
}

// nmEnabledLink is the link systemctl enable leaves for NetworkManager (Ubuntu and Debian install the unit WantedBy=multi-user.target).
const nmEnabledLink = "etc/systemd/system/multi-user.target.wants/NetworkManager.service"

// otherNetTool says whether a tool other than netplan configures the box's cards, read from files only (no command runs):
//   - ifupdown, when it is installed (/usr/sbin/ifup; a stanza without it configures nothing) and its files list a card of the box
//     other than loopback. The scan is netscan.go's, fail-closed: ifupdown2, a mapping, an include it cannot follow or a file it cannot
//     read count as "listed". The stanzas the host took over for the SPAN card are commented out with its marker and do not count.
//   - NetworkManager, when it runs or is enabled on a box that was never handed over: it takes any card no file of its own leaves
//     unmanaged, and on a box without netplan files nothing tells it to leave the management card to networkd. The installer refuses the
//     hand-over for the same reason. On a box handed over (handedOver) the host's netplan file renders the card for networkd and
//     netplan tells NetworkManager to leave it alone, so NetworkManager installed later (Cockpit pulls it in) does not stop the host:
//     there the SPAN card and Restore go through net.apply's netplan and must keep working.
func (o *Ops) otherNetTool() (*api.NetUnmanaged, string) {
	because := func(reason string) *api.NetUnmanaged { return &api.NetUnmanaged{Reason: reason, Files: []string{}} }
	if card, listed := o.ifupdownListsCard(nil); listed {
		if card == "" {
			return because(api.NetUnmanagedIfupdown), "ifupdown is installed and the host cannot list the network cards to rule out that it configures them."
		}
		return because(api.NetUnmanagedIfupdown), "ifupdown configures the network card " + card + " (/etc/network/interfaces). The host changes the management address only where netplan alone sets the network."
	}
	if o.handedOver() {
		return nil, ""
	}
	if _, err := os.Lstat(o.path(nmEnabledLink)); err == nil || o.processRuns("NetworkManager") {
		return because(api.NetUnmanagedNetworkManager), "NetworkManager runs on this machine. The host changes the management address only where netplan alone sets the network."
	}
	return nil, ""
}

// ifupInstalled says whether ifupdown's ifup is on the box (merged /usr on every supported system; /sbin too, to be safe).
func (o *Ops) ifupInstalled() bool {
	for _, p := range []string{"usr/sbin/ifup", "sbin/ifup"} {
		if _, err := os.Lstat(o.path(p)); err == nil {
			return true
		}
	}
	return false
}

// netplanBackend is the netplan half of netBackend: nil when netplan accepts the host, otherwise why not (the reason and the netplan
// files that are in the way) and the sentence. The first problem found gives the reason and the sentence; the directories are still
// listed to name every foreign file. It only lists directories.
func (o *Ops) netplanBackend() (*api.NetUnmanaged, string) {
	because := func(reason string) *api.NetUnmanaged { return &api.NetUnmanaged{Reason: reason, Files: []string{}} }
	if st, err := os.Stat(o.path("usr/sbin/netplan")); err != nil || !st.Mode().IsRegular() {
		return because(api.NetUnmanagedNoNetplan), "netplan is not installed on this machine, so the host cannot manage its network."
	}
	var first *api.NetUnmanaged
	msg := ""
	problem := func(reason, m string) {
		if first == nil {
			first, msg = because(reason), m
		}
	}
	for _, dir := range netplanDirs {
		p := o.path(dir)
		st, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !st.IsDir() { // Lstat: a symlink is not a directory here
			problem(api.NetUnmanagedUnreadable, "The netplan directory /"+dir+" cannot be read as a plain directory.")
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			problem(api.NetUnmanagedUnreadable, "The netplan directory /"+dir+" cannot be read.")
			continue
		}
		for _, e := range entries {
			n := e.Name()
			if !strings.HasSuffix(n, ".yaml") {
				continue
			}
			if n != netplanName || dir == "lib/netplan" {
				problem(api.NetUnmanagedForeignNetplan, "Another netplan file exists in /"+dir+". The host needs netplan to itself.")
				if first.Reason == api.NetUnmanagedForeignNetplan && len(first.Files) < api.MaxNetUnmanagedFiles {
					first.Files = append(first.Files, "/"+dir+"/"+printableName(n))
				}
				continue
			}
			if !e.Type().IsRegular() {
				problem(api.NetUnmanagedUnreadable, "The host's netplan file in /"+dir+" is not a plain file.")
			}
		}
	}
	return first, msg
}

// netplanHandoverMarker is what install.sh --network-handover leaves in the installer's state directory.
const netplanHandoverMarker = "var/lib/vedette-install/netplan-handover"

// spanByNetplan says whether the SPAN card belongs to net.apply (the netplan the host writes) instead of net.span: netplan accepts
// the host (netplanBackend is nil) AND it has taken the network over, which is its own 90-vedette.yaml as a regular file or the
// installer's hand-over marker. A box with netplan installed and empty netplan directories (a Debian with ifupdown, which the
// package's dependency gives /usr/sbin/netplan) was never handed over: the host sets its SPAN card through the card's owner. Another
// tool on the box (otherNetTool) does not move the SPAN card between the two paths; it only stops net.apply.
func (o *Ops) spanByNetplan() bool {
	if u, _ := o.netplanBackend(); u != nil {
		return false
	}
	return o.handedOver()
}

// handedOver says whether the host has taken the network over: its own 90-vedette.yaml as a regular file or the installer's
// hand-over marker. It does not ask whether netplan accepts the host (netplanBackend).
func (o *Ops) handedOver() bool {
	for _, p := range []string{netplanDirs[0] + "/" + netplanName, netplanHandoverMarker} {
		if st, err := os.Lstat(o.path(p)); err == nil && st.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// printableName is a file name as text a screen can show: invalid UTF-8 and control characters become "?".
func printableName(n string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return '?'
		}
		return r
	}, n)
}
