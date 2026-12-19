package ops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The management card on a box whose card another tool holds (management state "tool"): ifupdown's stanza (Debian's own installer)
// or NetworkManager's profile (a desktop). net.apply changes the card's own settings in that tool through the same confirm window
// as the host's own netplan file:
//
//   - the trial runs the new settings live and changes no file of /etc: ifupdown brings the card down and up again from a trial
//     interfaces file in /run (ifup -i), NetworkManager applies them to the device only (nmcli device modify). A reboot inside the
//     window therefore comes back on the old settings by construction; the trial file in /run marks the window like the netplan
//     overlay does;
//   - the revert (the timer, net.revert, a failed check, the start after a crash) brings the card back from /etc: ifdown -i <trial>
//     and ifup, or nmcli device reapply, which applies the profile as it is on disk;
//   - the confirm writes the change into the tool's files: the stanza's own lines replaced in place (every other byte kept), or
//     nmcli connection modify of the profile. Before the first change of a file the host keeps a copy of it (net/given/<sha>, an
//     item in net-own.json taken with the hashes before and after), and the uninstall puts every such file back as it was, so the
//     box takes its own settings again from the next restart. A file someone changed after the host is left as it is.
//
// Every program runs with fixed argv shapes (validateIfupdown, validateNmcli): card names, a profile's uuid and values that went
// through netip only.

const (
	toolIfupdown = "ifupdown"
	toolNM       = "nm"

	// trialDirRel holds a tool change's trial while it waits for confirmation; /run empties at a reboot.
	trialDirRel   = "run/vedette-net"
	ifupTrialName = "interfaces.trial"
	nmTrialName   = "nm.trial"
	// ifupTrialPath is the trial interfaces file as ifup and ifdown read it (-i): a fixed path, the one argv shape they accept.
	ifupTrialPath = "/" + trialDirRel + "/" + ifupTrialName
	// resolvKeepName is /etc/resolv.conf as it was before an ifupdown trial took the card down, on a box where that file sets the DNS
	// servers: a DHCP client stopped by ifdown (dhcpcd -k) empties it, and nothing else would write it again.
	resolvKeepName = "resolv.conf.before"

	// givenTool marks an item of net-own.json taken that a management change wrote: a file of the person's the uninstall gives back.
	givenTool     = "mgmt"
	givenDir      = "given"
	givenIndex    = "index"
	nmBeforeName  = "nm-before.json"
	maxGivenItems = 32
	maxGivenFile  = 256 << 10
	maxNMSnap     = 64
	nmRunDevices  = "run/NetworkManager/devices"
	nmEtcProfiles = "etc/NetworkManager/system-connections"
)

var (
	uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// resolverHooks are ifupdown's hooks that turn dns-nameservers into the box's resolvers, each with what it needs to do anything:
	// resolvconf's and openresolv's hooks exit unless the resolvconf program is there; the resolved hook ships with ifupdown itself
	// (Debian 13) and exits unless systemd-resolved runs.
	resolverHooks = []resolverHook{
		{Hook: "etc/network/if-up.d/000resolvconf", Programs: resolvconfPrograms},
		{Hook: "etc/network/if-up.d/resolvconf", Programs: resolvconfPrograms},
		{Hook: "etc/network/if-up.d/resolved", Process: "systemd-resolve"}, // /proc/<pid>/comm keeps 15 bytes of systemd-resolved
	}
	resolvconfPrograms = []string{"sbin/resolvconf", "usr/sbin/resolvconf"}
	// nmProfileFields is what the host reads of a profile, in this order; connection.uuid last, so the output never ends in a blank.
	nmProfileFields = "connection.type,ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,ipv4.dns-search,ipv4.routes,connection.autoconnect,connection.uuid"
)

// mgmtTool is the management card as a tool other than the host's netplan file sets it.
type mgmtTool struct {
	Kind     string // toolIfupdown or toolNM
	Card     string
	Cur      NetplanMgmt  // the card's settings in the tool
	File     string       // the file that holds them (ifupdown), absolute
	UUID     string       // NetworkManager's profile
	DNSFixed bool         // ifupdown without a resolver hook: /etc/resolv.conf sets the DNS servers, not the stanza
	Resolver []netip.Addr // with DNSFixed: the servers /etc/resolv.conf gives now
	ifup     ifupMgmt
}

// --- the decision (files, /proc, sysfs and the kernel's lists only) ---------------------------------------------------------------

// mgmtConsented says whether the box agreed that the host manages its own connection (consent version 2).
func (o *Ops) mgmtConsented() bool {
	n, st := o.readNetOwn()
	return st == intentOK && n.Consent != nil && n.Consent.V >= netConsentMgmtV
}

// toolCard is the card the box reaches its network by: the one card of the IPv4 default route (no IPv6 default route on another), a
// physical wired card no bridge, bond, VLAN, virtual machine or container network uses, and a boot command line that gives no
// network. A rule that does not hold is the shape the management view shows.
func (o *Ops) toolCard(ifaces []HostIface) (string, netShapeOf) {
	routes4 := o.defaultRoute4Ifaces()
	switch {
	case len(routes4) == 0 && len(o.defaultRoutes6()) > 0:
		return "", shapeOf(api.NetShapeIPv6Only, "")
	case len(routes4) == 0:
		return "", shapeOf(api.NetShapeWaiting, "")
	case len(routes4) != 1:
		return "", shapeOf(api.NetShapeCardMismatch, "")
	}
	card := ""
	for c := range routes4 {
		card = c
	}
	for _, r := range o.defaultRoutes6() {
		if r.Iface != card {
			return "", shapeOf(api.NetShapeCardMismatch, card)
		}
	}
	if !validIfaceName(card) || !slices.ContainsFunc(ifaces, func(h HostIface) bool { return h.Name == card && !h.Loopback }) {
		return "", shapeOf(api.NetShapeCardMismatch, "")
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	switch {
	case !sys.physical(card) || sys.exists(card, "wireless") || sys.exists(card, "phy80211"):
		return "", shapeOf(api.NetShapeNotWired, card)
	case sys.exists(card, "master") || sys.hasUpper(card) || o.roles().block(sys, card) != "":
		return "", shapeOf(api.NetShapeCardRole, card)
	case o.cmdlineGivesNetwork():
		return "", shapeOf(api.NetShapeCmdline, card)
	}
	return card, netShapeOf{}
}

// toolHolds decides, for a box netShape gave s, whether the tool that holds the management card is one the host changes. ok false
// returns the shape the view shows (s, or the first rule of the tool's own that does not hold). It runs no program: NetworkManager's
// profile is checked by nmProfile, by the callers that may run nmcli.
func (o *Ops) toolHolds(ifaces []HostIface, s netShapeOf) (mgmtTool, netShapeOf, bool) {
	if (s.Reason != api.NetShapeIfupdown && s.Reason != api.NetShapeNetworkManager) || !o.mgmtConsented() {
		return mgmtTool{}, s, false
	}
	card, r := o.toolCard(ifaces)
	if card == "" {
		r.Files = s.Files
		return mgmtTool{}, r, false
	}
	if s.Reason == api.NetShapeIfupdown {
		if o.netplanFilesAny() {
			return mgmtTool{}, s, false // a netplan file could set the card too
		}
		im, why := o.readIfupMgmt(card)
		if why.Reason != "" {
			r := shapeOf(why.Reason, why.Detail, s.Files...)
			if why.Reason == api.NetShapeIfupdown || why.Reason == api.NetShapeCardRole {
				r.Detail = card
			}
			return mgmtTool{}, r, false
		}
		file := ifupdownRoot + im.File
		t := mgmtTool{Kind: toolIfupdown, Card: card, Cur: im.Mgmt, File: file, ifup: im, DNSFixed: !o.ifupResolverHook()}
		if t.DNSFixed {
			t.Resolver = o.resolverAddrs()
			if t.Cur.Mode == api.NetModeStatic {
				t.Cur.DNS = slices.Clone(t.Resolver)
			}
		}
		if !runsMgmt(ifaces, im.Mgmt) && !o.toolTrialRuns(card) {
			return mgmtTool{}, shapeOf(api.NetShapeCardMismatch, card, file), false
		}
		return t, netShapeOf{}, true
	}
	if !o.processRuns("NetworkManager") {
		return mgmtTool{}, s, false // enabled but not running: nothing holds the card now
	}
	if lst, err := o.scanIfupdown(card); err != nil || lst.Listed {
		return mgmtTool{}, s, false // ifupdown lists the card too
	}
	uuid := o.nmDeviceUUID(ifaces, card)
	if uuid == "" {
		return mgmtTool{}, s, false // NetworkManager keeps no profile active on the card that the host can name
	}
	return mgmtTool{Kind: toolNM, Card: card, UUID: uuid}, netShapeOf{}, true
}

// toolTrialRuns says whether a change of card waits for confirmation: the box runs the trial, not the stanza, until it ends.
func (o *Ops) toolTrialRuns(card string) bool {
	p, ps := o.loadPending()
	return ps == pendOK && p.Tool != "" && p.Card == card
}

// netplanFilesAny says whether any netplan folder holds a file (or cannot be read).
func (o *Ops) netplanFilesAny() bool {
	for _, rel := range append([]string{netplanEtcDir}, o.netplanLibDirs()...) {
		if names, plain := o.netplanYAMLs(rel); !plain || len(names) > 0 {
			return true
		}
	}
	return false
}

// resolverHook is an ifupdown hook that applies dns-nameservers, and what must be on the box for it to act: one of Programs (an
// executable file), or the process Process running.
type resolverHook struct {
	Hook     string
	Programs []string
	Process  string
}

// ifupResolverHook says whether a hook turns the stanza's dns-nameservers into the box's resolvers: the hook is there and what it
// tests before it acts is too. A hook that is installed but exits at once (Debian 13's resolved hook without systemd-resolved, a
// resolvconf hook left by a removed package) applies nothing: /etc/resolv.conf then sets the DNS servers.
func (o *Ops) ifupResolverHook() bool {
	return slices.ContainsFunc(resolverHooks, func(h resolverHook) bool {
		if st, err := os.Stat(o.path(h.Hook)); err != nil || !st.Mode().IsRegular() {
			return false
		}
		if h.Process != "" {
			return o.processRuns(h.Process)
		}
		return slices.ContainsFunc(h.Programs, func(p string) bool {
			st, err := os.Stat(o.path(p))
			return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
		})
	})
}

// resolverAddrs are the servers /etc/resolv.conf gives now, as addresses (without a hook it is the file the box's programs read).
func (o *Ops) resolverAddrs() []netip.Addr {
	var out []netip.Addr
	for _, a := range o.readResolvConf("etc/resolv.conf") {
		if a.Is4() && !slices.Contains(out, a) && len(out) < maxDNS {
			out = append(out, a)
		}
	}
	return out
}

// nmDeviceUUID is the uuid of the profile NetworkManager runs on the card, from its own device record in /run
// (/run/NetworkManager/devices/<index>: managed=true and connection-uuid=); "" when it keeps none.
func (o *Ops) nmDeviceUUID(ifaces []HostIface, card string) string {
	i := slices.IndexFunc(ifaces, func(h HostIface) bool { return h.Name == card })
	if i < 0 || ifaces[i].Index <= 0 {
		return ""
	}
	b, st := o.readNoFollowIn(nmRunDevices, strconv.Itoa(ifaces[i].Index), 4<<10)
	if st != fileOK {
		return ""
	}
	managed, uuid := false, ""
	for line := range strings.SplitSeq(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "managed":
			managed = v == "true"
		case "connection-uuid":
			uuid = v
		}
	}
	if !managed || !uuidRE.MatchString(uuid) {
		return ""
	}
	return uuid
}

// --- NetworkManager's profile (nmcli, read-only) ---------------------------------------------------------------------------------

// nmProfileArgv reads the fields of one profile.
func nmProfileArgv(uuid string) []string {
	return []string{"-t", "-g", nmProfileFields, "connection", "show", uuid}
}

// nmProfile reads the card's profile: a wired profile with IPv4 by DHCP (no address of its own) or one static IPv4 address, a
// gateway, DNS servers and search domains, no routes. detail names the setting the host cannot carry; err is a failed nmcli.
func (o *Ops) nmProfile(ctx context.Context, card, uuid string) (NetplanMgmt, string, error) {
	m, detail, _, err := o.nmProfileRead(ctx, card, uuid)
	return m, detail, err
}

// nmProfileRead is nmProfile, and whether the profile connects by itself when the card appears (connection.autoconnect), from the
// same one nmcli call.
func (o *Ops) nmProfileRead(ctx context.Context, card, uuid string) (NetplanMgmt, string, bool, error) {
	rctx, cancel := context.WithTimeout(ctx, netStepTimeout)
	defer cancel()
	lines, err := o.nmOut(rctx, nmProfileArgv(uuid))
	if err != nil {
		return NetplanMgmt{}, "", false, err
	}
	m, detail, err := parseNMProfile(lines, card, uuid)
	return m, detail, err == nil && lines[7] == "yes", err
}

// parseNMProfile reads nmcli's answer to nmProfileArgv.
func parseNMProfile(lines []string, card, uuid string) (NetplanMgmt, string, error) {
	if len(lines) != 9 || lines[8] != uuid {
		return NetplanMgmt{}, "", errors.New("ops: nmcli did not answer with the profile's fields")
	}
	m := NetplanMgmt{Iface: card}
	if lines[0] != "802-3-ethernet" {
		return m, "connection.type", nil
	}
	if lines[6] != "" {
		return m, "ipv4.routes", nil
	}
	list := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ",")
	}
	switch lines[1] {
	case "auto":
		if lines[2] != "" || lines[3] != "" {
			return m, "ipv4.addresses", nil
		}
		m.Mode = api.NetModeDHCP
	case "manual":
		as := list(lines[2])
		if len(as) != 1 {
			return m, "ipv4.addresses", nil
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(as[0]))
		if err != nil || !p.Addr().Is4() {
			return m, "ipv4.addresses", nil
		}
		m.Mode, m.Address = api.NetModeStatic, p
		if lines[3] != "" {
			g, err := netip.ParseAddr(lines[3])
			if err != nil || !g.Is4() {
				return m, "ipv4.gateway", nil
			}
			m.Gateway = g
		}
	default:
		return m, "ipv4.method", nil
	}
	for _, s := range list(lines[4]) {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return m, "ipv4.dns", nil
		}
		m.DNS = append(m.DNS, a)
	}
	for _, s := range list(lines[5]) {
		m.Search = append(m.Search, strings.TrimSpace(s))
	}
	if err := (NetplanConfig{Mgmt: m}).validate(); err != nil {
		var fe *fieldError
		if errors.As(err, &fe) {
			if k, ok := map[string]string{"mgmt.gateway": "ipv4.gateway", "mgmt.dns": "ipv4.dns", "mgmt.search": "ipv4.dns-search"}[fe.Field]; ok {
				return m, k, nil
			}
		}
		return m, "ipv4.addresses", nil
	}
	if m.Mode == api.NetModeDHCP {
		m.DNS = nil // with DHCP the servers come from the lease; the profile's extra ones stay in the profile
	}
	return m, "", nil
}

// nmSettings is the argv tail that sets m on a device or a profile: every value from netip or the name rule, "" to clear.
func nmSettings(m NetplanMgmt) []string {
	if m.Mode == api.NetModeDHCP {
		return []string{"ipv4.method", "auto", "ipv4.addresses", "", "ipv4.gateway", "", "ipv4.dns", "", "ipv4.dns-search", strings.Join(m.Search, ",")}
	}
	gw := ""
	if m.Gateway.IsValid() {
		gw = m.Gateway.String()
	}
	return []string{"ipv4.method", "manual", "ipv4.addresses", m.Address.String(), "ipv4.gateway", gw,
		"ipv4.dns", strings.Join(addrStrings(m.DNS), ","), "ipv4.dns-search", strings.Join(m.Search, ",")}
}

// validNmcliMgmt accepts the four argv shapes of a management change on NetworkManager: the profile read (nmProfileArgv), the
// trial (device modify <card> + nmSettings), the revert (device reapply <card>) and the confirm (connection modify <uuid> +
// nmSettings). Each value must read back as itself through netip or the name rules, so no option, verb or other setting fits.
func validNmcliMgmt(args []string) bool {
	switch {
	case len(args) == 6 && slices.Equal(args[:5], []string{"-t", "-g", nmProfileFields, "connection", "show"}):
		return uuidRE.MatchString(args[5])
	case len(args) == 3 && args[0] == "device" && args[1] == "reapply":
		return validIfaceName(args[2])
	case len(args) == 13 && args[0] == "device" && args[1] == "modify":
		return validIfaceName(args[2]) && validNMSettings(args[3:])
	case len(args) == 13 && args[0] == "connection" && args[1] == "modify":
		return uuidRE.MatchString(args[2]) && validNMSettings(args[3:])
	}
	return false
}

// validNMSettings is the tail nmSettings renders, value by value.
func validNMSettings(a []string) bool {
	if len(a) != 10 || a[0] != "ipv4.method" || a[2] != "ipv4.addresses" || a[4] != "ipv4.gateway" || a[6] != "ipv4.dns" || a[8] != "ipv4.dns-search" {
		return false
	}
	for _, s := range splitList(a[9]) {
		if !dnsNameRE.MatchString(s) {
			return false
		}
	}
	if len(splitList(a[9])) > maxSearch {
		return false
	}
	switch a[1] {
	case "auto":
		return a[3] == "" && a[5] == "" && a[7] == ""
	case "manual":
		p, err := netip.ParsePrefix(a[3])
		if err != nil || p.String() != a[3] || !p.Addr().Is4() {
			return false
		}
		if a[5] != "" {
			g, err := netip.ParseAddr(a[5])
			if err != nil || g.String() != a[5] || !g.Is4() {
				return false
			}
		}
		dns := splitList(a[7])
		if len(dns) > maxDNS {
			return false
		}
		for _, d := range dns {
			x, err := netip.ParseAddr(d)
			if err != nil || x.String() != d || x.Zone() != "" {
				return false
			}
		}
		return true
	}
	return false
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// --- the change: check, trial, revert, confirm -------------------------------------------------------------------------------------

// toolNow is the management card's tool for a change: nil when the box's state is not "tool" (the netplan path decides then), a
// refusal when the tool's settings cannot be carried (NetworkManager's profile is read here, with nmcli).
func (o *Ops) toolNow(ctx context.Context, ifaces []HostIface) (*mgmtTool, *server.Refusal) {
	if o.leaveMarked() {
		return nil, nil
	}
	u, _ := o.netBackend()
	if u == nil {
		return nil, nil
	}
	t, _, ok := o.toolHolds(ifaces, o.netShape(ifaces))
	if !ok {
		return nil, nil
	}
	if t.Kind == toolNM {
		cur, detail, err := o.nmProfile(ctx, t.Card, t.UUID)
		switch {
		case err != nil:
			o.log.WarnContext(ctx, "NetworkManager's profile of the management card could not be read", "error", err.Error())
			return nil, refuse412(api.CodeNetBackendUnsupported, "NetworkManager did not answer, so the management card was not changed. Try again in a moment.")
		case detail != "":
			return nil, refuse412(api.CodeNetBackendUnsupported, "NetworkManager's profile of "+t.Card+" sets "+detail+", which Vedette does not carry. Change the address with the box's own tools.")
		}
		t.Cur = cur
	}
	return &t, nil
}

// sameSettings says whether a change leaves the card's settings as they are (card, mode, address, gateway, DNS).
func sameSettings(a, b NetplanMgmt) bool {
	return sameMgmt(a, b) && slices.Equal(a.DNS, b.DNS)
}

// pendMgmt is a card's settings in the note of a tool change: the old ones (what the revert's check expects) and the new ones (what
// the confirm writes).
type pendMgmt struct {
	Mode    string   `json:"mode"`
	Address string   `json:"address,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	Search  []string `json:"search,omitempty"`
}

func pendOf(m NetplanMgmt) *pendMgmt {
	p := &pendMgmt{Mode: m.Mode, DNS: addrStrings(m.DNS), Search: slices.Clone(m.Search)}
	if m.Address.IsValid() {
		p.Address = m.Address.String()
	}
	if m.Gateway.IsValid() {
		p.Gateway = m.Gateway.String()
	}
	if len(p.DNS) == 0 {
		p.DNS = nil
	}
	return p
}

// mgmt reads the settings back for card; false when a value is not one the host renders.
func (p *pendMgmt) mgmt(card string) (NetplanMgmt, bool) {
	if p == nil {
		return NetplanMgmt{}, false
	}
	m := NetplanMgmt{Iface: card, Mode: p.Mode, Search: slices.Clone(p.Search)}
	if p.Address != "" {
		a, err := netip.ParsePrefix(p.Address)
		if err != nil {
			return m, false
		}
		m.Address = a
	}
	if p.Gateway != "" {
		g, err := netip.ParseAddr(p.Gateway)
		if err != nil {
			return m, false
		}
		m.Gateway = g
	}
	for _, s := range p.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return m, false
		}
		m.DNS = append(m.DNS, a)
	}
	return m, NetplanConfig{Mgmt: m}.validate() == nil
}

// validTool is the part of netPending.valid for a tool change.
func (p netPending) validTool() bool {
	switch p.Tool {
	case "":
		return p.Card == "" && p.UUID == "" && p.Old == nil && p.New == nil
	case toolIfupdown:
		_, okOld := p.Old.mgmt(p.Card)
		_, okNew := p.New.mgmt(p.Card)
		return validIfaceName(p.Card) && p.UUID == "" && okOld && okNew && shaRE.MatchString(p.OldSHA)
	case toolNM:
		_, okOld := p.Old.mgmt(p.Card)
		_, okNew := p.New.mgmt(p.Card)
		return validIfaceName(p.Card) && uuidRE.MatchString(p.UUID) && okOld && okNew
	}
	return false
}

// trialLoc is where a change keeps what waits for confirmation: the netplan overlay of the host's own file, or a tool's trial.
func trialLoc(p netPending) (dir, name string) {
	switch p.Tool {
	case toolIfupdown:
		return trialDirRel, ifupTrialName
	case toolNM:
		return trialDirRel, nmTrialName
	}
	return netplanRunDir, overlayName(p)
}

// toolTrialText is the trial of a change to m: the interfaces file ifup reads (ifupdown), or the settings as one line each (the
// record of a NetworkManager trial: nothing reads it but the host).
func (t *mgmtTool) trialText(m NetplanMgmt, dnsHook bool) []byte {
	if t.Kind == toolIfupdown {
		return t.ifup.trialText(renderIfupInet(m, t.ifupDNS(m, dnsHook), t.ifup.indent))
	}
	return []byte("card=" + t.Card + "\nuuid=" + t.UUID + "\n" + strings.Join(nmSettings(m), "\n") + "\n")
}

// ifupDNS is what the stanza writes as dns-nameservers: the new servers where a hook reads them, else the stanza's own (a server
// list that nothing reads is not carried, and none is invented).
func (t *mgmtTool) ifupDNS(m NetplanMgmt, dnsHook bool) []netip.Addr {
	if m.Mode != api.NetModeStatic {
		return nil
	}
	if dnsHook {
		return m.DNS
	}
	return t.ifup.DNS
}

// checkTool is the tool half of the Check of net.apply: on an ifupdown box without a resolver hook a static setting must name the
// servers the box uses now, or none (they stay as they are either way).
func checkTool(t *mgmtTool, want NetplanMgmt) *server.Refusal {
	if t.Kind == toolIfupdown && t.DNSFixed && want.Mode == api.NetModeStatic && len(want.DNS) > 0 && !slices.Equal(want.DNS, t.Resolver) {
		return refuse412(api.CodeDNSNotSettable, "On this box /etc/resolv.conf sets the DNS servers (no resolvconf or systemd-resolved applies the ones in /etc/network/interfaces), so Vedette changes the address and keeps the DNS servers as they are. Leave the DNS servers as shown, or empty.")
	}
	return nil
}

// toolApply is net.apply on a box whose management card a tool holds. Every change of the card's settings goes through the
// confirm window (a DNS change too: the tool applies it by bringing the card's settings up again).
func (o *Ops) toolApply(ctx context.Context, rc *server.RunContext, t *mgmtTool, want NetplanConfig, ntp []string, window time.Duration, startedAt time.Time) (any, error) {
	m := want.Mgmt
	m.Search = slices.Clone(t.Cur.Search) // not part of the request: kept as the tool has them
	if t.Kind == toolIfupdown && t.DNSFixed && m.Mode == api.NetModeStatic {
		m.DNS = slices.Clone(t.Resolver) // the servers stay what /etc/resolv.conf gives
	}
	want.Mgmt, want.SPAN = m, "" // the SPAN card is net.span's on this box
	ntpChanged := !o.ntpUnchanged(ntp)
	if sameSettings(t.Cur, m) {
		if !ntpChanged {
			rc.Log("The box already has this configuration; nothing to change.")
			return api.NetApplyResult{}, nil
		}
		if err := o.applyNTPStep(ctx, rc, ntp); err != nil {
			return nil, err
		}
		return api.NetApplyResult{Changed: true}, nil
	}
	boot := o.bootID()
	if boot == "" {
		return nil, fail(api.CodeBootIDUnreadable, "The host cannot read the boot id, so it cannot tell a restart from a crash; the network was not changed.")
	}
	if m.Mode == api.NetModeStatic && !o.holdsAddress(m.Iface, m.Address.Addr()) {
		rc.Log("Checking that the new address is free (ARP probe).")
		res, err := o.d.Probe.Probe(ctx, m.Iface, m.Address.Addr())
		switch {
		case err != nil:
			o.log.WarnContext(ctx, "the ARP probe failed", "error", err.Error())
			return nil, fail(api.CodeARPProbeFailed, "The host could not check whether the address is free, so the network was not changed.")
		case res.Conflict:
			return nil, refuse412(api.CodeAddressConflict, "Another device on the network already uses "+m.Address.Addr().String()+" ("+res.MAC+").")
		}
	}
	if t.Kind == toolNM {
		if _, err := o.nmSnapshot(false); err != nil {
			o.log.WarnContext(ctx, "NetworkManager's profiles cannot be copied", "error", err.Error())
			return nil, fail(api.CodeNetBackendUnsupported, "Vedette could not keep a copy of NetworkManager's profiles, so the network was not changed.")
		}
	}
	if ntpChanged {
		if err := o.applyNTPStep(ctx, rc, ntp); err != nil {
			return nil, err
		}
	}
	text := t.trialText(m, !t.DNSFixed)
	p := netPending{RunID: rc.RunID, StartedAt: startedAt, RevertAt: o.d.Now().Add(window).UTC(), BootID: boot, NewSHA: shaHex(text),
		Tool: t.Kind, Card: t.Card, UUID: t.UUID, Old: pendOf(t.Cur), New: pendOf(m)}
	if t.Kind == toolIfupdown {
		p.OldSHA = shaHex(t.ifup.Raw)
	}
	g := &overlayGuard{}
	rc.AfterFinish(func(ctx context.Context, st api.Status) { o.afterApply(ctx, g, st) })
	if err := o.savePending(p); err != nil {
		o.log.ErrorContext(ctx, "could not write net/pending.json", "error", err.Error())
		g.undone.Store(true)
		return nil, fail(api.CodeNetplanApplyFailed, ntpNote("The host could not record the pending change, so the network was not changed.", ntpChanged))
	}
	dir, name := trialLoc(p)
	rc.Log("Writing the new configuration to a temporary file (the saved one stays as it is).")
	if _, err := o.prepNetDir(dir, true); err != nil {
		_ = o.deletePending()
		g.undone.Store(true)
		return nil, fail(api.CodeNetplanApplyFailed, ntpNote("The new network configuration could not be written.", ntpChanged))
	}
	if err := o.writeIn(dir, name, text, 0o600); err != nil {
		o.log.ErrorContext(ctx, "could not write the trial", "error", err.Error())
		_ = o.removeIn(dir, name)
		_ = o.deletePending()
		g.undone.Store(true)
		return nil, fail(api.CodeNetplanApplyFailed, ntpNote("The new network configuration could not be written.", ntpChanged))
	}
	revert := func(code, msg string) (any, error) { return o.revertNow(ctx, rc, g, code, ntpNote(msg, ntpChanged)) }
	rc.Log("Applying the new configuration.")
	if err := o.toolTrial(ctx, p, m); err != nil {
		o.log.WarnContext(ctx, "the tool did not apply the new configuration", "error", err.Error())
		return revert(api.CodeNetplanApplyFailed, "The box's network tool could not apply the new configuration; the previous one was restored.")
	}
	rc.Log("Checking the new address and the gateway.")
	if err := o.effectCheck(ctx, rc, want); err != nil {
		return revert(api.CodeConnectivityCheckFail, "The box did not reach its network with the new configuration; the previous one was restored.")
	}
	if err := o.reapplyDecoys(ctx, &want); err != nil {
		return revert(api.CodeNetplanApplyFailed, "The decoy addresses could not be restored; the previous configuration was restored.")
	}
	p.RevertAt = o.d.Now().Add(window).UTC()
	if err := o.savePending(p); err != nil {
		o.log.ErrorContext(ctx, "could not update net/pending.json", "error", err.Error())
		return revert(api.CodeNetplanApplyFailed, "The host could not record the pending change; the previous configuration was restored.")
	}
	rc.OnParked(func() { //nolint:contextcheck // the timer outlives the run: its revert has a context of its own
		g.parked.Store(true)
		o.armNetTimer(p.RunID, p.RevertAt)
	})
	rc.Log("The new configuration is running. Confirm it, or it is reverted.")
	return server.Awaiting{RevertAt: p.RevertAt, Result: api.NetApplyResult{Changed: true, Confirm: true}}, nil
}

// toolTrial runs the new settings live: ifupdown takes the card down from /etc and up from the trial file; NetworkManager applies
// them to the device only.
func (o *Ops) toolTrial(ctx context.Context, p netPending, m NetplanMgmt) error {
	if p.Tool == toolIfupdown {
		o.saveResolvBefore(ctx)
		if err := o.ifdownCard(ctx, p.Card); err != nil {
			o.putResolvBack(ctx)
			return err
		}
		err := o.ifupdownTrialRun(ctx, binIfup, p.Card, "already configured", false)
		o.putResolvBack(ctx)
		return err
	}
	return o.nmBounded(ctx, append([]string{"device", "modify", p.Card}, nmSettings(m)...)...)
}

// ifupdownTrialRun is ifup or ifdown of the card with the trial file (-i); force is ifdown's --force, which runs the trial's down
// steps (flush the card's addresses, delete its default route, stop its DHCP client) even when ifupdown does not hold the card as
// configured: a trial ifup that failed half way records nothing in ifupdown's state but may have left its address and route.
func (o *Ops) ifupdownTrialRun(ctx context.Context, bin, card, fine string, force bool) error {
	parent, bound := ctx, ifupdownTimeout
	if bin == binIfup {
		parent, bound = context.WithoutCancel(ctx), ifupTimeout
	}
	rctx, cancel := context.WithTimeout(parent, bound)
	defer cancel()
	args := []string{"-i", ifupTrialPath, card}
	if force {
		args = append([]string{"--force"}, args...)
	}
	res, code, err := o.exec(rctx, bin, args...)
	if err != nil {
		return fmt.Errorf("ops: %s: %w", bin, err)
	}
	if code == 0 || bytes.Contains(bytes.ToLower(append(slices.Clone(res.Stderr), res.Stdout...)), []byte(fine)) {
		return nil
	}
	return fmt.Errorf("ops: %s -i exited %d", bin, code)
}

// undoTool is the revert of a tool change: the card's settings back from /etc (three tries, Deps.NetRetryGap apart), the trial
// gone, the note dropped, the decoys again, and the old settings checked. When the card cannot be brought back the host reboots
// the box in a minute: /etc holds the old settings.
func (o *Ops) undoTool(ctx context.Context, rc *server.RunContext, p netPending) error {
	dir, name := trialLoc(p)
	_, trial := o.readNoFollowIn(dir, name, maxIfupFile)
	var err error
	for i := range netRevertTries {
		if i > 0 && !sleepCtx(ctx, o.d.NetRetryGap) {
			err = ctx.Err()
			break
		}
		if err = o.toolBack(ctx, p, trial == fileOK); err == nil {
			break
		}
		o.log.WarnContext(ctx, "the card could not be brought back during a revert", "try", i+1, "error", err.Error())
	}
	if err != nil {
		o.rebootAfterFailedRevert(ctx, true)
		return err
	}
	if err := o.removeTrial(p); err != nil {
		o.log.ErrorContext(ctx, "could not remove the trial", "error", err.Error())
	}
	if err := o.deletePending(); err != nil {
		o.log.ErrorContext(ctx, "could not remove net/pending.json", "error", err.Error())
	}
	old, ok := p.Old.mgmt(p.Card)
	if !ok {
		return nil
	}
	hint := NetplanConfig{Mgmt: old}
	if err := o.reapplyDecoys(ctx, &hint); err != nil {
		return err
	}
	return o.effectCheck(ctx, rc, hint)
}

// toolBack brings the card back from /etc: ifupdown takes it down as the trial brought it up (or from /etc when the trial file is
// gone) and up from /etc; NetworkManager applies the profile on disk again.
func (o *Ops) toolBack(ctx context.Context, p netPending, trial bool) error {
	if p.Tool == toolIfupdown {
		err := errors.New("ops: no trial")
		if trial {
			err = o.ifupdownTrialRun(ctx, binIfdown, p.Card, "not configured", true)
		}
		if err != nil {
			err = o.ifdownCard(ctx, p.Card) // no trial, or ifdown could not take the trial down: down as /etc has it
		}
		if err == nil {
			err = o.ifupdownRun(ctx, binIfup, p.Card, "already configured")
		}
		o.putResolvBack(ctx)
		return err
	}
	return o.nmBounded(ctx, "device", "reapply", p.Card)
}

var (
	errToolInvalid = errors.New("ops: the trial is not the one recorded")
	errToolConfirm = errors.New("ops: the change could not be written")
)

// confirmTool keeps a tool change: the stanza or the profile gets the new settings, with a copy of every file the change touches.
// errToolInvalid when the trial or the file is not what the note says (the caller reverts instead), errToolConfirm when the write
// failed and nothing of it stayed.
func (o *Ops) confirmTool(ctx context.Context, p netPending) error {
	dir, name := trialLoc(p)
	text, fs := o.readNoFollowIn(dir, name, maxIfupFile)
	m, ok := p.New.mgmt(p.Card)
	if fs != fileOK || shaHex(text) != p.NewSHA || !ok {
		return errToolInvalid
	}
	defer o.settleNetReads(ctx) // after the unlock below: GET net serves the profile this change wrote
	defer o.forgetOwners()
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	if p.Tool == toolIfupdown {
		im, why := o.readIfupMgmt(p.Card)
		if why.Reason != "" || shaHex(im.Raw) != p.OldSHA {
			return errToolInvalid
		}
		t := mgmtTool{Kind: toolIfupdown, Card: p.Card, ifup: im}
		after := im.withInet(renderIfupInet(m, t.ifupDNS(m, o.ifupResolverHook()), im.indent))
		if err := o.giveFile(p.RunID, p.Card, ifupdownRoot+im.File, im.Raw, after); err != nil {
			o.log.ErrorContext(ctx, "confirm: the stanza could not be written", "error", err.Error())
			return errToolConfirm
		}
		return nil
	}
	o.recordLateNMWrite() // a write an earlier cut-off nmcli asked for: recorded before this change takes its own snapshot
	before, err := o.nmSnapshot(true)
	if err != nil {
		return errToolConfirm
	}
	if err := o.saveNMBefore(p.RunID, p.Card, before); err != nil {
		return errToolConfirm
	}
	if err := o.nmBounded(ctx, append([]string{"connection", "modify", p.UUID}, nmSettings(m)...)...); err != nil {
		// nmcli failed or was cut off by its deadline; NetworkManager may still have written the profile. The files decide: what
		// changed is recorded for the give-back, and a written profile is a confirmed change (a revert would only apply it again).
		o.log.ErrorContext(ctx, "confirm: nmcli connection modify did not answer as it should", "error", err.Error())
		// A cut-off nmcli does not cancel what it asked NetworkManager for: give a late write the time of one effect check.
		written := o.waitFor(ctx, func() bool { now, err := o.nmSnapshot(false); return err == nil && !snapEqual(before, now) }, errEffect) == nil
		if !written {
			// Nothing written yet. The snapshot and its copies stay (net/nm-before.json): a write that lands later is recorded at
			// the next confirm, the next start or the uninstall, which then gives the profile back as it was.
			return errToolConfirm
		}
		return o.settleNMConfirm(ctx, p, m, before)
	}
	return o.settleNMConfirm(ctx, p, m, before)
}

// settleNMConfirm ends a NetworkManager confirm whose profile was written: the profile as NetworkManager reads it back must hold the
// new settings, or the box would come up on others at its next start. Where NetworkManager keeps its profiles in netplan (Ubuntu),
// it writes /etc/netplan/90-NM-<uuid>.yaml with only what differs from netplan's defaults, and netplan merges that with the
// person's own file for the card: a dhcp4: true there turns the static address into DHCP plus an address (NetworkManager 1.54). So
// the netplan file this confirm wrote states the mode of the card itself (pinNetplanMode), netplan renders it again and
// NetworkManager reads it again; when the profile still does not hold the settings, the files the confirm wrote go back and the
// change is reverted (errToolConfirm) after the files went back to this confirm's snapshot. Whatever stays is recorded for the
// give-back.
func (o *Ops) settleNMConfirm(ctx context.Context, p netPending, m NetplanMgmt, before map[string]snapFile) error {
	record := func() {
		if err := o.recordNMChange(p.RunID, p.Card, before); err != nil {
			// the profile holds the change; the copies of what it replaced are in nm-before.json, which the start finishes from
			o.log.ErrorContext(ctx, "confirm: the copies of NetworkManager's files could not be recorded", "error", err.Error())
		}
	}
	// holds reads the profile back; a profile nmcli does not answer for is taken as written (the write itself succeeded). auto
	// says whether the profile was read and connects by itself (connection.autoconnect): only then may NetworkManager be told to
	// set the card up from a profile at its start (keepNMProfileAtStart); without one that autoconnects the card would stay down.
	auto := false
	holds := func() bool {
		got, detail, a, err := o.nmProfileRead(ctx, p.Card, p.UUID)
		auto = err == nil && a
		return err != nil || (detail == "" && sameMgmt(got, m))
	}
	keep := func() {
		if !auto {
			o.log.WarnContext(ctx, "confirm: the profile does not connect by itself; NetworkManager keeps the card as the start-up leaves it", "card", p.Card)
			o.note(api.CmdNetApply, "nm_keep_skipped", map[string]any{"card": p.Card, "why": "autoconnect"})
			return
		}
		o.keepNMProfileAtStart(ctx, p.RunID, p.Card)
	}
	if holds() {
		record()
		keep()
		return nil
	}
	pinned := o.pinNetplanMode(ctx, p.UUID, m.Mode, before)
	if pinned {
		o.note(api.CmdNetApply, "netplan_mode_stated", map[string]any{"card": p.Card, "mode": m.Mode})
		if err := o.netplanGenerate(ctx); err != nil {
			o.log.WarnContext(ctx, "confirm: netplan generate failed", "error", err.Error())
		}
		if err := o.nmBounded(ctx, "connection", "reload"); err != nil {
			o.log.WarnContext(ctx, "confirm: nmcli connection reload failed", "error", err.Error())
		}
		if holds() {
			record()
			keep()
			return nil
		}
	}
	// The profile on disk does not hold the settings: the box would not keep them. The files go back to this confirm's snapshot
	// (the settings before this change, an earlier confirmed change included), then the caller reverts the card to the profile on
	// disk, which is the previous one again. Whatever could not go back is recorded for the uninstall.
	o.log.ErrorContext(ctx, "confirm: NetworkManager's profile does not hold the new settings after the write", "card", p.Card, "pinned", pinned)
	if err := o.restoreNMBefore(before); err != nil {
		o.log.ErrorContext(ctx, "confirm: the files the confirm wrote could not all be put back", "error", err.Error())
	}
	record()
	_ = o.netplanGenerate(ctx)
	_ = o.nmBounded(ctx, "connection", "reload")
	o.note(api.CmdNetApply, "nm_profile_not_kept", map[string]any{"card": p.Card})
	return errToolConfirm
}

// netplanGenerate renders netplan's files again ("netplan generate"; nothing is applied) when netplan is installed.
func (o *Ops) netplanGenerate(ctx context.Context) error {
	if _, err := os.Stat(o.path("usr/sbin/netplan")); err != nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, netStepTimeout)
	defer cancel()
	_, code, err := o.exec(rctx, binNetplan, "generate")
	if err == nil && code != 0 {
		err = fmt.Errorf("ops: netplan generate exited %d", code)
	}
	return err
}

// pinNetplanMode makes each netplan file in /etc/netplan that the confirm wrote (it differs from the snapshot before) state the mode
// of the definition that holds the profile (networkmanager: uuid: <uuid>): dhcp4: false for a static address, true for DHCP. It says
// whether it changed a file. The file keeps its mode and owner; its bytes before the confirm stay in the copies for the give-back.
func (o *Ops) pinNetplanMode(ctx context.Context, uuid, mode string, before map[string]snapFile) bool {
	now, err := o.nmSnapshot(false)
	if err != nil {
		return false
	}
	changed := false
	for f, sf := range now {
		dir, name := path.Split(f)
		if dir != "/"+netplanEtcDir+"/" || before[f].SHA == sf.SHA {
			continue
		}
		b, st := o.readNoFollowIn(netplanEtcDir, name, maxNetplan)
		if st != fileOK {
			continue
		}
		out, ok := netplanWithMode(b, uuid, mode == api.NetModeDHCP)
		if !ok {
			continue
		}
		r, err := o.netDir(netplanEtcDir, false)
		if err != nil {
			continue
		}
		err = writeAtomicAs(r, name, out, fs.FileMode(sf.Mode).Perm(), sf.UID, sf.GID)
		_ = r.Close()
		if err != nil {
			o.log.ErrorContext(ctx, "confirm: the netplan file could not state the mode", "file", f, "error", err.Error())
			continue
		}
		changed = true
	}
	return changed
}

// netplanWithMode is a netplan file with dhcp4 set to dhcp in the definition whose networkmanager uuid is uuid; ok is false when the
// file has no such definition, already says so, or cannot be read as netplan.
func netplanWithMode(b []byte, uuid string, dhcp bool) ([]byte, bool) {
	var doc yaml.Node
	if yaml.Unmarshal(b, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, false
	}
	child := func(n *yaml.Node, key string) *yaml.Node {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
		return nil
	}
	want := strconv.FormatBool(dhcp)
	netw := child(doc.Content[0], "network")
	if netw == nil || netw.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i+1 < len(netw.Content); i += 2 {
		kind := netw.Content[i+1]
		if kind.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(kind.Content); j += 2 {
			def := kind.Content[j+1]
			if u := child(child(def, "networkmanager"), "uuid"); u == nil || u.Value != uuid {
				continue
			}
			d := child(def, "dhcp4")
			if d != nil && d.Value == want {
				return nil, false
			}
			// a block mapping is edited as text, one line, so the rest of the file stays byte for byte as NetworkManager wrote it
			if lines := strings.SplitAfter(string(b), "\n"); def.Style&yaml.FlowStyle == 0 && def.Line >= 1 && def.Line <= len(lines) {
				if d == nil {
					at := def.Line - 1
					line := strings.Repeat(" ", def.Column-1) + "dhcp4: " + want + "\n"
					return []byte(strings.Join(slices.Insert(lines, at, line), "")), true
				}
				if d.Style == 0 && d.Line >= 1 && d.Line <= len(lines) {
					l := lines[d.Line-1]
					if c := d.Column - 1; c+len(d.Value) <= len(l) && l[c:c+len(d.Value)] == d.Value {
						lines[d.Line-1] = l[:c] + want + l[c+len(d.Value):]
						return []byte(strings.Join(lines, "")), true
					}
				}
			}
			if d != nil {
				d.Value, d.Tag, d.Style = want, "!!bool", 0
			} else {
				def.Content = append([]*yaml.Node{
					{Kind: yaml.ScalarNode, Value: "dhcp4", Tag: "!!str"},
					{Kind: yaml.ScalarNode, Value: want, Tag: "!!bool"},
				}, def.Content...)
			}
			var buf bytes.Buffer
			enc := yaml.NewEncoder(&buf)
			enc.SetIndent(2)
			if enc.Encode(&doc) != nil || enc.Close() != nil {
				return nil, false
			}
			return buf.Bytes(), true
		}
	}
	return nil, false
}

// toolConfirmReached says whether the confirm of p already reached the tool's files (the host died inside net.confirm): the stanza
// holds the new settings; for NetworkManager the files say it without nmcli (which may not answer yet at start): items of the run are
// recorded, or the files differ from the snapshot the confirm took before its write.
func (o *Ops) toolConfirmReached(_ context.Context, p netPending) bool {
	m, ok := p.New.mgmt(p.Card)
	if !ok {
		return false
	}
	if p.Tool == toolIfupdown {
		im, why := o.readIfupMgmt(p.Card)
		return why.Reason == "" && shaHex(im.Raw) != p.OldSHA && sameMgmt(im.Mgmt, m)
	}
	if own, st := o.readNetOwn(); st == intentOK && slices.ContainsFunc(own.givenItems(), func(it givenItem) bool { return it.Run == p.RunID }) {
		return true
	}
	nb, ok := o.loadNMBefore()
	if !ok || nb.Run != p.RunID {
		return false
	}
	now, err := o.nmSnapshot(false)
	if err != nil {
		return false
	}
	return !snapEqual(nb.Files, now)
}

func snapEqual(a, b map[string]snapFile) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k].SHA != v.SHA {
			return false
		}
	}
	return true
}

// finishToolConfirm ends what a confirm the host died in left: the items of the run become done, the copies of NetworkManager's
// files are recorded.
func (o *Ops) finishToolConfirm(p netPending) {
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	o.finishToolConfirmLocked(p)
}

// finishToolConfirmLocked is finishToolConfirm for a caller that holds spanMu.
func (o *Ops) finishToolConfirmLocked(p netPending) {
	if p.Tool == toolNM {
		if nb, ok := o.loadNMBefore(); ok && nb.Run == p.RunID {
			if err := o.recordNMChange(p.RunID, p.Card, nb.Files); err != nil {
				o.log.Error("the copies of NetworkManager's files could not be recorded", "error", err.Error())
			}
			// no NetworkManager setting for the card here: whether its profile connects by itself is not known without nmcli, which
			// may not answer at start; the box keeps the behaviour from before that setting (the next confirm writes it)
		}
		return
	}
	o.settleGiven(func(givenItem) bool { return true })
}

// recoverGiven runs at start, after the note was dealt with: an item a confirm left pending is done when its file holds the bytes
// it was to write, else it goes back to what it was; a NetworkManager snapshot no note remembers is compared with the files, and
// whatever the profile change wrote is recorded for the give-back (never dropped unseen).
func (o *Ops) recoverGiven() {
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	if _, ps := o.loadPending(); ps != pendNone {
		return
	}
	o.settleGiven(func(givenItem) bool { return true })
	o.recordLateNMWrite()
}

// recordLateNMWrite records what NetworkManager wrote since a snapshot no confirm finished (net/nm-before.json): a cut-off nmcli
// whose write landed later, or a host that died inside a confirm. The caller holds spanMu.
func (o *Ops) recordLateNMWrite() {
	if nb, ok := o.loadNMBefore(); ok {
		if err := o.recordNMChange(nb.Run, nb.Card, nb.Files); err != nil {
			o.log.Error("the copies of NetworkManager's files could not be recorded", "error", err.Error())
		}
	}
}

// revertPendingTool is the uninstall's first step (ReleaseNetwork, the caller holds spanMu): a change of the management card that
// still waits for confirmation is reverted (the card back from /etc, the trial and the note gone), or finished when its confirm
// already reached the tool's files. The host that would have reverted it is gone for good.
func (o *Ops) revertPendingTool(ctx context.Context) error {
	p, ps := o.loadPending()
	if ps != pendOK || p.Tool == "" {
		t, ok := o.trialOfDisk()
		if !ok {
			return nil
		}
		p, ps = t, pendBad
	}
	dir, name := trialLoc(p)
	if ps == pendOK && o.confirmReached(ctx, p) {
		o.finishToolConfirmLocked(p)
		_ = o.removeTrial(p)
		return o.deletePending()
	}
	_, trial := o.readNoFollowIn(dir, name, maxIfupFile)
	if trial == fileAbsent && ps == pendOK && o.bootID() != "" && p.BootID != o.bootID() {
		return o.deletePending() // the box restarted inside the window: /etc is what runs, nothing to bring back
	}
	rctx, cancel := context.WithTimeout(ctx, netRevertTimeout)
	defer cancel()
	err := o.toolBack(rctx, p, trial == fileOK)
	o.note(api.CmdNetApply, "pending_reverted_at_release", map[string]any{"card": p.Card, "ok": err == nil})
	if err == nil {
		_ = o.removeTrial(p)
		return o.deletePending()
	}
	if p.Tool == toolIfupdown && trial == fileOK {
		// /etc's settings did not come up (no DHCP answer in time, a hook that fails): the card takes the trial's settings back, so it
		// keeps an address until the next restart runs /etc. Never a card left with nothing.
		_ = o.ifupdownTrialRun(rctx, binIfdown, p.Card, "not configured", true)
		ferr := o.ifupdownTrialRun(rctx, binIfup, p.Card, "already configured", false)
		o.putResolvBack(rctx)
		o.note(api.CmdNetApply, "pending_kept_until_restart", map[string]any{"card": p.Card, "ok": ferr == nil})
		return errors.Join(err, ferr)
	}
	return err // the note stays: /etc holds the old settings, the next restart runs them
}

// removeTrial removes a tool change's trial and what goes with it (the copy of /etc/resolv.conf).
func (o *Ops) removeTrial(p netPending) error {
	_ = o.removeIn(trialDirRel, resolvKeepName)
	return o.removeIn(trialLoc(p))
}

// saveResolvBefore keeps /etc/resolv.conf before an ifupdown trial takes the card down, when that file sets the box's DNS servers:
// a plain file with a server, and no hook of ifupdown's that applies dns-nameservers. Otherwise no copy is kept (an older one goes).
func (o *Ops) saveResolvBefore(ctx context.Context) {
	_ = o.removeIn(trialDirRel, resolvKeepName)
	if o.ifupResolverHook() {
		return
	}
	b, st := o.readNoFollowIn("etc", "resolv.conf", maxResolvBytes)
	if st != fileOK || !hasNameserver(b) {
		return
	}
	if err := o.writeIn(trialDirRel, resolvKeepName, b, 0o600); err != nil {
		o.log.WarnContext(ctx, "a copy of /etc/resolv.conf could not be kept", "error", err.Error())
	}
}

// putResolvBack runs after each ifup of a tool change (the trial, a revert, the uninstall's): when the DHCP client that ifdown
// stopped emptied /etc/resolv.conf (Debian's dhcpcd writes it without a server) and nothing wrote a server since, the copy from
// before the trial goes back, so the box keeps resolving names. A file that names a server (a new DHCP lease's, or one nothing
// emptied) and a link (a resolver's own file) are left as they are.
func (o *Ops) putResolvBack(ctx context.Context) {
	keep, ks := o.readNoFollowIn(trialDirRel, resolvKeepName, maxResolvBytes)
	if ks != fileOK || !hasNameserver(keep) {
		return
	}
	cur, cs := o.readNoFollowIn("etc", "resolv.conf", maxResolvBytes)
	if (cs == fileOK && hasNameserver(cur)) || (cs != fileOK && cs != fileAbsent) {
		return
	}
	perm := os.FileMode(0o644)
	if st, err := os.Lstat(o.path("etc/resolv.conf")); err == nil {
		perm = st.Mode().Perm()
	}
	err := o.writeIn("etc", "resolv.conf", keep, perm)
	if err != nil {
		o.log.ErrorContext(ctx, "/etc/resolv.conf could not be put back", "error", err.Error())
	}
	o.note(api.CmdNetApply, "resolv_conf_put_back", map[string]any{"ok": err == nil})
}

// hasNameserver says whether a resolv.conf names a server.
func hasNameserver(b []byte) bool {
	for line := range strings.SplitSeq(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			return true
		}
	}
	return false
}

// --- ifupdown and NetworkManager argv ------------------------------------------------------------------------------------------

// validIfupTrial accepts "-i <ifupTrialPath> <card>": the trial file, never another one.
func validIfupTrial(args []string) bool {
	return len(args) == 3 && args[0] == "-i" && args[1] == ifupTrialPath && validIfaceName(args[2])
}

// validIfdownTrial is validIfupTrial for ifdown, which may also take "--force" in front (the revert of a trial that failed half way).
func validIfdownTrial(args []string) bool {
	return validIfupTrial(args) || (len(args) == 4 && args[0] == "--force" && validIfupTrial(args[1:]))
}

// trialOfDisk is a tool's trial found in /run without a note to trust: enough of a note to bring the card back from /etc (the card
// from the trial's own text; no settings to check afterwards).
func (o *Ops) trialOfDisk() (netPending, bool) {
	if b, st := o.readNoFollowIn(trialDirRel, ifupTrialName, maxIfupFile); st == fileOK {
		for line := range strings.SplitSeq(string(b), "\n") {
			if f := strings.Fields(line); len(f) == 4 && f[0] == "iface" && f[2] == "inet" && validIfaceName(f[1]) {
				return netPending{Tool: toolIfupdown, Card: f[1]}, true
			}
		}
	}
	if b, st := o.readNoFollowIn(trialDirRel, nmTrialName, maxIfupFile); st == fileOK {
		card, _ := strings.CutPrefix(strings.SplitN(string(b), "\n", 2)[0], "card=")
		if validIfaceName(card) {
			return netPending{Tool: toolNM, Card: card}, true
		}
	}
	return netPending{}, false
}

// toolConfig is the management card's settings for GET state/net on a box in the state "tool": the new settings while a change of it
// waits for confirmation, else the tool's (the stanza; NetworkManager's profile, read with nmcli). A profile nmcli does not answer
// for, or one the host cannot carry, turns the view into "recorded" (nm_profile), as net.apply would refuse it.
func (o *Ops) toolConfig(_ context.Context, ifaces []HostIface, view *api.NetManagement) (NetplanMgmt, bool) {
	if p, ps := o.loadPending(); ps == pendOK && p.Tool != "" {
		if m, ok := p.New.mgmt(p.Card); ok {
			view.DNSFixed = p.Tool == toolIfupdown && !o.ifupResolverHook()
			return m, true
		}
	}
	t, _, ok := o.toolHolds(ifaces, o.netShape(ifaces))
	if !ok {
		return NetplanMgmt{}, false
	}
	if t.Kind == toolIfupdown {
		view.DNSFixed = t.DNSFixed
		return t.Cur, true
	}
	cur, detail, err := o.lastNMProfile(t.Card, t.UUID) // GET net runs no program (NET-1): the upkeep reads it
	if err != nil || detail != "" {
		if detail == "" {
			detail = "nmcli"
		}
		view.State, view.Reason, view.Detail = api.NetManagementRecorded, api.NetShapeNMProfile, detail
		return NetplanMgmt{}, false
	}
	return cur, true
}

// nmBounded is nmRun with a deadline of its own inside the caller's (core/exec runs nothing without one).
func (o *Ops) nmBounded(ctx context.Context, args ...string) error {
	rctx, cancel := context.WithTimeout(ctx, netStepTimeout)
	defer cancel()
	return o.nmRun(rctx, args...)
}
