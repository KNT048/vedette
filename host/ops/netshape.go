package ops

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/host/api"
)

// What the host may do with the box's own connection (GET /v1/state/net management). Decided from files, /proc, sysfs and the
// kernel's link and route lists only: it runs no program and writes nothing (NET-1).
//
//   - left: the leave marker is there (a test machine). Nothing of the management card changes, on any setup.
//   - own_file: the host's own 90-vedette.yaml sets the card (netBackend is nil): net.apply changes it through the confirm window.
//   - tool: ifupdown's stanza or NetworkManager's profile holds the card in a shape the host carries (toolHolds, netmgmttool.go):
//     net.apply changes the card in that tool through the confirm window.
//   - recorded: another setup holds the card. Reason is the first rule of netShape (or of the tool's own reader) that does not hold.
//     A box whose one netplan file the host could carry into its own (netplan_file) is recorded too, until a release can move that
//     file inside a confirmed change.

const (
	cloudDirRel   = "etc/cloud/cloud.cfg.d"
	cloudFileName = "99-vedette-network.cfg" // the name the host's own cloud-init file will take; files sorting after it win over it
	maxCloudFile  = 64 << 10
	maxCloudFiles = 64
)

var (
	// yamlNameRE is a netplan file name the host takes as it is: it goes into notes and paths, so nothing that could be read as a path
	// or an option.
	yamlNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.yaml$`)
	// otherTopKinds are the network: sections other than ethernets; each is NetShapeOtherKinds with the section in Detail.
	otherTopKinds = []string{"bonds", "bridges", "vlans", "vrfs", "tunnels", "wifis", "modems", "openvswitch", "nm-devices", "dummy-devices"}
	// cloudNetworkKeyRE is a top-level network: key in a cloud-init config file.
	cloudNetworkKeyRE = regexp.MustCompile(`(?m)^network[ \t]*:`)
)

// netManagement is NetState.Management; u is what netBackend says now (it decides own_file, so the state and the Check of net.apply
// never disagree).
func (o *Ops) netManagement(ifaces []HostIface, u *api.NetUnmanaged) *api.NetManagement {
	m := &api.NetManagement{Files: []string{}}
	switch {
	case u != nil && u.Reason == api.NetUnmanagedLeft:
		m.State = api.NetManagementLeft
	case u == nil:
		m.State = api.NetManagementOwnFile
	default:
		s := o.netShape(ifaces)
		t, rs, ok := o.toolHolds(ifaces, s)
		if ok {
			m.State, m.Reason, m.Detail = api.NetManagementTool, s.Reason, t.Card
			if t.File != "" {
				m.Files = []string{t.File}
			}
			break
		}
		s = rs
		m.State, m.Reason, m.Detail = api.NetManagementRecorded, s.Reason, s.Detail
		if s.Files != nil {
			m.Files = s.Files
		}
	}
	return m
}

// netManagementView is netManagement with the record of the network files and what changed since (GET state/net only: it reads the
// files).
func (o *Ops) netManagementView(ifaces []HostIface, u *api.NetUnmanaged) *api.NetManagement {
	m := o.netManagement(ifaces, u)
	m.Record = o.netRecordView()
	m.Changed = o.netChanged(m.State)
	return m
}

// netShapeOf is the first rule of netShape that does not hold, or NetShapeNetplanFile with the file the host read.
type netShapeOf struct {
	Reason string
	Detail string
	Files  []string
	Mgmt   NetplanMgmt // the person's settings, read from the file (NetShapeNetplanFile only)
}

func shapeOf(reason, detail string, files ...string) netShapeOf {
	return netShapeOf{Reason: reason, Detail: detail, Files: files}
}

// netShape classifies a box that is not own_file: which setup holds the management card. The rules, in order:
//  1. netplan installed, its folders plain;
//  2. NetworkManager neither runs nor is enabled, and netplan does not hand the network to it (01-network-manager-all.yaml,
//     90-NM-*.yaml);
//  3. ifupdown lists no card of the box;
//  4. no netplan file in /run/netplan, /lib/netplan, /usr/lib/netplan (merged /usr counted once);
//  5. exactly one file in /etc/netplan (none: a file of the person's in /etc/systemd/network, or nothing the host can see), a
//     regular file whose name the host takes;
//  6. the strict reader (readNetplanShape) takes the file;
//  7. the box runs it: an IPv4 default route on the file's card only (no route: waiting, or IPv6 only), the card holds the file's
//     address (static) or a lease (DHCP); a physical wired card no bridge, bond, VLAN, virtual machine or container network uses;
//     systemd-networkd sets the card from netplan's own generated file;
//  8. the boot command line gives no network, and cloud-init (when installed) has a folder the host can write and no file sorting
//     after the host's own that sets the network.
func (o *Ops) netShape(ifaces []HostIface) netShapeOf {
	if st, err := os.Stat(o.path("usr/sbin/netplan")); err != nil || !st.Mode().IsRegular() {
		return shapeOf(api.NetShapeNoNetplan, "")
	}
	etc, ok := o.netplanYAMLs(netplanEtcDir)
	if !ok {
		return shapeOf(api.NetShapeNotPlain, "", "/"+netplanEtcDir)
	}
	var lib []string
	for _, rel := range o.netplanLibDirs() {
		names, plain := o.netplanYAMLs(rel)
		if !plain {
			return shapeOf(api.NetShapeNotPlain, "", "/"+rel)
		}
		for _, n := range names {
			lib = append(lib, "/"+rel+"/"+printableName(n))
		}
	}
	if o.nmHolds(etc, lib) {
		return shapeOf(api.NetShapeNetworkManager, "")
	}
	if card, listed := o.ifupdownListsCard(ifaces); listed {
		return shapeOf(api.NetShapeIfupdown, card, "/etc/network/interfaces")
	}
	if len(lib) > 0 {
		return shapeOf(api.NetShapeLibOrRun, "", capFiles(lib)...)
	}
	files := make([]string, 0, len(etc))
	for _, n := range etc {
		files = append(files, "/"+netplanEtcDir+"/"+printableName(n))
	}
	switch {
	case len(etc) == 0 && o.foreignNetworkdFile():
		return shapeOf(api.NetShapeNetworkdFiles, "", "/"+spanNetDir)
	case len(etc) == 0:
		return shapeOf(api.NetShapeNoConfig, "")
	case len(etc) > 1:
		return shapeOf(api.NetShapeSeveralFiles, "", capFiles(files)...)
	case !yamlNameRE.MatchString(etc[0]) || etc[0] == netplanName:
		return shapeOf(api.NetShapeNotPlain, "", files...)
	}
	text, st := o.readNoFollowIn(netplanEtcDir, etc[0], maxNetplan)
	if st != fileOK {
		return shapeOf(api.NetShapeNotPlain, "", files...)
	}
	m, reason, detail := readNetplanShape(text)
	if reason != "" {
		return shapeOf(reason, detail, files...)
	}
	if s := o.runsShape(ifaces, m); s.Reason != "" {
		s.Files = files
		return s
	}
	switch {
	case o.cmdlineGivesNetwork():
		return shapeOf(api.NetShapeCmdline, "", files...)
	case !o.cloudInitOK():
		return shapeOf(api.NetShapeCloudInit, "", files...)
	}
	return netShapeOf{Reason: api.NetShapeNetplanFile, Detail: printableName(etc[0]), Files: files, Mgmt: m}
}

// capFiles bounds a file list as NetUnmanaged.Files is.
func capFiles(fs []string) []string {
	if len(fs) > api.MaxNetUnmanagedFiles {
		return fs[:api.MaxNetUnmanagedFiles]
	}
	return fs
}

// netplanLibDirs are the netplan folders besides /etc/netplan. On a merged /usr, /lib is a link to usr/lib: that folder is read once.
func (o *Ops) netplanLibDirs() []string {
	dirs := []string{"run/netplan", "lib/netplan", "usr/lib/netplan"}
	if st, err := os.Lstat(o.path("lib")); err == nil && st.Mode()&os.ModeSymlink != 0 {
		if t, err := os.Readlink(o.path("lib")); err == nil && strings.TrimPrefix(strings.TrimSuffix(t, "/"), "/") == "usr/lib" {
			return []string{"run/netplan", "usr/lib/netplan"}
		}
	}
	return dirs
}

// netplanYAMLs lists the *.yaml names of a netplan folder, sorted. A folder that is absent has none; one that is a link or cannot be
// read is not plain.
func (o *Ops) netplanYAMLs(rel string) (names []string, plain bool) {
	p := o.path(rel)
	st, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	if err != nil || !st.IsDir() {
		return nil, false
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return nil, false
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, true
}

// nmHolds says whether NetworkManager runs or is enabled, or netplan hands the network to it: Ubuntu Desktop's
// 01-network-manager-all.yaml, or a 90-NM-*.yaml NetworkManager wrote for a profile it keeps in netplan.
func (o *Ops) nmHolds(etc, lib []string) bool {
	if _, err := os.Lstat(o.path(nmEnabledLink)); err == nil || o.processRuns("NetworkManager") {
		return true
	}
	isNM := func(n string) bool {
		n = n[strings.LastIndexByte(n, '/')+1:]
		return n == "01-network-manager-all.yaml" || strings.HasPrefix(n, "90-NM-")
	}
	return slices.ContainsFunc(etc, isNM) || slices.ContainsFunc(lib, isNM)
}

// ifupdownListsCard says whether ifupdown is installed and its files list a card of the box other than loopback (the scan of
// netscan.go, fail-closed), and names the first such card. Cards that cannot be listed count as listed.
func (o *Ops) ifupdownListsCard(ifaces []HostIface) (string, bool) {
	if !o.ifupInstalled() {
		return "", false
	}
	if ifaces == nil {
		var err error
		if ifaces, err = o.d.Interfaces(); err != nil {
			return "", true
		}
	}
	for _, h := range ifaces {
		if h.Loopback || !validIfaceName(h.Name) {
			continue
		}
		if lst, err := o.scanIfupdown(h.Name); err == nil && lst.Listed {
			return h.Name, true
		}
	}
	return "", false
}

// runsShape checks that the box runs the file the reader took (rule 7). Detail is the card where one is involved.
func (o *Ops) runsShape(ifaces []HostIface, m NetplanMgmt) netShapeOf {
	card := m.Iface
	routes4 := o.defaultRoute4Ifaces()
	if len(routes4) == 0 {
		if len(o.defaultRoutes6()) > 0 {
			return shapeOf(api.NetShapeIPv6Only, "")
		}
		return shapeOf(api.NetShapeWaiting, "")
	}
	if len(routes4) != 1 || !routes4[card] {
		return shapeOf(api.NetShapeCardMismatch, card)
	}
	for _, r := range o.defaultRoutes6() {
		if r.Iface != card {
			return shapeOf(api.NetShapeCardMismatch, card)
		}
	}
	i := slices.IndexFunc(ifaces, func(h HostIface) bool { return h.Name == card && !h.Loopback })
	if i < 0 || !runsMgmt(ifaces, m) {
		return shapeOf(api.NetShapeCardMismatch, card)
	}
	sys := openSysfs(o.d.Root)
	defer sys.close()
	switch {
	case !sys.physical(card) || sys.exists(card, "wireless") || sys.exists(card, "phy80211"):
		return shapeOf(api.NetShapeNotWired, card)
	case sys.exists(card, "master") || sys.hasUpper(card) || o.roles().block(sys, card) != "":
		return shapeOf(api.NetShapeCardRole, card)
	}
	// networkd's record of the link names the file it applied: netplan's own, never a file of the person's sorting first.
	if link := o.networkdLink(ifaces[i]); !link.Known || len(link.Files) != 1 || link.Files[0] != "/run/systemd/network/10-netplan-"+card+".network" {
		return shapeOf(api.NetShapeNetworkdFiles, card)
	}
	return netShapeOf{}
}

// foreignNetworkdFile reports a .network file in /etc/systemd/network that is not one of the host's SPAN files: the person's.
func (o *Ops) foreignNetworkdFile() bool {
	ents, err := os.ReadDir(o.path(spanNetDir))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(ents, func(e os.DirEntry) bool {
		n := e.Name()
		return strings.HasSuffix(n, ".network") && n != spanNetName && n != companionName
	})
}

// cmdlineGivesNetwork reports whether the kernel command line gives the network (ip=, or cloud-init's network-config=).
func (o *Ops) cmdlineGivesNetwork() bool {
	b, err := os.ReadFile(o.path("proc/cmdline"))
	if err != nil {
		return false
	}
	for f := range strings.FieldsSeq(string(b)) {
		if strings.HasPrefix(f, "network-config=") || strings.HasPrefix(f, "ip=") {
			return true
		}
	}
	return false
}

// cloudInitOK is true when cloud-init is not installed, or its config folder is a plain folder of the host's owner others cannot
// write (it will take the host's file that tells cloud-init to leave the network alone) and no config file sorting after that file
// sets network: (it would win over the host's). A config that already turns the network step off is fine.
func (o *Ops) cloudInitOK() bool {
	if _, err := os.Lstat(o.path("etc/cloud/cloud.cfg")); err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	ents, err := os.ReadDir(o.path(cloudDirRel))
	if err != nil || len(ents) > maxCloudFiles {
		return false
	}
	var later []string
	for _, e := range ents {
		if n := e.Name(); strings.HasSuffix(n, ".cfg") && n > cloudFileName {
			later = append(later, n)
		}
	}
	return o.cloudDirClean(later)
}

// cloudDirClean opens the cloud-init config folder (netDir's rules) and says whether none of the named files sets network:.
func (o *Ops) cloudDirClean(names []string) bool {
	r, err := o.netDir(cloudDirRel, false)
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	for _, n := range names {
		b, st := readNoFollow(r, n, maxCloudFile)
		if st != fileOK || cloudNetworkKeyRE.Match(b) {
			return false
		}
	}
	return true
}

// --- the strict reader ------------------------------------------------------------------------------

// mapKeys walks a YAML mapping node and returns its key/value pairs; an alias, a merge key or a duplicate key is not a file this
// reader takes.
func mapKeys(n *yaml.Node) ([]*yaml.Node, bool) {
	if n == nil || n.Kind != yaml.MappingNode || len(n.Content)%2 != 0 {
		return nil, false
	}
	seen := map[string]bool{}
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" || seen[k.Value] || n.Content[i+1].Kind == yaml.AliasNode {
			return nil, false
		}
		seen[k.Value] = true
	}
	return n.Content, true
}

// scalarList reads a flow or block sequence of plain scalars.
func scalarList(n *yaml.Node) ([]string, bool) {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil, false
	}
	out := make([]string, 0, len(n.Content))
	for _, c := range n.Content {
		if c.Kind != yaml.ScalarNode {
			return nil, false
		}
		out = append(out, c.Value)
	}
	return out, true
}

// yamlBool reads a netplan boolean the way installers write it: true/false or yes/no, any case.
func yamlBool(n *yaml.Node) (bool, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return false, false
	}
	switch strings.ToLower(n.Value) {
	case "true", "yes":
		return true, true
	case "false", "no":
		return false, true
	}
	return false, false
}

// readNetplanShape reads one netplan file the strict way: network: {version: 2, renderer: networkd (or none), ethernets: {<kernel
// name>: {dhcp4, addresses (one IPv4), routes (one default) or gateway4, nameservers {addresses, search}, renderer: networkd}}},
// comments allowed. It returns the settings, or the first rule that does not hold (a reason of NetShapes and its detail). The
// settings pass the same validation as the host's own file, so the host's renderer can carry every one of them.
func readNetplanShape(text []byte) (NetplanMgmt, string, string) {
	var m NetplanMgmt
	dec := yaml.NewDecoder(bytes.NewReader(text))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return m, api.NetShapeUnreadable, ""
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return m, api.NetShapeUnreadable, ""
	}
	top, ok := mapKeys(doc.Content[0])
	if !ok {
		return m, api.NetShapeUnreadable, ""
	}
	var net *yaml.Node
	for i := 0; i < len(top); i += 2 {
		if top[i].Value != "network" {
			return m, api.NetShapeHasOption, printableName(top[i].Value)
		}
		net = top[i+1]
	}
	kv, ok := mapKeys(net)
	if !ok {
		return m, api.NetShapeUnreadable, ""
	}
	var eth *yaml.Node
	for i := 0; i < len(kv); i += 2 {
		k, v := kv[i].Value, kv[i+1]
		switch {
		case k == "version":
			if v.Kind != yaml.ScalarNode || v.Value != "2" {
				return m, api.NetShapeUnreadable, ""
			}
		case k == "renderer":
			if v.Kind != yaml.ScalarNode || v.Value != "networkd" {
				return m, api.NetShapeRenderer, ""
			}
		case k == "ethernets":
			eth = v
		case slices.Contains(otherTopKinds, k):
			return m, api.NetShapeOtherKinds, k
		default:
			return m, api.NetShapeHasOption, printableName(k)
		}
	}
	cards, ok := mapKeys(eth)
	if !ok || len(cards) == 0 {
		return m, api.NetShapeUnreadable, ""
	}
	if len(cards) > 2 {
		return m, api.NetShapeSeveralCards, ""
	}
	m.Iface = cards[0].Value
	if !validIfaceName(m.Iface) {
		return m, api.NetShapeRenamed, ""
	}
	if reason, detail := readCard(cards[1], &m); reason != "" {
		return m, reason, detail
	}
	return m, "", ""
}

// readCard reads the settings of the one card into m.
func readCard(n *yaml.Node, m *NetplanMgmt) (string, string) {
	props, ok := mapKeys(n)
	if !ok {
		return api.NetShapeUnreadable, ""
	}
	dhcp, haveRoute := false, false
	for i := 0; i < len(props); i += 2 {
		k, v := props[i].Value, props[i+1]
		switch k {
		case "dhcp4":
			b, ok := yamlBool(v)
			if !ok {
				return api.NetShapeHasOption, k
			}
			dhcp = b
		case "renderer":
			if v.Kind != yaml.ScalarNode || v.Value != "networkd" {
				return api.NetShapeRenderer, ""
			}
		case "match", "set-name":
			return api.NetShapeRenamed, ""
		case "addresses":
			as, ok := scalarList(v)
			if !ok || len(as) != 1 {
				return api.NetShapeHasOption, k
			}
			p, err := netip.ParsePrefix(as[0])
			if err != nil || !p.Addr().Is4() {
				return api.NetShapeHasOption, k
			}
			m.Address = p
		case "gateway4", "routes":
			if haveRoute {
				return api.NetShapeHasOption, k
			}
			haveRoute = true
			g, ok := readGateway(k, v)
			if !ok {
				return api.NetShapeHasOption, k
			}
			m.Gateway = g
		case "nameservers":
			if !readNameservers(v, m) {
				return api.NetShapeHasOption, k
			}
		default:
			return api.NetShapeHasOption, printableName(k)
		}
	}
	switch {
	case dhcp && (m.Address.IsValid() || m.Gateway.IsValid()):
		return api.NetShapeHasOption, "addresses"
	case dhcp:
		m.Mode = api.NetModeDHCP
	case !m.Address.IsValid():
		return api.NetShapeHasOption, "dhcp4"
	default:
		m.Mode = api.NetModeStatic
	}
	if err := (NetplanConfig{Mgmt: *m}).validate(); err != nil {
		var fe *fieldError
		if errors.As(err, &fe) {
			switch fe.Field {
			case "mgmt.gateway":
				return api.NetShapeHasOption, "routes"
			case "mgmt.dns", "mgmt.search":
				return api.NetShapeHasOption, "nameservers"
			}
		}
		return api.NetShapeHasOption, "addresses"
	}
	return "", ""
}

// readGateway reads gateway4: <ipv4> or routes: [{to: default|0.0.0.0/0, via: <ipv4>}] (nothing else in the route).
func readGateway(key string, v *yaml.Node) (netip.Addr, bool) {
	if key == "gateway4" {
		if v.Kind != yaml.ScalarNode {
			return netip.Addr{}, false
		}
		g, err := netip.ParseAddr(v.Value)
		return g, err == nil && g.Is4()
	}
	if v.Kind != yaml.SequenceNode || len(v.Content) != 1 {
		return netip.Addr{}, false
	}
	kv, ok := mapKeys(v.Content[0])
	if !ok || len(kv) != 4 {
		return netip.Addr{}, false
	}
	var to, via string
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1].Kind != yaml.ScalarNode {
			return netip.Addr{}, false
		}
		switch kv[i].Value {
		case "to":
			to = kv[i+1].Value
		case "via":
			via = kv[i+1].Value
		default:
			return netip.Addr{}, false
		}
	}
	g, err := netip.ParseAddr(via)
	return g, err == nil && g.Is4() && (to == "default" || to == "0.0.0.0/0")
}

// readNameservers reads nameservers: {addresses: [...], search: [...]} (either may be absent or empty).
func readNameservers(v *yaml.Node, m *NetplanMgmt) bool {
	kv, ok := mapKeys(v)
	if !ok {
		return false
	}
	for i := 0; i < len(kv); i += 2 {
		list, ok := scalarList(kv[i+1])
		if !ok {
			return false
		}
		switch kv[i].Value {
		case "addresses":
			for _, s := range list {
				a, err := netip.ParseAddr(s)
				if err != nil {
					return false
				}
				m.DNS = append(m.DNS, a)
			}
		case "search":
			m.Search = list
		default:
			return false
		}
	}
	return true
}
