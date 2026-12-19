package ops

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
)

// net-own.json is what the host keeps about its own part in the box's network: whether the box agreed that the host sets cards
// through tools it did not write (consent), the cards the box reaches its network by (mgmt), which tool owns the SPAN card, and
// whether a person asked the host to stop. It is separate from net-intent.json because an older host rewrites that file without
// the fields it does not know and would drop consent after a rollback. Like the intent it lives in the state directory, which
// --keep-data leaves alone.
//
// Consent is decided once, at the first start that finds no net-own.json (decideNetOwn), and written then, so a later start never
// decides again: a fresh install cannot turn into an update because core's database appears later.

const (
	netOwnName    = "net-own.json"
	netOwnMax     = 64 << 10
	netOwnMgmtCap = 8
	// netConsentV is the version of what the box agrees to; a release that widens it asks again.
	netConsentV = 1
	// installConsentMarker is what the installer leaves after it printed what the host does with the network, just before it
	// installs the host package (an older installer never writes it).
	installConsentMarker = "var/lib/vedette-install/network-consent"

	// An owner other than networkd is acted on only after this many looks that saw it and this long after the host started;
	// the host writes nothing through a foreign tool in its first spanForeignQuiet.
	ownerStableTicks = 3
	ownerStableAge   = 120 * time.Second
	spanForeignQuiet = 60 * time.Second
	// The owner a switch leaves is cleaned up after the new one was seen in place this many times.
	ownerVerifyTicks = 2
	ownerTicksCap    = ownerStableTicks
)

// netOwn is the file. Taken is 3b's list of foreign files the host edited; it is carried through every rewrite untouched.
type netOwn struct {
	V          int               `json:"v"`
	FirstStart string            `json:"first_start"`
	Consent    *ownConsent       `json:"consent"`
	Mgmt       []ownMgmt         `json:"mgmt"`
	Taken      []json.RawMessage `json:"taken"`
	Owner      *ownOwner         `json:"owner"`
	Released   *ownReleased      `json:"released"`
}

type ownConsent struct {
	V       int    `json:"v"`
	At      string `json:"at"`
	Via     string `json:"via"`
	Noticed bool   `json:"noticed"`
}

// ownMgmt is a card (by its permanent address) that carried the box's own connection.
type ownMgmt struct {
	MAC string `json:"mac"`
	At  string `json:"at"`
}

// ownOwner is the tool that owns the SPAN card: Kind is the one the host acted on, Seen the one the last looks saw, Ticks how many
// looks in a row saw it (at most ownerTicksCap), Prev the owner a switch left whose files wait for removal, Verified how many
// looks found the new owner in place since.
type ownOwner struct {
	MAC      string `json:"mac"`
	Kind     string `json:"kind"`
	Seen     string `json:"seen,omitempty"`
	Ticks    int    `json:"ticks"`
	Prev     string `json:"prev,omitempty"`
	Verified int    `json:"verified,omitempty"`
}

type ownReleased struct {
	MAC string `json:"mac"`
	At  string `json:"at"`
}

// readNetOwn reads the file: unknown fields are ignored, anything else wrong (size, JSON, v, an address that is not valid, too many
// entries) makes it intentBad.
func (o *Ops) readNetOwn() (netOwn, intentState) {
	r, err := os.OpenRoot(filepath.Dir(o.stateFile(netOwnName)))
	if err != nil {
		return netOwn{}, intentAbsent
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, netOwnName, netOwnMax)
	switch st {
	case fileAbsent:
		return netOwn{}, intentAbsent
	case fileBroken:
		return netOwn{}, intentBad
	}
	var n netOwn
	if json.Unmarshal(b, &n) != nil || n.V != 1 || len(n.Mgmt) > netOwnMgmtCap {
		return netOwn{}, intentBad
	}
	for _, m := range n.Mgmt {
		if !validMAC(m.MAC) {
			return netOwn{}, intentBad
		}
	}
	if (n.Owner != nil && !validMAC(n.Owner.MAC)) || (n.Released != nil && !validMAC(n.Released.MAC)) {
		return netOwn{}, intentBad
	}
	return n, intentOK
}

// writeNetOwn stores n atomically (0600) in the host's state directory.
func (o *Ops) writeNetOwn(n netOwn) error {
	n.V = 1
	if n.Mgmt == nil {
		n.Mgmt = []ownMgmt{}
	}
	if n.Taken == nil {
		n.Taken = []json.RawMessage{}
	}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(filepath.Dir(o.stateFile(netOwnName)))
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicIn(r, netOwnName, b, 0o600)
}

// decideNetOwn is the consent step of Start: before the SPAN upkeep and before adoptHostPackage (which writes versions.json).
//  1. The installer's marker says the person saw what the host does: consent by install, of the version the marker holds (the
//     current installer writes "2", an older one left it empty: version 1).
//  2. Else proof that an earlier release ran on this box: core's database exists (core starts after the host, and no installer
//     makes it), or versions.json names a version other than the running one (an earlier host wrote it): consent by update.
//  3. Else none. The marker is read again at every start while consent is null, so a later installer can grant it.
//
// A consent of an older version is raised once: by install when the marker holds the current version (install.sh of this release
// ran), else by update (an in-app update brought this release; core shows its notice and writes its audit row once). A raise that
// cannot be written leaves the older consent, which keeps the SPAN behaviours.
//
// install.sh creates the state directory and writes its own files there before the host package is installed, so the existence of
// that directory proves nothing.
func (o *Ops) decideNetOwn(ctx context.Context) {
	n, st := o.readNetOwn()
	now := o.d.Now().UTC().Format(time.RFC3339)
	marker := o.installConsentVersion()
	switch st {
	case intentBad:
		o.log.WarnContext(ctx, "net-own.json is not a text this host reads; it is left as it is and the host sets no card through a tool it did not write")
		return
	case intentOK:
		switch {
		case n.Consent == nil && marker > 0:
			n.Consent = &ownConsent{V: marker, At: now, Via: api.NetConsentInstall}
		case n.Consent == nil || n.Consent.V >= netConsentMgmtV:
			return
		}
	default:
		n = netOwn{V: 1, FirstStart: now}
		switch {
		case marker > 0:
			n.Consent = &ownConsent{V: marker, At: now, Via: api.NetConsentInstall}
		case o.earlierReleaseRan():
			n.Consent = &ownConsent{V: netConsentMgmtV, At: now, Via: api.NetConsentUpdate}
		}
	}
	if n.Consent != nil && n.Consent.V < netConsentMgmtV {
		via := api.NetConsentUpdate
		if marker >= netConsentMgmtV {
			via = api.NetConsentInstall
		}
		n.Consent = &ownConsent{V: netConsentMgmtV, At: now, Via: via}
	}
	if err := o.writeNetOwn(n); err != nil {
		o.log.WarnContext(ctx, "could not keep the network consent", "error", err.Error())
		return
	}
	if n.Consent != nil {
		o.note(api.CmdNetSpan, "network_management_on", map[string]any{"via": n.Consent.Via, "v": n.Consent.V})
	}
}

// installConsentVersion is the consent version of the installer's marker: 0 when there is none (or it is not a regular file), 1 for
// the empty marker of an older installer, else the number it holds, at most the version this host knows.
func (o *Ops) installConsentVersion() int {
	r, err := os.OpenRoot(o.path(filepath.Dir(installConsentMarker)))
	if err != nil {
		return 0
	}
	defer func() { _ = r.Close() }()
	name := filepath.Base(installConsentMarker)
	if lst, err := r.Lstat(name); err != nil || !lst.Mode().IsRegular() {
		return 0
	}
	b, st := readNoFollow(r, name, 64)
	if st != fileOK {
		return 1
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	switch {
	case err != nil || v < 1:
		return 1
	case v > netConsentMgmtV:
		return netConsentMgmtV
	}
	return v
}

// earlierReleaseRan is the proof of rule 2.
func (o *Ops) earlierReleaseRan() bool {
	if o.coreDBExists() {
		return true
	}
	v, st := o.loadSUVersions()
	return st == jOK && v.Current.Version != o.cfg.Version
}

// coreDBExists says whether core's database is there, through the checked handle of core's tree (a directory the host does not
// trust, or none, is "no": no proof).
func (o *Ops) coreDBExists() bool {
	t, err := o.openCore()
	if err != nil {
		return false
	}
	defer t.close()
	st, err := t.root.Lstat(coreDBFile)
	return err == nil && st.Mode().IsRegular()
}

// consentView is NetState.Consent: null until the box has agreed.
func (o *Ops) consentView() *api.NetConsent {
	n, st := o.readNetOwn()
	if st != intentOK || n.Consent == nil {
		return nil
	}
	return &api.NetConsent{V: n.Consent.V, Via: n.Consent.Via, At: n.Consent.At, Noticed: n.Consent.Noticed}
}

// hasConsent says whether the box agreed to what this release does (a consent of an older version does not count).
func (n *netOwn) hasConsent() bool { return n.Consent != nil && n.Consent.V >= netConsentV }

// inMgmt says whether any of the addresses names a card that carries, or once carried, the box's own connection.
func (n *netOwn) inMgmt(macs ...string) bool {
	return slices.ContainsFunc(n.Mgmt, func(m ownMgmt) bool { return slices.Contains(macs, m.MAC) })
}

// mgmtCardsNow is the permanent addresses of the cards that carry a default route or a global address now. A card whose burned-in
// address the kernel does not give is named by its current one.
func (o *Ops) mgmtCardsNow() map[string]bool {
	out := map[string]bool{}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return out
	}
	perm := map[string]string{}
	if o.d.LinkKinds != nil {
		if links, err := o.d.LinkKinds(); err == nil {
			for _, l := range links {
				if l.Kind == "" && l.Type == 1 && validMAC(l.PermMAC) {
					perm[l.Name] = l.PermMAC
				}
			}
		}
	}
	routes := o.defaultRouteIfaces()
	for _, h := range ifaces {
		if h.Loopback {
			continue
		}
		global := slices.ContainsFunc(h.Addrs, func(p netip.Prefix) bool {
			a := p.Addr()
			return !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsMulticast()
		})
		if !routes[h.Name] && !global {
			continue
		}
		mac := perm[h.Name]
		if mac == "" {
			mac = h.MAC
		}
		if validMAC(mac) {
			out[mac] = true
		}
	}
	return out
}

// refreshMgmt adds the cards that carry the box's connection now (additions only) and, past the cap, drops the oldest whose
// connection is gone. It reports whether the list changed.
func (o *Ops) refreshMgmt(n *netOwn) bool {
	now := o.mgmtCardsNow()
	at := o.d.Now().UTC().Format(time.RFC3339)
	changed := false
	for mac := range now {
		if !n.inMgmt(mac) {
			n.Mgmt = append(n.Mgmt, ownMgmt{MAC: mac, At: at})
			changed = true
		}
	}
	for len(n.Mgmt) > netOwnMgmtCap {
		i := slices.IndexFunc(n.Mgmt, func(m ownMgmt) bool { return !now[m.MAC] })
		if i < 0 {
			i = 0
		}
		n.Mgmt = slices.Delete(n.Mgmt, i, i+1)
	}
	return changed
}

// observe records what this look saw as the owner of mac and reports whether the record changed (it stops changing once the same
// owner was seen ownerStableTicks times, so a steady box rewrites nothing).
func (n *netOwn) observe(mac, kind string) bool {
	before := n.Owner
	var was ownOwner
	if before != nil {
		was = *before
	}
	if n.Owner == nil || n.Owner.MAC != mac {
		n.Owner = &ownOwner{MAC: mac}
	}
	if n.Owner.Seen == kind {
		n.Owner.Ticks = min(n.Owner.Ticks+1, ownerTicksCap)
	} else {
		n.Owner.Seen, n.Owner.Ticks = kind, 1
	}
	return before == nil || was != *n.Owner
}

// mayAct says whether the host may change the box for the owner it sees now: the one it acted on before, systemd-networkd on a
// box where it has acted on none yet (the file the host wrote since the first release), or any owner seen ownerStableTicks times in
// a row once the host has run ownerStableAge (a service restarting or a box still starting must not move the card to another tool).
func (n *netOwn) mayAct(kind string, hostAge time.Duration) bool {
	ow := n.Owner
	if ow == nil {
		return false
	}
	if ow.Kind == kind || (ow.Kind == "" && kind == api.NetSpanOwnerNetworkd) {
		return true
	}
	return ow.Seen == kind && ow.Ticks >= ownerStableTicks && hostAge >= ownerStableAge
}

// confirm records that the host acted on kind: a switch from another owner leaves that owner's files to be removed after the new
// one was seen in place ownerVerifyTicks times.
func (n *netOwn) confirm(mac, kind string) {
	if n.Owner == nil || n.Owner.MAC != mac {
		n.Owner = &ownOwner{MAC: mac, Seen: kind, Ticks: 1}
	}
	ow := n.Owner
	if ow.Kind == kind {
		return
	}
	if ow.Kind != "" && ow.Kind != ow.Prev {
		ow.Prev, ow.Verified = ow.Kind, 0
	}
	if ow.Prev == kind {
		ow.Prev = ""
	}
	ow.Kind = kind
}
