package ops

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/host/api"
)

// Who configures a card (spec 3). Read per card at every look; the first hit wins:
//  1. NetworkManager runs and nmcli lists the card with a state other than unmanaged: nm. An nmcli that fails, times out or is cut
//     short while NetworkManager runs is owner_unknown, never "not listed".
//  2. systemd-networkd runs and its record of the link names a .network file (the host's companion file does not count): networkd.
//  3. A card ifupdown lists: when only its own plain stanzas name it (or the host's marker shows it took them over), ifupdown, which
//     the host takes over (netifupdown.go); anything else the read-only scan finds, or cannot rule out: blocked, configured. This is
//     looked at before the next step, so a card a stanza lists is never taken for one nobody configures.
//  4. networkd runs and has the link as unmanaged with no file: networkd (the host's own file sets it, as before). networkd running
//     with no record of the link (not settled yet) is blocked, configured.
//  5. Nothing claims the card: none (the udev rule).

// ownerView is the answer: Kind is one of the api.NetSpanOwner* values, or Block says why no owner can be named. NM is the state of
// the look at NetworkManager when it was made.
type ownerView struct {
	Kind  string
	Block string
	NM    nmState
	Ifup  ifupListing // for ifupdown: the stanzas to take over (Edits), or none left (the marker shows it was done)
}

// ownerLook answers for several cards from one read of NetworkManager (one nmcli command per look).
type ownerLook struct {
	o      *Ops
	ctx    context.Context //nolint:containedctx // one look of the SPAN upkeep, bounded by its caller
	nmRuns *bool
	nmRead bool
	nm     nmState
	nmErr  error
	// fromMemo: a read of GET net, which runs no program (NET-1); it takes the answer the upkeep last remembered.
	fromMemo bool
}

func (o *Ops) newOwnerLook(ctx context.Context) *ownerLook { return &ownerLook{o: o, ctx: ctx} }

func (l *ownerLook) runsNM() bool {
	if l.nmRuns == nil {
		v := l.o.processRuns("NetworkManager")
		l.nmRuns = &v
	}
	return *l.nmRuns
}

// readNM is the one read of NetworkManager of this look; GET net never runs nmcli, it takes the answer the upkeep last remembered.
func (l *ownerLook) readNM() (nmState, error) {
	if !l.nmRead {
		l.nmRead = true
		if l.fromMemo {
			l.nm, l.nmErr = l.o.lastNM()
		} else {
			l.nm, l.nmErr = l.o.readNM(l.ctx)
			l.o.rememberNM(l.nm, l.nmErr)
		}
	}
	return l.nm, l.nmErr
}

// nmCache keeps the last read of NetworkManager and of the management profile for the state reader, which runs no program.
type nmCache struct {
	mu   sync.Mutex
	read bool
	gen  int // counts the reads of NetworkManager, so the upkeep does not read it twice in one tick
	st   nmState
	err  error
	prof map[string]nmProfileMemo
}

// nmProfileMemo is the last answer of nmProfile for one card and profile.
type nmProfileMemo struct {
	cur    NetplanMgmt
	detail string
	err    error
}

var errNMNotRead = errors.New("ops: NetworkManager has not been read yet")

func (o *Ops) rememberNM(st nmState, err error) {
	o.nmMemo.mu.Lock()
	o.nmMemo.read, o.nmMemo.st, o.nmMemo.err = true, st, err
	o.nmMemo.gen++
	o.nmMemo.mu.Unlock()
}

// lastNM is what the upkeep last read of NetworkManager; before the first read it is an error (owner unknown, the safe side).
func (o *Ops) lastNM() (nmState, error) {
	o.nmMemo.mu.Lock()
	defer o.nmMemo.mu.Unlock()
	if !o.nmMemo.read {
		return nmState{}, errNMNotRead
	}
	return o.nmMemo.st, o.nmMemo.err
}

func nmProfileKey(card, uuid string) string { return card + "\x00" + uuid }

// refreshNetReads runs the programs GET net must not run (NET-1) and remembers the answers: nmcli's device list and the
// management profile. Called by the upkeep each tick and after the host changed a card.
func (o *Ops) refreshNetReads(ctx context.Context, withNM bool) {
	if o.netPending() {
		return // a change waits for its confirmation: nothing but the change itself runs a program
	}
	if withNM && o.processRuns("NetworkManager") {
		rctx, cancel := context.WithTimeout(ctx, spanReadTimeout)
		st, err := o.readNM(rctx)
		cancel()
		o.rememberNM(st, err)
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return
	}
	if t, _, ok := o.toolHolds(ifaces, o.netShape(ifaces)); ok && t.Kind != toolIfupdown {
		rctx, cancel := context.WithTimeout(ctx, spanReadTimeout)
		cur, detail, err := o.nmProfile(rctx, t.Card, t.UUID)
		cancel()
		o.nmMemo.mu.Lock()
		o.nmMemo.prof = map[string]nmProfileMemo{nmProfileKey(t.Card, t.UUID): {cur, detail, err}}
		o.nmMemo.mu.Unlock()
	}
}

// settleNetReads reads what a write of the host changed (NetworkManager's device list and the management profile) once, when
// forgetOwners marked it. A command defers it before it takes spanMu, so it runs after the unlock: a slow nmcli never holds the lock.
func (o *Ops) settleNetReads(ctx context.Context) {
	if !o.netDirty.Load() {
		return
	}
	if o.netPending() {
		return // read again by the first tick after the change is confirmed or reverted
	}
	o.netDirty.Store(false)
	o.refreshNetReads(ctx, true)
}

func (o *Ops) nmGen() int {
	o.nmMemo.mu.Lock()
	defer o.nmMemo.mu.Unlock()
	return o.nmMemo.gen
}

func (o *Ops) lastNMProfile(card, uuid string) (NetplanMgmt, string, error) {
	o.nmMemo.mu.Lock()
	defer o.nmMemo.mu.Unlock()
	m, ok := o.nmMemo.prof[nmProfileKey(card, uuid)]
	if !ok {
		return NetplanMgmt{}, "", errNMNotRead
	}
	return m.cur, m.detail, m.err
}

// forgetOwners drops what the state reader remembers (after the host changed a card). It runs no program and may be called with
// spanMu held: the answers of nmcli are marked stale and read again by settleNetReads (after the writer has let go) or the next tick.
func (o *Ops) forgetOwners() {
	o.netDirty.Store(true)
	o.roleMemo.mu.Lock()
	o.roleMemo.at = time.Time{}
	o.roleMemo.mu.Unlock()
}

func (l *ownerLook) detect(h HostIface) ownerView {
	o := l.o
	if l.runsNM() {
		st, err := l.readNM()
		if err != nil {
			return ownerView{Block: api.NetSpanReasonOwnerUnknown}
		}
		if st.managed(h.Name) {
			return ownerView{Kind: api.NetSpanOwnerNM, NM: st}
		}
	}
	link := o.networkdLink(h)
	running := o.networkdRuns()
	if running && len(link.Files) > 0 {
		return ownerView{Kind: api.NetSpanOwnerNetworkd}
	}
	switch lst, err := o.scanIfupdown(h.Name); {
	case err != nil:
		return ownerView{Block: api.SpanBlockConfigured}
	case lst.Plain || (!lst.Listed && lst.Marked):
		return ownerView{Kind: api.NetSpanOwnerIfupdown, Ifup: lst}
	case lst.Listed:
		return ownerView{Block: api.SpanBlockConfigured}
	}
	if running {
		if !link.Known {
			return ownerView{Block: api.SpanBlockConfigured} // networkd has not settled on the link
		}
		// networkd runs and no file matches the card: the host's own .network file is what sets it (the shipped behaviour,
		// measured silent at boot); the udev rule is only for a box where no tool would read that file.
		return ownerView{Kind: api.NetSpanOwnerNetworkd}
	}
	return ownerView{Kind: api.NetSpanOwnerNone}
}

// networkdLinkInfo is networkd's record of one link (/run/systemd/netif/links/<index>, which systemd calls private: only keys
// written since v2xx are read). Known is false when the record is missing, unreadable or names neither a file nor the unmanaged
// state. Files are the .network file and drop-ins it names, without the host's own companion file.
type networkdLinkInfo struct {
	Admin string
	Files []string
	Known bool
}

const ownerCompanionFile = "04-vedette-span-unmanaged.network"

func (o *Ops) networkdLink(h HostIface) networkdLinkInfo {
	var out networkdLinkInfo
	if h.Index <= 0 {
		return out
	}
	r, err := os.OpenRoot(o.path("run/systemd/netif/links"))
	if err != nil {
		return out
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, strconv.Itoa(h.Index), maxLinkState)
	if st != fileOK {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "ADMIN_STATE":
			out.Admin = v
		case "NETWORK_FILE":
			out.Files = append(out.Files, v)
		case "NETWORK_FILE_DROPINS", "NETWORK_FILE_DROP_INS":
			out.Files = append(out.Files, strings.Fields(strings.Trim(v, `"`))...)
		}
	}
	var kept []string
	for _, f := range out.Files {
		if !strings.HasSuffix(f, "/"+ownerCompanionFile) {
			kept = append(kept, f)
		}
	}
	out.Files = kept
	out.Known = len(kept) > 0 || out.Admin == "unmanaged"
	return out
}

// spanEffective is whether the card shows what the host wants of it: link UP, IPv6 off on it and no address at all.
func (o *Ops) spanEffective(card string) bool {
	return o.checkUdevEffect(card) == nil
}

// udevRuleFor says whether the host's rule file holds the rule for mac (compared with what the applier renders).
func (o *Ops) udevRuleFor(mac string) bool {
	cur, st := o.readNoFollowIn(udevDir, udevName, maxUdevFile)
	return st == fileOK && bytes.Equal(cur, renderUdevRules([]string{mac}))
}

// needTakeover is spanNeed.Need of an ifupdown card whose plain stanzas are still live.
const needTakeover = "takeover"

// spanNeed is what one look found to do for a card (need) or why the host may not touch it (blocked).
type spanNeed struct {
	Need    string // "" nothing; absent, renamed, edited, inactive, companion
	Blocked string
	SF      spanFile
	NMTick  nmTick
	Ifup    ifupListing // ifupdown: the stanzas a "takeover" rewrites
}

// needOf reads, without writing, what differs between the box and the intent for the card, for the owner in view.
func (o *Ops) needOf(ctx context.Context, view ownerView, card, mac string, consent bool) spanNeed {
	switch view.Kind {
	case api.NetSpanOwnerNM:
		t, err := o.tickNM(ctx, view.NM, card, mac)
		switch {
		case err != nil:
			return spanNeed{Blocked: api.NetSpanReasonOwnerUnknown}
		case t == nmTickNothing:
			return spanNeed{}
		case t == nmTickReapply:
			return spanNeed{Need: "absent", NMTick: t}
		case t == nmTickUp:
			// A profile called vedette-span that is not the host's is never touched (an administrator's own).
			w, err := o.nmOwnership(ctx, mac)
			switch {
			case err != nil:
				return spanNeed{Blocked: api.NetSpanReasonOwnerUnknown}
			case w == nmProfileForeign:
				return spanNeed{Blocked: api.SpanBlockConfigured}
			}
			return spanNeed{Need: "inactive", NMTick: t}
		}
		return spanNeed{Need: "companion", NMTick: t}
	case api.NetSpanOwnerIfupdown:
		if len(view.Ifup.Edits) > 0 {
			return spanNeed{Need: needTakeover, Ifup: view.Ifup}
		}
		fallthrough // the stanzas are already commented out: what is left is the rule, as for a card no tool configures
	case api.NetSpanOwnerNone:
		eff := o.spanEffective(card)
		switch {
		case o.udevRuleFor(mac) && eff:
			return spanNeed{}
		case o.udevRuleFor(mac):
			return spanNeed{Blocked: api.NetSpanReasonRuleIneffective}
		}
		return spanNeed{Need: "absent"}
	}
	sf, st := o.readSpanNetwork()
	switch {
	case st == fileBroken && sf.Newer > 0:
		return spanNeed{Blocked: spanReasonNewer, SF: sf}
	case st == fileBroken && consent && len(sf.Raw) > 0:
		return spanNeed{Need: "edited", SF: sf}
	case st == fileBroken:
		return spanNeed{Blocked: spanReasonEdited, SF: sf}
	case st == fileOK && sf.Card == card:
		return spanNeed{SF: sf}
	case st == fileOK:
		return spanNeed{Need: "renamed", SF: sf}
	}
	return spanNeed{Need: "absent", SF: sf}
}
