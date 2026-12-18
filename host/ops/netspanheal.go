package ops

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/knt048/vedette/host/api"
)

// The host keeps the SPAN setting a person chose (net.span) in step with the box. systemd-networkd's file lives in /etc, which a
// reinstall (install.sh --uninstall, then install) clears, so the choice is also kept in the host's own state directory
// (net-intent.json, which --keep-data leaves alone). Every spanTick the host compares the two and, when the file is gone, names
// another card than the one chosen now (a card that took another slot) or is in an older format, writes it again through the
// same path net.span uses (changeSpan: networkctl, the settle, the undo). It never touches a file a person edited or a later
// release wrote, a card that carries traffic for the box, a box whose network the host manages or NetworkManager runs, or a box
// while a change waits for confirmation, and it stops after three writes in ten minutes until the card is chosen again.

const (
	spanIntentName  = "net-intent.json"
	spanIntentMax   = 64 << 10
	spanIntentSpans = 4
	spanIntentTimes = 16
	spanFlapWindow  = 10 * time.Minute
	spanFlapWrites  = 3
	spanTickDefault = 30 * time.Second
	spanHealTimeout = 60 * time.Second // as net.span

	spanByPerson  = "net.span"
	spanByAdopted = "adopted"

	spanReasonNewer      = "newer_file"
	spanReasonEdited     = "edited"
	spanReasonNotApplied = "not_applied"
)

// spanIntent is net-intent.json: Spans the cards chosen (only the first is kept), Writes when the host's own reconcile wrote the
// file in the last ten minutes (the flap guard).
type spanIntent struct {
	V      int          `json:"v"`
	Spans  []intentSpan `json:"spans"`
	Writes []time.Time  `json:"writes"`
	// Contested is set when the host wrote three times within ten minutes and the file was gone again: it writes no more until a
	// person chooses the card again (net.span), however long it waits.
	Contested bool `json:"contested,omitempty"`
}

// intentSpan names a card by an address: its burned-in one (Perm) when the kernel's link list gives it, else its current one.
type intentSpan struct {
	MAC      string    `json:"mac"`
	Perm     bool      `json:"perm"`
	NameHint string    `json:"name_hint"`
	SetAt    time.Time `json:"set_at"`
	By       string    `json:"by"`
}

type intentState int

const (
	intentAbsent intentState = iota
	intentOK
	intentBad // there, but not a v1 text this host reads: left as it is, nothing enforced
)

// readSpanIntent reads the intent file: unknown fields are ignored, anything else wrong (size, JSON, v, an address or name that is
// not valid, too many entries) makes it intentBad.
func (o *Ops) readSpanIntent() (spanIntent, intentState) {
	r, err := os.OpenRoot(filepath.Dir(o.stateFile(spanIntentName)))
	if err != nil {
		return spanIntent{}, intentAbsent
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, spanIntentName, spanIntentMax)
	switch st {
	case fileAbsent:
		return spanIntent{}, intentAbsent
	case fileBroken:
		return spanIntent{}, intentBad
	}
	var in spanIntent
	if json.Unmarshal(b, &in) != nil || in.V != 1 || len(in.Spans) > spanIntentSpans || len(in.Writes) > spanIntentTimes {
		return spanIntent{}, intentBad
	}
	for _, s := range in.Spans {
		if !validMAC(s.MAC) || !validIfaceName(s.NameHint) {
			return spanIntent{}, intentBad
		}
	}
	return in, intentOK
}

// writeSpanIntent stores in atomically (0600) in the host's state directory.
func (o *Ops) writeSpanIntent(in spanIntent) error {
	in.V = 1
	if in.Spans == nil {
		in.Spans = []intentSpan{}
	}
	if in.Writes == nil {
		in.Writes = []time.Time{}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(filepath.Dir(o.stateFile(spanIntentName)))
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicIn(r, spanIntentName, b, 0o600)
}

// intentFor is the span entry for card now: its burned-in address when the kernel's link list gives one, else its current address.
// ok is false for a card with no usable address.
func (o *Ops) intentFor(card, by string) (intentSpan, bool) {
	s := intentSpan{NameHint: card, SetAt: o.d.Now().UTC(), By: by}
	if o.d.LinkKinds != nil {
		if links, err := o.d.LinkKinds(); err == nil {
			for _, l := range links {
				if l.Name == card && l.Kind == "" && l.Type == 1 && validMAC(l.PermMAC) {
					s.MAC, s.Perm = l.PermMAC, true
					return s, validIfaceName(card)
				}
			}
		}
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return s, false
	}
	for _, h := range ifaces {
		if h.Name == card && !h.Loopback && validMAC(h.MAC) {
			s.MAC = h.MAC
			return s, validIfaceName(card)
		}
	}
	return s, false
}

// recordSpanIntent remembers what net.span just made true (card "" = none), as a person's choice: the flap guard starts over. A
// card with no usable address cannot be remembered, and an older choice must not outlive the new one, so the intent is emptied.
func (o *Ops) recordSpanIntent(ctx context.Context, card string) {
	in := spanIntent{}
	if card != "" {
		s, ok := o.intentFor(card, spanByPerson)
		if ok {
			in.Spans = []intentSpan{s}
		} else {
			o.log.WarnContext(ctx, "the SPAN card has no usable hardware address, so the choice is not kept for a reinstall", "card", card)
		}
	}
	o.spanContested.Store(false) // a person's choice starts the flap guard over
	if err := o.writeSpanIntent(in); err != nil {
		o.log.WarnContext(ctx, "could not keep the SPAN choice", "error", err.Error())
	}
}

// spanLoop looks at once, then after every spanWait, until ctx ends.
func (o *Ops) spanLoop(ctx context.Context) {
	for {
		o.reconcileSpan(ctx)
		if !o.spanWait(ctx) {
			return
		}
	}
}

func (o *Ops) spanWait(ctx context.Context) bool {
	if o.d.SpanWait != nil {
		return o.d.SpanWait(ctx)
	}
	return sleepCtx(ctx, spanTickDefault)
}

// setSpanOS reports the state of the upkeep; since moves only when the status does.
func (o *Ops) setSpanOS(status, reason, card, mac string) {
	now := o.d.Now().UTC().Format(time.RFC3339)
	if old := o.spanOS.Load(); old != nil && old.Status == status {
		now = old.Since
	}
	o.spanOS.Store(&api.NetSpanOS{Status: status, Reason: reason, Since: now, Card: card, MAC: mac})
}

// setSpanOSAt is setSpanOS for a write of the upkeep: since is the time of the write even when the status does not change, so a
// reader can tell a second repair from the first.
func (o *Ops) setSpanOSAt(status, reason, card, mac string) {
	o.spanOS.Store(&api.NetSpanOS{Status: status, Reason: reason, Since: o.d.Now().UTC().Format(time.RFC3339), Card: card, MAC: mac})
}

// reconcileSpan is one look: read-only unless the file differs from the card chosen.
func (o *Ops) reconcileSpan(ctx context.Context) {
	if !o.spanMu.TryLock() {
		return // net.span or net.apply is writing it: the next look sees the result
	}
	defer o.spanMu.Unlock()
	if u, _ := o.netBackend(); u == nil {
		o.spanOS.Store(nil) // the host manages the network: the SPAN card is netplan's
		return
	}
	if o.writeActive() || o.netPending() {
		return // a change is under way or waits for confirmation: keep the last report
	}
	in, st := o.readSpanIntent()
	switch st {
	case intentAbsent:
		var ok bool
		if in, ok = o.adoptSpan(ctx); !ok {
			o.setSpanOS(api.NetSpanOSNone, "", "", "")
			return
		}
	case intentBad:
		if o.spanBadLogged.CompareAndSwap(false, true) {
			o.log.WarnContext(ctx, "the SPAN intent file is not one this host reads; it is left as it is and nothing is kept in step")
		}
		in = spanIntent{}
	}
	if len(in.Spans) == 0 {
		o.setSpanOS(api.NetSpanOSNone, "", "", "")
		return
	}
	span := in.Spans[0]
	if b := o.spanBackend(); b != "" {
		o.setSpanOS(api.NetSpanOSBlocked, b, "", span.MAC)
		return
	}
	card := o.cardByMAC(span.MAC, span.Perm)
	if card == "" {
		o.setSpanOS(api.NetSpanOSCardMissing, "", "", span.MAC)
		return
	}
	sf, fst := o.readSpanNetwork()
	switch {
	case fst == fileBroken && sf.Newer > 0:
		o.setSpanOS(api.NetSpanOSBlocked, spanReasonNewer, card, span.MAC)
		return
	case fst == fileBroken:
		o.setSpanOS(api.NetSpanOSBlocked, spanReasonEdited, card, span.MAC)
		return
	case fst == fileOK && sf.Card == card:
		o.spanRunning(card, span.MAC)
		return
	}
	reason := "absent"
	if fst == fileOK {
		reason = "renamed"
	}
	o.healSpan(ctx, in, span, card, sf, reason)
}

// spanRunning is the report of a file that is in place: has_address when the card holds an address anyway (reported, never
// removed), healed while this host's own repair stands, else ok.
func (o *Ops) spanRunning(card, mac string) {
	if h, ok := o.hostIface(card); ok && slices.ContainsFunc(h.Addrs, func(p netip.Prefix) bool { return !p.Addr().IsLinkLocalUnicast() }) {
		o.setSpanOS(api.NetSpanOSHasAddress, "", card, mac)
		return
	}
	if old := o.spanOS.Load(); old != nil && old.Status == api.NetSpanOSHealed && old.Card == card {
		return
	}
	o.setSpanOS(api.NetSpanOSOK, "", card, mac)
}

func (o *Ops) hostIface(name string) (HostIface, bool) {
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return HostIface{}, false
	}
	i := slices.IndexFunc(ifaces, func(h HostIface) bool { return h.Name == name && !h.Loopback })
	if i < 0 {
		return HostIface{}, false
	}
	return ifaces[i], true
}

// adoptSpan is the first look of a box that has no intent file but already has the host's SPAN file (set before this release):
// the file's card becomes the intent. ok is false when there is nothing to adopt or the intent could not be stored.
func (o *Ops) adoptSpan(ctx context.Context) (spanIntent, bool) {
	sf, st := o.readSpanNetwork()
	if st != fileOK || sf.Card == "" {
		return spanIntent{}, false
	}
	s, ok := o.intentFor(sf.Card, spanByAdopted)
	if !ok {
		return spanIntent{}, false
	}
	in := spanIntent{Spans: []intentSpan{s}}
	if err := o.writeSpanIntent(in); err != nil {
		o.log.WarnContext(ctx, "could not keep the SPAN card the box already uses", "error", err.Error())
		return spanIntent{}, false
	}
	return in, true
}

// healSpan writes the file again for card. The caller holds spanMu.
func (o *Ops) healSpan(ctx context.Context, in spanIntent, span intentSpan, card string, sf spanFile, reason string) {
	h, ok := o.hostIface(card)
	if !ok {
		o.setSpanOS(api.NetSpanOSCardMissing, "", "", span.MAC)
		return
	}
	sys := openSysfs(o.d.Root)
	block := o.spanBlock(sys, h, o.defaultRouteIfaces(), "", true)
	sys.close()
	if block != "" {
		o.setSpanOS(api.NetSpanOSBlocked, block, card, span.MAC)
		return
	}
	now := o.d.Now().UTC()
	if in.Contested || o.spanContested.Load() {
		o.setSpanOS(api.NetSpanOSContested, "", card, span.MAC)
		return
	}
	recent := 0
	for _, w := range in.Writes {
		if now.Sub(w) < spanFlapWindow && now.Sub(w) > -spanFlapWindow {
			recent++
		}
	}
	if recent >= spanFlapWrites {
		in.Contested = true
		if err := o.writeSpanIntent(in); err != nil {
			o.spanContested.Store(true) // this process still stops
			o.log.WarnContext(ctx, "could not keep the SPAN contested mark", "error", err.Error())
		}
		o.setSpanOS(api.NetSpanOSContested, "", card, span.MAC)
		return
	}
	o.spanHealing.Store(true) // new write commands are refused from here; then look again at one that slipped in before the flag
	defer o.spanHealing.Store(false)
	if o.writeActive() || o.netPending() {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, spanHealTimeout) // the program runner wants a deadline, as net.span's run has
	defer cancel()
	f := o.changeSpan(wctx, sf.Raw, renderSpanNetwork(card), sf.Card, card)
	in.Writes = append(slices.DeleteFunc(slices.Clone(in.Writes), func(w time.Time) bool { return now.Sub(w) >= spanFlapWindow }), now)
	if len(in.Writes) > spanIntentTimes {
		in.Writes = in.Writes[len(in.Writes)-spanIntentTimes:]
	}
	if err := o.writeSpanIntent(in); err != nil {
		o.spanContested.Store(true) // the write times cannot be kept, so the guard cannot count: stop for this process
		o.log.WarnContext(ctx, "could not keep the time of the SPAN write", "error", err.Error())
	}
	if f != nil {
		o.setSpanOSAt(api.NetSpanOSBlocked, spanReasonNotApplied, card, span.MAC)
		o.note(api.CmdNetSpan, "span_heal_undone", map[string]any{"card": card, "reason": reason, "lost": f.Lost})
		return
	}
	o.setSpanOSAt(api.NetSpanOSHealed, "", card, span.MAC)
	o.note(api.CmdNetSpan, "span_healed", map[string]any{"card": card, "reason": reason})
}
