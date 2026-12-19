package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/host/api"
)

// The SPAN upkeep (INV-25): the host keeps the networkd file of the card a person chose (host INV-8); core keeps what the host cannot
// know, which card the person saved. While the host reports span_os "none" (it has nothing to enforce: a reinstall that removed its
// state directory, a box from before the upkeep) and the person's saved choice is SPAN on, core proposes that card once through net.span
// (actor "system"). The host then owns the card again. Everything here fails open: nothing is ever stopped or turned off by it.

const (
	// SpanUpkeepEvery is how often the job looks (the host's state is read through the shared 6 s cache).
	SpanUpkeepEvery = 10 * time.Second

	keyNetSpanUpkeep = "core_network_span_upkeep"

	upkeepRetryAfter  = 60 * time.Second // between two tries after a transient failure
	upkeepTransient   = 10               // transient failures in a row that end in a refusal
	upkeepMissingWait = 60 * time.Second // a missing card is told only after this long
	upkeepRowGap      = 10 * time.Minute // a second heal row needs this long since the last one
	upkeepHealedFor   = 24 * time.Hour   // "the box put it back by itself" is shown this long
	upkeepHostRetry   = 10 * time.Minute // a proposal that ended in host_error is made again after this long

	// What a person can do about the SPAN port (spanOSView.Action).
	spanActReapply     = "reapply"
	spanActTakeBack    = "take_back"
	spanActChooseCard  = "choose_card"
	spanActManageAgain = "manage_again" // released: the same Re-apply, worded "Manage this card again"
	spanActUseAnyway   = "use_anyway"   // role_vm, role_container: Re-apply with anyway, next to Choose another card

	// Outcomes of a proposal (spanProposal.Result).
	proposalDone    = "done"
	proposalRefused = "refused"

	// Codes core writes in a refusal of its own.
	upkeepIfaceUnknown = "iface_unknown"
	upkeepHostError    = "host_error"
)

// spanUpkeep is core_network_span_upkeep (JSON; unknown fields are ignored, so an older core reads a newer record).
type spanUpkeep struct {
	// Seen is the state of the host's upkeep core looked at last, and since when core has looked at it.
	Seen struct {
		Status string    `json:"status"`
		Since  string    `json:"since"`
		Card   string    `json:"card"`
		At     time.Time `json:"at,omitzero"`
	} `json:"seen"`
	HealedRowAt time.Time     `json:"healed_row_at,omitzero"`
	UndoneRowAt time.Time     `json:"undone_row_at,omitzero"`
	Told        string        `json:"told,omitempty"` // status|since of the episode whose audit row was written (contested, card missing)
	Proposal    *spanProposal `json:"proposal,omitempty"`
	ConsentTold int           `json:"consent_told,omitempty"` // the version of the update consent whose audit row was written
	ChangedTold string        `json:"changed_told,omitempty"` // the digest of the changed network files whose audit row was written
}

// spanProposal is the one attempt core made to set the saved card up again.
type spanProposal struct {
	Card   string    `json:"card"`
	Result string    `json:"result"` // done or refused
	Code   string    `json:"code,omitempty"`
	At     time.Time `json:"at"`
}

// mayPropose says whether core may ask the host for the saved card: no record of an attempt for it, or the attempt was refused because
// the card was not in the box and it is listed now (one attempt per appearance), or it ended in host_error (the host could not be reached)
// and ten minutes have passed. A person's save or Re-apply clears the record.
func (u spanUpkeep) mayPropose(saved string, st api.NetState, now time.Time) bool {
	p := u.Proposal
	if p == nil || p.Card != saved {
		return true
	}
	if p.Result == proposalRefused && p.Code == upkeepHostError { // the host could not be reached for a while: slowly, again
		return now.Sub(p.At) >= upkeepHostRetry
	}
	return p.Result == proposalRefused && p.Code == upkeepIfaceUnknown && slices.ContainsFunc(cardsOf(st), func(c api.NetInterface) bool { return c.Name == saved })
}

// spanOSView is span_os of GET /core/network: the one thing a person needs to know about the SPAN port and the one thing they can do.
type spanOSView struct {
	Status string  `json:"status"`
	Reason *string `json:"reason"`
	Card   *string `json:"card"`
	MAC    *string `json:"mac"`
	Since  *string `json:"since"`
	Owner  *string `json:"owner"`
	Action *string `json:"action"`
}

// upkeepView is what the page says of the host's upkeep (null: nothing to say: an older host, a box the host manages, SPAN not saved on, or
// nothing is wrong). saved is the card the person saved.
func upkeepView(st api.NetState, sp SpanSettings, saved string, up spanUpkeep, now time.Time) *spanOSView {
	so := st.SpanOS
	if so == nil {
		return nil
	}
	v := &spanOSView{Status: so.Status, Reason: strOrNil(so.Reason), Card: strOrNil(so.Card), MAC: strOrNil(so.MAC), Since: strOrNil(so.Since), Owner: strOrNil(so.Owner)}
	act := func(a string) *spanOSView { v.Action = strOrNil(a); return v }
	switch so.Status {
	case api.NetSpanOSNone:
		if !sp.Enabled || saved == "" {
			return nil
		}
		v.Card, v.MAC, v.Since, v.Reason = &saved, nil, nil, nil
		p := up.Proposal
		switch {
		case p == nil || p.Card != saved:
			v.Status = "restoring"
			return v
		case p.Result == proposalDone:
			return nil // the box was told; if it still reports nothing, there is nothing more to say
		case p.Code == upkeepIfaceUnknown:
			v.Status = "card_missing"
			return act(spanActChooseCard)
		case p.Code == CodeSpanNotApplied:
			v.Status, v.Reason = "blocked", strOrNil("not_applied")
			return act(spanActReapply)
		case p.Code == CodeSpanNeedsChoice:
			v.Status, v.Reason = "blocked", strOrNil(api.NetSpanReasonNeedsChoice)
			return act(spanActReapply)
		case p.Code == upkeepHostError:
			v.Status, v.Reason = "blocked", strOrNil(upkeepHostError) // not the box's refusal: it could not be asked, and it is asked again
			return act(spanActReapply)
		}
		v.Status = "blocked"
		if c := cardNamed(st, saved); c != nil && c.SpanBlock != "" {
			v.Reason = strOrNil(c.SpanBlock)
			return act(spanActChooseCard)
		}
		v.Reason = strOrNil("not_applied") // a refusal that names no card problem: trying again is what a person can do
		return act(spanActReapply)
	case api.NetSpanOSOK:
		return v
	case api.NetSpanOSHealed:
		if t, err := time.Parse(time.RFC3339, so.Since); err == nil && now.Sub(t) >= upkeepHealedFor {
			v.Status = api.NetSpanOSOK
		}
		return v
	case api.NetSpanOSCardMissing:
		if saved != "" {
			v.Card = &saved
		}
		return act(spanActChooseCard)
	case api.NetSpanOSReleased:
		if saved != "" {
			v.Card = &saved
		}
		return act(spanActManageAgain)
	case api.NetSpanOSBlocked:
		switch so.Reason {
		case "not_applied", api.NetSpanReasonNeedsChoice:
			return act(spanActReapply)
		case api.SpanBlockRoleVM, api.SpanBlockRoleContainer:
			return act(spanActUseAnyway)
		case "edited", "newer_file", api.SpanBlockNetworkManager, api.SpanBlockNoNetworkd,
			// these clear by themselves, or need nothing a person can do here: the text says why
			api.NetSpanReasonConsent, api.NetSpanReasonNoReference, api.NetSpanReasonOwnerUnknown, api.NetSpanReasonRuleIneffective:
			return v
		}
		return act(spanActChooseCard)
	case api.NetSpanOSContested:
		return act(spanActTakeBack)
	case api.NetSpanOSHasAddress:
		return act(spanActChooseCard)
	}
	return nil
}

func (h *NetworkHandlers) loadUpkeep(ctx context.Context) spanUpkeep {
	var up spanUpkeep
	if err := loadSetting(ctx, h.db, keyNetSpanUpkeep, &up); err != nil {
		h.log.WarnContext(ctx, "core: the SPAN upkeep record is not readable; starting it again", "error", err)
		return spanUpkeep{}
	}
	return up
}

// savedCard is the card the person saved for SPAN: the one stored with the settings, else (a setting from before the card was kept)
// the card the sensor was told, else the one the host reports.
func (h *NetworkHandlers) savedCard(ctx context.Context, st api.NetState, sp SpanSettings) string {
	if sp.Interface != "" {
		return sp.Interface
	}
	if h.sensor != nil {
		if iface, span, err := h.sensor.SpanPort(ctx); err == nil && span && iface != "" {
			return iface
		}
	}
	return spanIface(st)
}

// setProposal stores what core knows of the SPAN card's setup after a person's save or Re-apply: the card is set up as saved (done, so the
// upkeep does not ask for it again while the host has not looked yet), or nothing is known (nil: the upkeep may propose the saved card if it
// is lost). Caller holds h.mu.
func (h *NetworkHandlers) setProposal(ctx context.Context, p *spanProposal) {
	h.upkeepTry = upkeepTry{}
	up := h.loadUpkeep(ctx)
	if p == nil && up.Proposal == nil {
		return
	}
	up.Proposal = p
	if err := h.db.Write(ctx, func(tx *sql.Tx) error { return putSettingTx(ctx, tx, keyNetSpanUpkeep, up, h.now(), "system") }); err != nil {
		h.log.WarnContext(ctx, "core: could not keep the SPAN upkeep record", "error", err)
	}
}

// upkeepTry is the state of the retries after a transient failure; it is not kept (a restart simply tries again).
type upkeepTry struct {
	card  string
	at    time.Time
	fails int
}

// upkeepRows are the audit rows of one look, written with the record in one transaction so a restart does not write them twice.
type upkeepRows []audit.Entry

func (r *upkeepRows) add(action, detail string) {
	*r = append(*r, audit.Entry{User: "system", Action: action, Target: "SPAN capture", Detail: detail})
}

// SpanTick is the job of the upkeep. It always returns nil: nothing here is worth an error in the job list, and a failed read of the host
// leaves everything as it is.
func (h *NetworkHandlers) SpanTick(ctx context.Context) error {
	if h == nil || h.host == nil {
		return nil
	}
	leave, ok := h.gate.Enter()
	if !ok {
		return nil
	}
	defer leave()
	if !h.mu.TryLock() {
		return nil // a person's change is running
	}
	defer h.mu.Unlock()
	st, err := h.state(ctx, false)
	if err != nil {
		if h.upkeepDown.CompareAndSwap(false, true) {
			h.log.WarnContext(ctx, "core: the SPAN upkeep cannot read the host; it does nothing until it can", "error", err)
		}
		return nil
	}
	h.upkeepDown.Store(false)
	h.noteConsent(ctx, st)
	h.noteChanged(ctx, st)
	if st.SpanOS == nil {
		return nil // a box the host manages, or an older host
	}
	sp, err := h.SpanSettings(ctx)
	if err != nil {
		h.log.WarnContext(ctx, "core: the SPAN upkeep cannot read the SPAN settings", "error", err)
		return nil
	}
	saved := h.savedCard(ctx, st, sp)
	up := h.loadUpkeep(ctx)
	before, _ := json.Marshal(up)
	var rows upkeepRows
	so := *st.SpanOS
	now := h.now()
	switch {
	case so.Status == api.NetSpanOSNone && sp.Enabled && saved != "" && st.Pending == nil && up.mayPropose(saved, st, now):
		h.propose(ctx, st, sp, saved, &up, &rows)
	case (so.Status == api.NetSpanOSOK || so.Status == api.NetSpanOSHealed) && sp.Enabled && so.Card != "":
		h.followHost(ctx, so.Card, sp)
	}
	if so.Status != api.NetSpanOSNone && up.Proposal != nil && up.Proposal.Result == proposalDone {
		up.Proposal = nil // the host has looked: done meant only "do not ask again before it does", so a later loss is proposed afresh
	}
	episodes(so, &up, now, &rows)
	after, _ := json.Marshal(up)
	if len(rows) == 0 && string(before) == string(after) {
		return nil
	}
	if err := h.db.Write(ctx, func(tx *sql.Tx) error {
		for _, e := range rows {
			if err := h.audit.Append(ctx, tx, e); err != nil {
				return err
			}
		}
		return putSettingTx(ctx, tx, keyNetSpanUpkeep, up, now, "system")
	}); err != nil {
		h.log.WarnContext(ctx, "core: could not keep the SPAN upkeep record", "error", err)
	}
	return nil
}

// followHost makes the sensor and the saved name follow the card the host keeps the setting on (a renamed card the host found by its
// address): the sensor listens there, and the card is saved under its name now, so a later proposal never names an old one.
func (h *NetworkHandlers) followHost(ctx context.Context, card string, sp SpanSettings) {
	if sp.Interface != card {
		sp.Interface = card
		if err := h.db.Write(ctx, func(tx *sql.Tx) error { return putSettingTx(ctx, tx, keyNetSpan, sp, h.now(), "system") }); err != nil {
			h.log.WarnContext(ctx, "core: could not save the name of the SPAN card", "error", err)
			return
		}
	}
	if err := h.syncSensor(ctx, "system", card, sp, false); err != nil {
		h.log.DebugContext(ctx, "core: the sensor could not be told the SPAN card", "error", err)
	}
}

// propose asks the host for the saved card once. Definitive answers are kept (and never asked again); transient ones are tried again
// after a minute, and ten in a row become a refusal.
func (h *NetworkHandlers) propose(ctx context.Context, st api.NetState, sp SpanSettings, saved string, up *spanUpkeep, rows *upkeepRows) {
	now := h.now()
	refuse := func(code string) {
		up.Proposal = &spanProposal{Card: saved, Result: proposalRefused, Code: code, At: now}
		h.upkeepTry = upkeepTry{}
		rows.add("network.span_restore_failed", fmt.Sprintf("%s: the box could not set up its SPAN port again (%s)", saved, code))
	}
	if !slices.ContainsFunc(cardsOf(st), func(c api.NetInterface) bool { return c.Name == saved }) {
		refuse(upkeepIfaceUnknown)
		return
	}
	if t := h.upkeepTry; t.card == saved && now.Sub(t.at) < upkeepRetryAfter {
		return
	}
	fresh, err := h.state(ctx, true) // the last look before the call: the host may have caught up by itself
	if err != nil || fresh.SpanOS == nil || fresh.SpanOS.Status != api.NetSpanOSNone || fresh.Pending != nil {
		return
	}
	id, err := newRequestID()
	if err != nil {
		return
	}
	err = h.applySpan(ctx, id, "system", saved, spanHow{proposal: true})
	if err == nil {
		up.Proposal = &spanProposal{Card: saved, Result: proposalDone, At: now}
		h.upkeepTry = upkeepTry{}
		rows.add("network.span_restored", fmt.Sprintf("%s: the box set its SPAN port up again, as saved", saved))
		if serr := h.syncSensor(ctx, "system", saved, sp, true); serr != nil {
			h.log.WarnContext(ctx, "core: could not tell the sensor about the SPAN port", "error", serr)
		}
		return
	}
	if ae, ok := apierr.As(err); ok && definitiveSpanRefusal[ae.Code] {
		refuse(ae.Code)
		return
	}
	t := &h.upkeepTry
	if t.card != saved {
		*t = upkeepTry{card: saved}
	}
	t.at, t.fails = now, t.fails+1
	h.log.InfoContext(ctx, "core: the box did not take the SPAN card yet; trying again later", "failures", t.fails, "error", err)
	if t.fails >= upkeepTransient {
		refuse(upkeepHostError)
	}
}

// definitiveSpanRefusal are the answers of net.span that a second try would not change.
var definitiveSpanRefusal = map[string]bool{
	CodeBadInterface: true, CodeSpanCardInUse: true, CodeSpanHasAddress: true, CodeSpanNotPhysical: true,
	CodeSpanBackendUnsupp: true, CodeSpanNetworkManaged: true, CodeSpanNotApplied: true, CodeSpanNeedsChoice: true,
}

// episodes writes the audit rows of what the host's upkeep did (at most one per episode, and never again after a restart: the record
// of what was seen is kept). There is no host event to read: an episode is a change of (status, since, card), and the host moves since
// at every write of the upkeep.
func episodes(so api.NetSpanOS, up *spanUpkeep, now time.Time, rows *upkeepRows) {
	cur := struct{ s, t, c string }{so.Status, so.Since, so.Card}
	fresh := up.Seen.Status != cur.s || up.Seen.Since != cur.t || up.Seen.Card != cur.c
	if fresh {
		up.Seen.Status, up.Seen.Since, up.Seen.Card, up.Seen.At = cur.s, cur.t, cur.c, now
	}
	key := so.Status + "|" + so.Since
	quiet := func(last time.Time) bool { return last.IsZero() || now.Sub(last) > upkeepRowGap }
	switch {
	case so.Status == api.NetSpanOSHealed && fresh && quiet(up.HealedRowAt):
		up.HealedRowAt = now
		rows.add("network.span_healed", so.Card+": the box put its SPAN port setting back")
	case so.Status == api.NetSpanOSBlocked && so.Reason == "not_applied" && fresh && quiet(up.UndoneRowAt):
		up.UndoneRowAt = now
		rows.add("network.span_heal_undone", so.Card+": the box put its SPAN port setting back, saw it cost the box its own connection, and undid it")
	case so.Status == api.NetSpanOSContested && up.Told != key:
		up.Told = key
		rows.add("network.span_contested", so.Card+": something keeps removing the SPAN port setting; the box stopped putting it back")
	case so.Status == api.NetSpanOSCardMissing && up.Told != key && now.Sub(up.Seen.At) >= upkeepMissingWait:
		up.Told = key
		rows.add("network.span_card_missing", "the card the box listens on for mirrored traffic is not in the box")
	}
}

// CodeSpanNotSaved and CodeSpanCardMissing are the refusals of Re-apply.
const (
	CodeSpanNotSaved    = "span_not_saved"
	CodeSpanCardMissing = "span_card_missing"
)

// CorePostCoreNetworkSpanReapply implements POST /core/network/span/reapply (admin): set the saved SPAN card up on the box again now. It is
// also how a person takes back control after the box stopped putting the setting back (contested), manages a released card again, and
// (anyway) uses a card that a virtual machine or a container network uses. net.span starts the host's count over.
func (h *NetworkHandlers) CorePostCoreNetworkSpanReapply(ctx context.Context, req oas.OptCorePostCoreNetworkSpanReapplyReq) (*oas.CorePostCoreNetworkSpanReapplyOK, error) {
	c, err := callerOf(ctx, h.auth)
	if err != nil {
		return nil, err
	}
	if err := h.needHost(); err != nil {
		return nil, err
	}
	anyway := req.IsSet() && req.Value.Anyway.Or(false)
	h.mu.Lock()
	defer h.mu.Unlock()
	st, err := h.state(ctx, true)
	if err != nil {
		return nil, err
	}
	sp, err := h.SpanSettings(ctx)
	if err != nil {
		return nil, err
	}
	saved := h.savedCard(ctx, st, sp)
	card := cardNamed(st, saved)
	switch {
	case !sp.Enabled || saved == "":
		return nil, apierr.New(409, CodeSpanNotSaved, "SPAN capture is not saved on, so there is nothing to set up again.")
	case spanByApply(st):
		return nil, apierr.New(409, CodeSpanNetworkManaged, "On this box the SPAN card is set together with the rest of the box's network, so there is nothing to set up again here.")
	case card == nil:
		return nil, apierr.New(409, CodeSpanCardMissing, fmt.Sprintf("%s is not in the box. Choose another card.", saved))
	case st.Pending != nil:
		return nil, errChangePending()
	case anyway && !api.SpanBlockAnywayAllowed(card.SpanBlock):
		return nil, apierr.New(409, CodeSpanCardInUse, fmt.Sprintf("%s cannot be used anyway: only a card that a virtual machine or a container network uses can.", saved))
	}
	detail := saved
	if anyway {
		detail += " (anyway)"
	}
	err = h.act(ctx, c, "network.span_reapply", "SPAN capture", detail, func(ctx context.Context, id, actor string) error {
		if err := h.applySpan(ctx, id, actor, saved, spanHow{anyway: anyway}); err != nil {
			return err
		}
		h.setProposal(ctx, &spanProposal{Card: saved, Result: proposalDone, At: h.now()})
		if err := h.syncSensor(ctx, c.Email, saved, sp, true); err != nil {
			h.log.WarnContext(ctx, "core: could not tell the sensor about the SPAN port", "error", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	v, err := h.view(ctx, true)
	if err != nil {
		return nil, err
	}
	return asOAS[oas.CorePostCoreNetworkSpanReapplyOK](v)
}

// CorePostCoreNetworkSpanRelease implements POST /core/network/span/release (admin): Stop managing. The host removes the settings it wrote
// for the SPAN card and puts back what it replaced, and keeps nothing for the card until Re-apply. Capture is not touched: the sensor
// keeps listening on the card and the saved choice stays, so Manage this card again needs no new choice. Core does not propose the card
// while the host says released (propose acts only on none).
func (h *NetworkHandlers) CorePostCoreNetworkSpanRelease(ctx context.Context) (*oas.CorePostCoreNetworkSpanReleaseOK, error) {
	c, err := callerOf(ctx, h.auth)
	if err != nil {
		return nil, err
	}
	if err := h.needHost(); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st, err := h.state(ctx, true)
	if err != nil {
		return nil, err
	}
	sp, err := h.SpanSettings(ctx)
	if err != nil {
		return nil, err
	}
	saved := h.savedCard(ctx, st, sp)
	switch {
	case spanByApply(st):
		return nil, apierr.New(409, CodeSpanNetworkManaged, "On this box the SPAN card is set together with the rest of the box's network, so there is nothing to stop managing here.")
	case st.Pending != nil:
		return nil, errChangePending()
	}
	err = h.act(ctx, c, "network.span_released", "SPAN capture", saved, func(ctx context.Context, id, actor string) error {
		if err := h.applyRelease(ctx, id, actor); err != nil {
			return err
		}
		h.setProposal(ctx, nil) // a later proposal starts from nothing; none is made while the host says released
		return nil
	})
	if err != nil {
		return nil, err
	}
	v, err := h.view(ctx, true)
	if err != nil {
		return nil, err
	}
	return asOAS[oas.CorePostCoreNetworkSpanReleaseOK](v)
}

// ---- the one-time notice that an update made the box keep its network cards ----

const (
	keyNetConsentSeen = "core_network_consent_seen" // the version of the consent an administrator dismissed the notice for (JSON int)
	consentViaUpdate  = api.NetConsentUpdate
)

// consentSeen is the version of the box's network consent an administrator dismissed the notice for; 0 = none.
func (h *NetworkHandlers) consentSeen(ctx context.Context) int {
	var v int
	if err := loadSetting(ctx, h.db, keyNetConsentSeen, &v); err != nil {
		h.log.WarnContext(ctx, "core: the network notice record is not readable", "error", err)
	}
	return v
}

// updateNotice says whether the page shows the notice: the consent came with an update and its version was not dismissed yet.
func (h *NetworkHandlers) updateNotice(ctx context.Context, st api.NetState) bool {
	c := st.Consent
	return c != nil && c.Via == consentViaUpdate && h.consentSeen(ctx) < max(c.V, 1)
}

// noteConsent writes the one audit row of an update that brought the network management, once per consent version (kept in the upkeep
// record, so a restart writes none twice). No email or chat message goes with it, and it names no card.
func (h *NetworkHandlers) noteConsent(ctx context.Context, st api.NetState) {
	c := st.Consent
	if c == nil || c.Via != consentViaUpdate {
		return
	}
	ver := max(c.V, 1)
	up := h.loadUpkeep(ctx)
	if up.ConsentTold >= ver {
		return
	}
	up.ConsentTold = ver
	if err := h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.audit.Append(ctx, tx, audit.Entry{User: "system", Action: "network.management_on_by_update", Target: "Box network",
			Detail: "an update made Vedette manage this box's network; nothing in it changed"}); err != nil {
			return err
		}
		return putSettingTx(ctx, tx, keyNetSpanUpkeep, up, h.now(), "system")
	}); err != nil {
		h.log.WarnContext(ctx, "core: could not keep the network notice record", "error", err)
	}
}

// CorePostCoreNetworkNoticeDismiss implements POST /core/network/notice/dismiss (admin): the update notice is not shown again.
func (h *NetworkHandlers) CorePostCoreNetworkNoticeDismiss(ctx context.Context) (*oas.CorePostCoreNetworkNoticeDismissOK, error) {
	c, err := callerOf(ctx, h.auth)
	if err != nil {
		return nil, err
	}
	if err := h.needHost(); err != nil {
		return nil, err
	}
	st, err := h.state(ctx, false)
	if err != nil {
		return nil, err
	}
	ver := 1
	if st.Consent != nil {
		ver = max(st.Consent.V, 1)
	}
	if err := h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		return putSettingTx(ctx, tx, keyNetConsentSeen, ver, h.now(), c.Email)
	}); err != nil {
		return nil, err
	}
	v, err := h.view(ctx, false)
	if err != nil {
		return nil, err
	}
	return asOAS[oas.CorePostCoreNetworkNoticeDismissOK](v)
}
