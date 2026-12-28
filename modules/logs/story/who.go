package story

import (
	"net/netip"
	"strings"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// linkAdmin is the kind of link of an administrator session: whom a line without account on its source is given to.
const linkAdmin = "admin"

// actor is who is behind a row.
type actor struct {
	key      string
	addr     netip.Addr // where the person came from; through a VPN, the address outside
	computer netip.Addr // the office address a VPN gave the person
	who      string     // the account as the rules compare it
	account  string     // as it is written
	hidden   bool       // the address is one many people come from
	two      bool       // two sessions fit the line: neither is taken
}

// linkAddr is the address of a link key or value.
func linkAddr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// attribute says who is behind a row, and keeps the sessions and VPN addresses the row shows. It fills the account of a line that has none
// from the one live administrator session of its source.
func (e *Engine) attribute(r *Row) actor {
	at := r.At
	r.From, r.Assigned = r.From.Unmap().WithZone(""), r.Assigned.Unmap().WithZone("")
	var out actor
	if r.Who == "" && !r.From.IsValid() && isChange(r.Type) {
		var found *Link
		for _, l := range e.liveLinks(groupKey{linkAdmin, r.SourceID}, at, adminLife) {
			if found != nil && found.Who != l.Who {
				out.two, found = true, nil
				break
			}
			found = l
		}
		if found != nil {
			r.Account, r.Who = found.Who, found.Who
		}
	}
	switch {
	case r.Type == signature.EventSignin && r.OK:
		e.signedIn(r)
	case r.Type == signature.EventSignout:
		e.signedOut(r)
	case r.Type == signature.EventSession:
		e.session(r)
	}

	out.who, out.account = r.Who, r.Account
	if r.From.IsValid() {
		out.addr = signature.ActorAddr(r.From)
	}
	// A sign-in is never given the address of an earlier one: it may be somebody else who signs in.
	if !r.From.IsValid() && r.Who != "" && r.Type != signature.EventSignin {
		group := groupKey{LinkSigned, r.SourceID + "|" + r.Who}
		// Devices seldom say that somebody left: a session with a line in the last hour is live, and one that was quiet for longer
		// counts only when there is no such.
		sessions := e.liveLinks(group, at, adminLife)
		if len(sessions) == 0 {
			sessions = e.liveLinks(group, at, signedLife)
		}
		switch len(sessions) {
		case 0:
		case 1:
			out.addr = sessions[0].Value
			e.refresh(sessions[0], at)
		default:
			out.two = true
		}
	}
	if out.addr.IsValid() {
		pool := out.addr
		if r.From.IsValid() {
			pool = r.From // an office address is one computer, also in IPv6
		}
		if v := e.link(LinkVPN, linkAddr(pool), at, signedLife); v != nil && r.Type != signature.EventSession {
			out.computer, out.addr = pool, v.Value
			if out.who == "" {
				out.who, out.account = v.Who, v.Who
			}
			e.refresh(v, at)
		}
	}
	if s := e.link(linkAdmin, r.SourceID+"|"+r.Who+"|"+linkAddr(actorAddr(r.From)), at, adminLife); s != nil && r.Who != "" {
		e.refresh(s, at)
	}
	switch {
	case out.addr.IsValid() && e.w.Shared(out.addr):
		out.hidden = true
		out.key = accountKey(out.who, r.SourceID)
	case out.addr.IsValid():
		out.key = "ip:" + out.addr.String()
	default:
		out.key = accountKey(out.who, r.SourceID)
	}
	return out
}

// actorAddr is signature.ActorAddr, or no address for none.
func actorAddr(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return a
	}
	return signature.ActorAddr(a)
}

func accountKey(who, source string) string {
	if who == "" {
		return "src:" + source
	}
	return "acct:" + who + "@" + source
}

// refresh keeps a link alive that a line came from.
func (e *Engine) refresh(l *Link, at time.Time) {
	if at.After(l.At) {
		c := *l
		c.At = at
		e.setLink(c, true)
	}
}

// signedIn keeps the sessions an accepted sign-in opens.
func (e *Engine) signedIn(r *Row) {
	if r.Who == "" {
		return
	}
	person := actorAddr(r.From)
	if r.From.IsValid() {
		from := linkAddr(person)
		e.setLink(Link{Kind: LinkSigned, Key: r.SourceID + "|" + r.Who + "|" + from, Value: person, Who: r.Who, SourceID: r.SourceID, At: r.At}, true)
		if r.Class == signature.ClassAdmin {
			e.setLink(Link{Kind: linkAdmin, Key: r.SourceID + "|" + r.Who + "|" + from, Value: person, Who: r.Who, SourceID: r.SourceID, At: r.At}, true)
		}
	}
	key := r.SourceID + "|" + r.Who
	if r.Class == signature.ClassVPN && r.From.IsValid() {
		e.vpnSeen.put(key, timedAddr{person, r.At})
		if p, ok := e.vpnWaits.get(key); ok && r.At.Sub(p.at) <= pairSpan {
			e.assign(p.a, person, r)
			e.vpnWaits.remove(key)
		}
	}
	if r.Assigned.IsValid() && r.From.IsValid() {
		e.assign(r.Assigned, person, r)
	}
}

// session reads the line that tells which office address a VPN session was given.
func (e *Engine) session(r *Row) {
	if r.Who == "" || !r.Assigned.IsValid() {
		return
	}
	key := r.SourceID + "|" + r.Who
	if r.From.IsValid() && e.public(r.From) {
		e.assign(r.Assigned, actorAddr(r.From), r)
		return
	}
	if v, ok := e.vpnSeen.get(key); ok && r.At.Sub(v.at) <= pairSpan {
		e.assign(r.Assigned, v.a, r)
		return
	}
	e.vpnWaits.put(key, timedAddr{r.Assigned, r.At})
}

// assign ties an office address to the person who got it, until it goes to somebody else.
func (e *Engine) assign(pool, outside netip.Addr, r *Row) {
	if e.public(pool) {
		return
	}
	since := r.At
	if old, ok := e.links.get(linkKey{LinkVPN, linkAddr(pool)}); ok {
		if old.Who == r.Who && old.Value == outside {
			since = old.Since
		} else {
			e.ended(old, r.At)
		}
	}
	e.setLink(Link{Kind: LinkVPN, Key: linkAddr(pool), Value: outside, Who: r.Who, SourceID: r.SourceID, At: r.At, Since: since}, true)
}

// ended keeps who had an office address until a time.
func (e *Engine) ended(l *Link, until time.Time) {
	if l.Kind == LinkVPN && !l.Since.IsZero() && !until.Before(l.Since) {
		e.setLink(Link{Kind: LinkWas, Key: l.Key + "|" + l.Since.UTC().Format(time.RFC3339Nano), Value: l.Value, Who: l.Who, SourceID: l.SourceID,
			At: until, Since: l.Since}, true)
	}
}

// hadThen is who had an office address of a VPN at a time: the session that is on, else the one that was on then; nil for nobody.
func (e *Engine) hadThen(pool netip.Addr, at time.Time) *Link {
	if v := e.link(LinkVPN, linkAddr(pool), at, signedLife); v != nil && !at.Before(v.Since) {
		return v
	}
	var found *Link
	for _, l := range e.groups[groupKey{LinkWas, linkAddr(pool)}] {
		if !at.Before(l.Since) && !at.After(l.At) && (found == nil || l.Since.After(found.Since)) {
			found = l
		}
	}
	return found
}

// signedOut ends the sessions of the account on the source, or the one of the address the line names.
func (e *Engine) signedOut(r *Row) {
	if r.Who == "" {
		return
	}
	group := r.SourceID + "|" + r.Who
	for _, kind := range []string{LinkSigned, LinkVPN} {
		for _, l := range e.liveLinks(groupKey{kind, group}, r.At, signedLife) {
			if !r.From.IsValid() || l.Value == actorAddr(r.From) || strings.HasSuffix(l.Key, linkAddr(r.From)) {
				e.ended(l, r.At)
				e.dropLink(l)
			}
		}
	}
	for _, l := range e.liveLinks(groupKey{linkAdmin, r.SourceID}, r.At, adminLife) {
		if l.Who == r.Who && (!r.From.IsValid() || l.Value == actorAddr(r.From)) {
			e.dropLink(l)
		}
	}
}
