package capture

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
)

// The short texts a device states about itself in a frame the engine already reads (the LLDP system description, the CDP software
// version, a few allow-listed mDNS TXT keys, the DHCP vendor class of a client's own request, the SSDP SERVER header of an on-link
// sender) go to core as "says" items: an observation item whose field is sensorlink.SaysFieldPrefix and the kind, about the MAC the
// text belongs to and no address. Core hands them to the inventory, which reads them against the Recog fingerprints to offer a person
// a suggestion; nothing that matches vulnerabilities reads them (sensor-passive INV-12). The engine only cleans, bounds and sends:
// it reads no fingerprint.

const (
	saysWindow     = time.Hour
	maxSaysKeys    = 16384 // (MAC, kind, text hash) sent within the hour
	maxSaysMACs    = 8192  // MACs with a count of the hour, mDNS senders and mDNS host names remembered
	saysPerMACHour = 12    // new texts one MAC may send in an hour, all kinds together
	// maxSaysLen: a text this long or longer may have been cut somewhere on its way (the inventory takes fewer than
	// observe.MaxSaysText bytes and treats a text at its cap as cut): it is counted and not sent.
	maxSaysLen    = observe.MaxSaysText - 1
	mdnsValueMax  = 80 // an mDNS TXT value is cut to this many bytes before it becomes "key=value"
	maxMDNSLabels = 16 // instance names remembered per mDNS sender (a printer announces six, a Mac about eight)
	maxMDNSAddrs  = 4  // host names an mDNS sender stated an address for, remembered per sender
	saysPruneGap  = time.Minute
)

// saysField is the field of an item that carries a text of kind k.
func saysField(k observe.SaysKind) observe.Field {
	return observe.Field(sensorlink.SaysFieldPrefix + string(k))
}

// isSays reports whether f is the field of a says item.
func isSays(f observe.Field) bool { return strings.HasPrefix(string(f), sensorlink.SaysFieldPrefix) }

// spare reports whether f is the field of an item that is queued, dropped first and sent again like a text: a says item or a root
// device's LOCATION (upnploc.go).
func spare(f observe.Field) bool { return isSays(f) || isLocation(f) }

type saysKey struct {
	m    mac
	kind observe.SaysKind
	h    uint64
}

type hourCount struct {
	start int64 // unix nanoseconds, as every time of the says state (8 bytes, not a time.Time's 24)
	n     int
}

// within says a time of the state (unix nanoseconds, 0: never) is within the hour before now.
func within(at int64, now time.Time) bool { return at != 0 && now.UnixNano()-at < int64(saysWindow) }

// stamped is a hashed name (a host or an instance name, saysState.hash) and when it was last heard.
type stamped struct {
	h  uint64
	at int64
}

// hostAddr is a host name an mDNS sender stated an A record for, and when last at its own address and at another one.
type hostAddr struct {
	h            uint64
	own, foreign int64
}

// mdnsSender is what one MAC's mDNS records said within the hour, in a fixed size (about 400 bytes, no pointer to grow): the distinct
// host names its SRV records named (two kept: two make it a proxy), the host names it stated an address for, when one of its SRV
// hosts was last stated at another machine's address and never at its own (relayed), and the instances whose SRV named its one host.
type mdnsSender struct {
	hosts   [2]stamped
	addrs   [maxMDNSAddrs]hostAddr
	relayed int64
	labels  [maxMDNSLabels]stamped
}

// hostOwner is the MAC whose SRV records last named a host name, and when a second MAC named it too (0: never).
type hostOwner struct {
	m            mac
	at, conflict int64
}

// saysState is the bounded memory of the says: what was sent within the hour, each MAC's count of the hour, the mDNS senders and
// host names, and the evidence of who forwards SSDP. Each map holds at most its bound; when full, entries older than the hour are
// pruned (at most once a minute) and a new entry that still finds no room is refused, counted, and fails closed. Names are kept as
// keyed hashes, never as text.
type saysState struct {
	seed      maphash.Seed
	sent      map[saysKey]int64
	perMAC    map[mac]hourCount
	mdns      map[mac]*mdnsSender
	hosts     map[uint64]hostOwner
	arpOnLink map[mac]int64      // MACs heard as the ARP sender of an on-link address (a router's LAN face is one), and when
	arpFull   int64              // when arpOnLink had no room: until an hour after, no off-link SSDP is read
	offLink   map[mac]offLinkSrc // the off-link source addresses each MAC's frames carried
	prunedAt  map[string]time.Time
}

// offLinkSrc is the off-link source address a MAC's frames last carried, and when another one was last seen (0: never).
type offLinkSrc struct {
	ip        netip.Addr
	at, multi int64
}

func newSaysState() saysState {
	return saysState{seed: maphash.MakeSeed(), sent: map[saysKey]int64{}, perMAC: map[mac]hourCount{}, mdns: map[mac]*mdnsSender{},
		hosts: map[uint64]hostOwner{}, arpOnLink: map[mac]int64{}, offLink: map[mac]offLinkSrc{}, prunedAt: map[string]time.Time{}}
}

// hash is the keyed hash a name is kept as.
func (s *saysState) hash(name string) uint64 { return maphash.String(s.seed, name) }

// pruneDue says whether the map named which may be scanned for old entries now: at most once a minute, so a flood of new keys does
// not turn every frame into a scan of the whole map.
func (s *saysState) pruneDue(which string, now time.Time) bool {
	if t, ok := s.prunedAt[which]; ok && now.Sub(t) < saysPruneGap && !now.Before(t) {
		return false
	}
	s.prunedAt[which] = now
	return true
}

func (s *saysState) key(m mac, kind observe.SaysKind, text string) saysKey {
	return saysKey{m: m, kind: kind, h: s.hash(text)}
}

// spend takes one of m's new texts of the hour; false when the hour's are used up or there is no room to count m.
func (s *saysState) spend(m mac, now time.Time) bool {
	c, ok := s.perMAC[m]
	if !ok && len(s.perMAC) >= maxSaysMACs {
		if s.pruneDue("macs", now) {
			for k, v := range s.perMAC {
				if !within(v.start, now) {
					delete(s.perMAC, k)
				}
			}
		}
		if len(s.perMAC) >= maxSaysMACs {
			return false
		}
	}
	if !within(c.start, now) {
		c = hourCount{start: now.UnixNano()}
	}
	if c.n >= saysPerMACHour {
		return false
	}
	c.n++
	s.perMAC[m] = c
	return true
}

// mark remembers that k was sent at now; a full map forgets what is older than the hour, and everything when that is not enough (a
// text sent again is harmless: core and the inventory keep one row per text).
func (s *saysState) mark(k saysKey, now time.Time) {
	if _, ok := s.sent[k]; !ok && len(s.sent) >= maxSaysKeys {
		for x, t := range s.sent {
			if !within(t, now) {
				delete(s.sent, x)
			}
		}
		if len(s.sent) >= maxSaysKeys {
			clear(s.sent)
		}
	}
	s.sent[k] = now.UnixNano()
}

// say queues what device m stated about itself, a text of kind, after cleaning it by whole lines (observe.SaysLines). The caller has
// already applied the exclusion rules (INV-7) and the attribution rule of its protocol.
func (e *Engine) say(now time.Time, m mac, kind observe.SaysKind, raw string) {
	if !m.usable() || e.own(m, netip.Addr{}) {
		return
	}
	text, cut := observe.SaysLines(raw)
	if cut || len(text) >= maxSaysLen {
		e.drop("says_too_long")
		return
	}
	if text == "" {
		return
	}
	k := e.says.key(m, kind, text)
	if within(e.says.sent[k], now) {
		return
	}
	// The gate of add: a MAC the book holds back gets neither its text queued nor the text marked as sent, so it goes out with the
	// device's first rows once the MAC is let in.
	switch e.book.admit(m, now) {
	case admitKnown, admitNew:
	case admitWait:
		e.drop("new_macs_unconfirmed")
		return
	default:
		e.drop("new_macs_dropped")
		return
	}
	// A full queue makes room by dropping a queued text, never an observation: with no text in it, this one is not queued (and not
	// marked, so it goes when it is heard again).
	if len(e.obs) >= maxPending && e.saysQueued == 0 {
		e.drop("observations_dropped")
		return
	}
	if !e.says.spend(m, now) {
		e.drop("says_budget")
		return
	}
	e.says.mark(k, now)
	if len(e.obs) >= maxPending {
		e.discardOldest(1) // a queued text: saysQueued > 0
	}
	e.obs = append(e.obs, observe.Observation{AssetHint: observe.AssetHint{MAC: m.String()}, Field: saysField(kind), Value: text,
		Source: observe.Passive, SeenAt: now})
	e.saysQueued++
}

// forgetSays forgets that a queued text was sent, so it may be offered again (a failed or refused delivery, a discarded item).
func (e *Engine) forgetSays(o observe.Observation) {
	m, ok := parseMAC(o.AssetHint.MAC)
	if !ok {
		return
	}
	delete(e.says.sent, saysKey{m: m, kind: observe.SaysKind(strings.TrimPrefix(string(o.Field), sensorlink.SaysFieldPrefix)), h: e.says.hash(o.Value)})
}

// ---- mDNS: whose TXT records are whose ----

// mdnsSaysKeys are the TXT keys read as says, per service: the ones Recog's mDNS fingerprints and the printer rows read, each a
// device's maker, model or system. Any other key (ids, names, locations, keys, addresses, URLs) is never read into a value; the key
// is written as here, whatever its case on the wire.
var (
	printerSaysKeys = []string{"ty", "product", "usb_MFG", "usb_MDL", "mfg", "mdl"}
	mdnsSaysKeys    = map[string][]string{
		"_device-info._tcp": {"model", "osxvers"},
		"_airplay._tcp":     {"model"},
		"_raop._tcp":        {"am"},
		"_googlecast._tcp":  {"md"}, "_hap._tcp": {"md"}, "_homekit._tcp": {"md"},
		"_ipp._tcp": printerSaysKeys, "_ipps._tcp": printerSaysKeys, "_printer._tcp": printerSaysKeys,
		"_pdl-datastream._tcp": printerSaysKeys, "_uscan._tcp": printerSaysKeys, "_scanner._tcp": printerSaysKeys,
	}
)

// mdnsInstance splits a lower-case DNS-SD instance name ("brother dcp-t720dw._ipp._tcp.local") into the instance and the service
// ("_ipp._tcp").
func mdnsInstance(name string) (inst, svc string, ok bool) {
	rest, ok := strings.CutSuffix(name, ".local")
	if !ok {
		return "", "", false
	}
	i := strings.LastIndexByte(rest, '.')
	if i <= 0 || (rest[i+1:] != "_tcp" && rest[i+1:] != "_udp") {
		return "", "", false
	}
	j := strings.LastIndexByte(rest[:i], '.')
	if j <= 0 || !strings.HasPrefix(rest[j+1:i], "_") {
		return "", "", false
	}
	return rest[:j], rest[j+1:], true
}

// mdnsOwner is what an mDNS sender's records of the hour (this message's included) say about the TXT records it sends.
type mdnsOwner struct {
	// held: the book holds the sender back (INV-6): nothing of it is remembered, and nothing it states is read now.
	held bool
	// proxy: its SRV records named more than one host, or it stated the address of one of its SRV hosts as another machine's and
	// never as its own, within the hour. An avahi reflector repeating another network's services, a Bonjour Sleep Proxy answering for
	// a sleeping Mac, a CUPS server sharing printers all name hosts that are not the sender: nothing it says is about itself.
	proxy bool
	// conflict: another MAC named the sender's one host within the hour (a host repeated from elsewhere, or one machine heard on two cards).
	conflict bool
}

// mdnsSRV reads the SRV records of a message: the instance each one is for and the host name it points at.
func mdnsSRV(msg dnsMessage) (inst, host []string) {
	for _, r := range msg.records {
		if r.rtype != dnsTypeSRV || len(r.data) < 7 {
			continue
		}
		i, _, ok := mdnsInstance(strings.ToLower(r.name))
		if !ok {
			continue
		}
		target, _, err := readName(msg.raw, r.off+6) // priority, weight and port come first
		target = strings.TrimSuffix(strings.ToLower(target), ".")
		if err != nil || target == "" {
			continue
		}
		inst, host = append(inst, i), append(host, target)
	}
	return inst, host
}

// mdnsOwnerOf records the SRV and A records of a message from m (sent from src) and says whether m speaks for itself. The memory of
// a sender is made only for a MAC the book lets in (a flood of forged MACs costs the book's budget, not this memory); a MAC that
// cannot be remembered (the map is full of the hour's) counts as a proxy: nothing it says is read until there is room.
func (e *Engine) mdnsOwnerOf(m mac, msg dnsMessage, src netip.Addr, now time.Time) mdnsOwner {
	st := &e.says
	insts, hosts := mdnsSRV(msg)
	type aRec struct {
		h   uint64
		own bool
	}
	var as []aRec
	for _, r := range msg.records {
		if r.rtype == dnsTypeA && len(r.data) == 4 {
			as = append(as, aRec{st.hash(strings.TrimSuffix(strings.ToLower(r.name), ".")), netip.AddrFrom4([4]byte(r.data)) == src.Unmap()})
		}
	}
	s, ok := st.mdns[m]
	if !ok {
		if len(insts) == 0 && len(as) == 0 {
			return mdnsOwner{} // nothing to remember: not a proxy, and no TXT of it is paired (paired)
		}
		switch e.book.admit(m, now) {
		case admitKnown, admitNew:
		default:
			return mdnsOwner{held: true}
		}
		if len(st.mdns) >= maxSaysMACs && st.pruneDue("mdns", now) {
			for k, v := range st.mdns {
				if v.expired(now) {
					delete(st.mdns, k)
				}
			}
		}
		if len(st.mdns) >= maxSaysMACs {
			return mdnsOwner{proxy: true}
		}
		s = &mdnsSender{}
		st.mdns[m] = s
	}
	conflict := false
	hh := make([]uint64, len(hosts))
	for i, h := range hosts {
		hh[i] = st.hash(h)
		s.note(hh[i], now)
		if e.noteHostOwner(m, hh[i], now) {
			conflict = true
		}
	}
	for _, a := range as {
		s.noteAddr(a.h, a.own, now)
	}
	if s.relays(now) {
		s.relayed = now.UnixNano()
	}
	one, proxy := s.host(now)
	if proxy || within(s.relayed, now) {
		return mdnsOwner{proxy: true}
	}
	if o, ok := st.hosts[one]; one != 0 && (!ok || within(o.conflict, now)) {
		conflict = true // conflicted within the hour, or not remembered (no room): fail closed
	}
	for i, h := range hh {
		if h == one {
			s.remember(st.hash(insts[i]), now)
		}
	}
	return mdnsOwner{conflict: conflict}
}

// noteHostOwner records that m's SRV named host h at now and reports whether another MAC named it within the hour.
func (e *Engine) noteHostOwner(m mac, h uint64, now time.Time) bool {
	st := &e.says
	o, ok := st.hosts[h]
	if !ok {
		if len(st.hosts) >= maxSaysMACs && st.pruneDue("hosts", now) {
			for k, v := range st.hosts {
				if !within(v.at, now) {
					delete(st.hosts, k)
				}
			}
		}
		if len(st.hosts) >= maxSaysMACs {
			return true
		}
		st.hosts[h] = hostOwner{m: m, at: now.UnixNano()}
		return false
	}
	if o.m != m && within(o.at, now) {
		o.conflict = now.UnixNano()
	}
	o.m, o.at = m, now.UnixNano()
	st.hosts[h] = o
	return within(o.conflict, now)
}

// oldest is the slot (of n, last heard at(i)) to write a new name in: a free or stale one, else the least recently heard.
func oldest(n int, at func(i int) int64, now time.Time) int {
	slot := 0
	for i := range n {
		if !within(at(i), now) {
			return i
		}
		if at(i) < at(slot) {
			slot = i
		}
	}
	return slot
}

// note records that the sender's SRV named host h at now.
func (s *mdnsSender) note(h uint64, now time.Time) {
	for i := range s.hosts {
		if within(s.hosts[i].at, now) && s.hosts[i].h == h {
			s.hosts[i].at = now.UnixNano()
			return
		}
	}
	s.hosts[oldest(len(s.hosts), func(i int) int64 { return s.hosts[i].at }, now)] = stamped{h: h, at: now.UnixNano()}
}

// noteAddr records that the sender stated an address for host h at now, its own or another machine's.
func (s *mdnsSender) noteAddr(h uint64, own bool, now time.Time) {
	i := slices.IndexFunc(s.addrs[:], func(a hostAddr) bool { return a.h == h && (within(a.own, now) || within(a.foreign, now)) })
	if i < 0 {
		i = oldest(len(s.addrs), func(i int) int64 { return max(s.addrs[i].own, s.addrs[i].foreign) }, now)
		s.addrs[i] = hostAddr{h: h}
	}
	if own {
		s.addrs[i].own = now.UnixNano()
	} else {
		s.addrs[i].foreign = now.UnixNano()
	}
}

// relays says one of the sender's SRV hosts of the hour was stated, within the hour, at another machine's address and never at the
// sender's own, whichever message carried the SRV and which the address: a machine with two addresses states its own among them.
func (s *mdnsSender) relays(now time.Time) bool {
	for _, h := range s.hosts {
		if !within(h.at, now) {
			continue
		}
		for _, a := range s.addrs {
			if a.h == h.h && within(a.foreign, now) && !within(a.own, now) {
				return true
			}
		}
	}
	return false
}

// host is the one host the sender's SRV records named within the hour (0: none), and whether they named more than one.
func (s *mdnsSender) host(now time.Time) (uint64, bool) {
	var one uint64
	n := 0
	for _, h := range s.hosts {
		if within(h.at, now) {
			one = h.h
			n++
		}
	}
	if n > 1 {
		return 0, true
	}
	return one, false
}

func (s *mdnsSender) expired(now time.Time) bool {
	return !within(s.relayed, now) && !slices.ContainsFunc(s.hosts[:], func(h stamped) bool { return within(h.at, now) }) &&
		!slices.ContainsFunc(s.addrs[:], func(a hostAddr) bool { return within(a.own, now) || within(a.foreign, now) })
}

// remember records that an SRV of instance h (hashed) named the sender's one host; with every slot of the hour taken, the least
// recently heard instance is forgotten.
func (s *mdnsSender) remember(h uint64, now time.Time) {
	for i := range s.labels {
		if s.labels[i].h == h && within(s.labels[i].at, now) {
			s.labels[i].at = now.UnixNano()
			return
		}
	}
	s.labels[oldest(len(s.labels), func(i int) int64 { return s.labels[i].at }, now)] = stamped{h: h, at: now.UnixNano()}
}

// paired says an SRV of m's, within the hour, tied instance inst to m's one host. A _device-info record has no SRV of its own: it
// shares its instance name with the services of the same machine.
func (e *Engine) paired(m mac, inst string, now time.Time) bool {
	s := e.says.mdns[m]
	if s == nil {
		return false
	}
	h := e.says.hash(inst)
	return slices.ContainsFunc(s.labels[:], func(l stamped) bool { return l.h == h && within(l.at, now) })
}

// ---- SSDP: whose announcement is an off-link one ----

// noteARP records that m is the ARP sender of an on-link address at now. A MAC that is the LAN face of a router is one; its frames
// carry the sources of other networks only because it forwards them.
func (s *saysState) noteARP(m mac, now time.Time) {
	if _, ok := s.arpOnLink[m]; !ok && len(s.arpOnLink) >= maxSaysMACs {
		if s.pruneDue("arp", now) {
			for k, t := range s.arpOnLink {
				if !within(t, now) {
					delete(s.arpOnLink, k)
				}
			}
		}
		if len(s.arpOnLink) >= maxSaysMACs {
			s.arpFull = now.UnixNano()
			return
		}
	}
	s.arpOnLink[m] = now.UnixNano()
}

// noteOffLink records that a frame of m carried the off-link source src at now (handleIP, every IPv4 frame after the exclusion rules).
// A router's LAN face carries the sources of every network it forwards; a device of another network on the same wire carries its own.
func (s *saysState) noteOffLink(m mac, src netip.Addr, now time.Time) {
	o, ok := s.offLink[m]
	if ok && o.ip == src && now.UnixNano()-o.at < int64(saysPruneGap) && now.UnixNano() >= o.at {
		return // heard this minute: no write for every packet of a flow
	}
	if !ok && len(s.offLink) >= maxSaysMACs {
		if s.pruneDue("offlink", now) {
			for k, v := range s.offLink {
				if !within(v.at, now) && !within(v.multi, now) {
					delete(s.offLink, k)
				}
			}
		}
		if len(s.offLink) >= maxSaysMACs {
			return // not remembered: offLinkOwn says no for it
		}
	}
	if within(o.at, now) && o.ip != src {
		o.multi = now.UnixNano()
	}
	o.ip, o.at = src, now.UnixNano()
	s.offLink[m] = o
}

// offLinkOwn says an SSDP announcement from m with an off-link source is m's own: a device of another network on the same wire (a VLAN
// of a trunk read on a SPAN port) sends with its own MAC. It is when m was not heard as the ARP sender of an on-link address within
// the hour (a router's LAN face is, and forwards with its own MAC) and its frames carried exactly one off-link source within the hour
// (noteOffLink, which saw this frame's). No room to tell (a full map) is a no.
func (s *saysState) offLinkOwn(m mac, now time.Time) bool {
	if within(s.arpFull, now) || within(s.arpOnLink[m], now) {
		return false
	}
	o, ok := s.offLink[m]
	return ok && within(o.at, now) && !within(o.multi, now)
}

// cupsShared says a message announces a print queue a computer shares (CUPS: a printer-type key, or a resource path under
// printers/): its printer keys describe a printer attached to that computer, not the sender.
func cupsShared(msg dnsMessage) bool {
	for _, r := range msg.records {
		if r.rtype != dnsTypeTXT {
			continue
		}
		shared := false
		txtStrings(r.data, func(s string) bool {
			k, v, _ := strings.Cut(s, "=")
			shared = strings.EqualFold(k, "printer-type") || strings.EqualFold(k, "rp") && len(v) >= 9 && strings.EqualFold(v[:9], "printers/")
			return !shared
		})
		if shared {
			return true
		}
	}
	return false
}

// txtStrings calls f with each character string of a TXT rdata (at most 32) until f returns false.
func txtStrings(rdata []byte, f func(string) bool) {
	for i, n := 0, 0; i < len(rdata) && n < 32; n++ {
		l := int(rdata[i])
		if i+1+l > len(rdata) {
			return
		}
		if !f(string(rdata[i+1 : i+1+l])) {
			return
		}
		i += 1 + l
	}
}

// txtSays returns the "key=value" rows of a TXT rdata for the allowed keys, the key as listed and the value cut to mdnsValueMax
// bytes. A string whose key is not listed is skipped without its value being read.
func txtSays(rdata []byte, keys []string) []string {
	var out []string
	txtStrings(rdata, func(s string) bool {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return true
		}
		i := slices.IndexFunc(keys, func(k string) bool { return strings.EqualFold(k, s[:eq]) })
		if i < 0 {
			return true
		}
		if v := strings.TrimSpace(truncate(s[eq+1:], mdnsValueMax)); v != "" {
			out = append(out, keys[i]+"="+v)
		}
		return true
	})
	return out
}

// sayMDNS sends the allow-listed TXT values of a message from m, when m speaks for itself (owner) and the TXT's instance is tied to
// m's one host by an SRV record.
func (e *Engine) sayMDNS(now time.Time, m mac, msg dnsMessage, owner mdnsOwner) {
	if owner.held {
		return // the book holds the sender back: nothing of it is read or remembered yet
	}
	cups := cupsShared(msg)
	var proxied, conflicted bool
	for _, r := range msg.records {
		if r.rtype != dnsTypeTXT {
			continue
		}
		inst, svc, ok := mdnsInstance(strings.ToLower(r.name))
		keys := mdnsSaysKeys[svc]
		if !ok || keys == nil {
			continue
		}
		rows := txtSays(r.data, keys)
		switch {
		case len(rows) == 0:
		case owner.proxy || cups:
			proxied = true
		case owner.conflict:
			conflicted = true
		case !e.paired(m, inst, now):
			e.drop("says_unpaired")
		default:
			for _, row := range rows {
				e.say(now, m, observe.SaysMDNS, row)
			}
		}
	}
	if proxied {
		e.drop("says_proxy")
	}
	if conflicted {
		e.drop("says_conflict")
	}
}
