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
	maxMDNSLabels = 32 // instance names remembered per mDNS sender
	saysPruneGap  = time.Minute
)

// saysField is the field of an item that carries a text of kind k.
func saysField(k observe.SaysKind) observe.Field {
	return observe.Field(sensorlink.SaysFieldPrefix + string(k))
}

// isSays reports whether f is the field of a says item.
func isSays(f observe.Field) bool { return strings.HasPrefix(string(f), sensorlink.SaysFieldPrefix) }

type saysKey struct {
	m    mac
	kind observe.Field
	h    uint64
}

type hourCount struct {
	start time.Time
	n     int
}

// heardName is a name an mDNS sender's SRV record pointed at, and when.
type heardName struct {
	name string
	at   time.Time
}

// mdnsSender is what the SRV records of one MAC said within the hour: the distinct host names they named (two kept: two make it a
// proxy), when one of them was last stated at another address than the sender's (relayed), and the instances whose SRV named its
// one host.
type mdnsSender struct {
	hosts   [2]heardName
	relayed time.Time
	labels  map[string]time.Time
}

// hostOwner is the MAC whose SRV records last named a host name, and when a second MAC named it too (zero: never).
type hostOwner struct {
	m        mac
	at       time.Time
	conflict time.Time
}

// saysState is the bounded memory of the says: what was sent within the hour, each MAC's count of the hour, and the mDNS senders.
// Each map holds at most its bound; when full, entries older than the hour are pruned (at most once a minute) and a new entry that
// still finds no room is refused, counted, and fails closed.
type saysState struct {
	seed     maphash.Seed
	sent     map[saysKey]time.Time
	perMAC   map[mac]*hourCount
	mdns     map[mac]*mdnsSender
	hosts    map[string]*hostOwner
	prunedAt map[string]time.Time
}

func newSaysState() saysState {
	return saysState{seed: maphash.MakeSeed(), sent: map[saysKey]time.Time{}, perMAC: map[mac]*hourCount{}, mdns: map[mac]*mdnsSender{},
		hosts: map[string]*hostOwner{}, prunedAt: map[string]time.Time{}}
}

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
	return saysKey{m: m, kind: saysField(kind), h: maphash.String(s.seed, text)}
}

// spend takes one of m's new texts of the hour; false when the hour's are used up or there is no room to count m.
func (s *saysState) spend(m mac, now time.Time) bool {
	c, ok := s.perMAC[m]
	if !ok {
		if len(s.perMAC) >= maxSaysMACs && s.pruneDue("macs", now) {
			for k, v := range s.perMAC {
				if now.Sub(v.start) >= saysWindow {
					delete(s.perMAC, k)
				}
			}
		}
		if len(s.perMAC) >= maxSaysMACs {
			return false
		}
		c = &hourCount{start: now}
		s.perMAC[m] = c
	}
	if now.Sub(c.start) >= saysWindow {
		c.start, c.n = now, 0
	}
	if c.n >= saysPerMACHour {
		return false
	}
	c.n++
	return true
}

// mark remembers that k was sent at now; a full map forgets what is older than the hour, and everything when that is not enough (a
// text sent again is harmless: core and the inventory keep one row per text).
func (s *saysState) mark(k saysKey, now time.Time) {
	if _, ok := s.sent[k]; !ok && len(s.sent) >= maxSaysKeys {
		for x, t := range s.sent {
			if now.Sub(t) >= saysWindow {
				delete(s.sent, x)
			}
		}
		if len(s.sent) >= maxSaysKeys {
			clear(s.sent)
		}
	}
	s.sent[k] = now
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
	if t, ok := e.says.sent[k]; ok && now.Sub(t) < saysWindow {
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
	if !e.says.spend(m, now) {
		e.drop("says_budget")
		return
	}
	e.says.mark(k, now)
	if len(e.obs) >= maxPending {
		e.discardOldest(1)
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
	delete(e.says.sent, saysKey{m: m, kind: o.Field, h: maphash.String(e.says.seed, o.Value)})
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

// mdnsOwner is what an mDNS sender's SRV records of the hour (this message's included) say about the TXT records it sends.
type mdnsOwner struct {
	// proxy: they named more than one host, or a host whose address the sender stated as another machine's. An avahi reflector repeating another network's services, a Bonjour Sleep Proxy answering
	// for a sleeping Mac, a CUPS server sharing printers all name hosts that are not the sender: nothing it says is about itself.
	proxy bool
	// conflict: another MAC named the sender's one host within the hour (a host repeated from elsewhere, or one machine heard on two cards).
	conflict bool
}

// relayedHost says the message states an address of one of the hosts its SRV records point at, and none of that host's addresses is
// the sender's own: the sender repeats another machine's records (an avahi reflector, a sleep proxy answering for a sleeping Mac).
// A machine with two addresses states both, its own among them.
func relayedHost(msg dnsMessage, hosts []string, src netip.Addr) bool {
	stated, own := map[string]bool{}, map[string]bool{}
	for _, r := range msg.records {
		if r.rtype != dnsTypeA || len(r.data) != 4 {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(r.name), ".")
		if !slices.Contains(hosts, name) {
			continue
		}
		stated[name] = true
		if netip.AddrFrom4([4]byte(r.data)) == src.Unmap() {
			own[name] = true
		}
	}
	for h := range stated {
		if !own[h] {
			return true
		}
	}
	return false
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

// mdnsOwnerOf records the SRV records of a message from m (sent from src) and says whether m speaks for itself. A MAC that cannot be
// remembered (the maps are full of the hour's) counts as a proxy: nothing it says is read until there is room.
func (e *Engine) mdnsOwnerOf(m mac, msg dnsMessage, src netip.Addr, now time.Time) mdnsOwner {
	insts, hosts := mdnsSRV(msg)
	st := &e.says
	s, ok := st.mdns[m]
	if !ok {
		if len(insts) == 0 {
			return mdnsOwner{} // never named a host: not a proxy, and no TXT of it is paired (paired)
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
		s = &mdnsSender{labels: map[string]time.Time{}}
		st.mdns[m] = s
	}
	conflict := false
	for _, h := range hosts {
		s.note(h, now)
		if e.noteHostOwner(m, h, now) {
			conflict = true
		}
	}
	if relayedHost(msg, hosts, src) {
		s.relayed = now
	}
	one, proxy := s.host(now)
	if proxy || !s.relayed.IsZero() && now.Sub(s.relayed) < saysWindow {
		return mdnsOwner{proxy: true}
	}
	if o := st.hosts[one]; one != "" && (o == nil || !o.conflict.IsZero() && now.Sub(o.conflict) < saysWindow) {
		conflict = true // conflicted within the hour, or not remembered (no room): fail closed
	}
	for i, h := range hosts {
		if h == one {
			s.remember(insts[i], now)
		}
	}
	return mdnsOwner{conflict: conflict}
}

// noteHostOwner records that m's SRV named host at now and reports whether another MAC named it within the hour.
func (e *Engine) noteHostOwner(m mac, host string, now time.Time) bool {
	st := &e.says
	o, ok := st.hosts[host]
	if !ok {
		if len(st.hosts) >= maxSaysMACs && st.pruneDue("hosts", now) {
			for k, v := range st.hosts {
				if now.Sub(v.at) >= saysWindow {
					delete(st.hosts, k)
				}
			}
		}
		if len(st.hosts) >= maxSaysMACs {
			return true
		}
		st.hosts[host] = &hostOwner{m: m, at: now}
		return false
	}
	if o.m != m && now.Sub(o.at) < saysWindow {
		o.conflict = now
	}
	o.m, o.at = m, now
	return !o.conflict.IsZero() && now.Sub(o.conflict) < saysWindow
}

// note records that the sender's SRV named host at now.
func (s *mdnsSender) note(host string, now time.Time) {
	for i := range s.hosts {
		if s.hosts[i].name != "" && now.Sub(s.hosts[i].at) >= saysWindow {
			s.hosts[i] = heardName{}
		}
	}
	for i := range s.hosts {
		if s.hosts[i].name == host {
			s.hosts[i].at = now
			return
		}
	}
	slot := 0
	if s.hosts[0].name != "" && (s.hosts[1].name == "" || s.hosts[1].at.Before(s.hosts[0].at)) {
		slot = 1
	}
	s.hosts[slot] = heardName{name: host, at: now}
}

// host is the one host the sender's SRV records named within the hour, and whether they named more than one.
func (s *mdnsSender) host(now time.Time) (string, bool) {
	var names []string
	for _, h := range s.hosts {
		if h.name != "" && now.Sub(h.at) < saysWindow {
			names = append(names, h.name)
		}
	}
	switch len(names) {
	case 0:
		return "", false
	case 1:
		return names[0], false
	}
	return "", true
}

func (s *mdnsSender) expired(now time.Time) bool {
	if !s.relayed.IsZero() && now.Sub(s.relayed) < saysWindow {
		return false
	}
	return !slices.ContainsFunc(s.hosts[:], func(h heardName) bool { return h.name != "" && now.Sub(h.at) < saysWindow })
}

// remember records that an SRV of instance inst named the sender's one host.
func (s *mdnsSender) remember(inst string, now time.Time) {
	if _, ok := s.labels[inst]; !ok && len(s.labels) >= maxMDNSLabels {
		for k, t := range s.labels {
			if now.Sub(t) >= saysWindow {
				delete(s.labels, k)
			}
		}
		if len(s.labels) >= maxMDNSLabels {
			return
		}
	}
	s.labels[inst] = now
}

// paired says an SRV of m's, within the hour, tied instance inst to m's one host. A _device-info record has no SRV of its own: it
// shares its instance name with the services of the same machine.
func (e *Engine) paired(m mac, inst string, now time.Time) bool {
	s := e.says.mdns[m]
	if s == nil {
		return false
	}
	t, ok := s.labels[inst]
	return ok && now.Sub(t) < saysWindow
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
