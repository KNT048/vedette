package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
)

// The discovery questions (INV-1). A device that announces itself only every ten minutes (an iLO: SSDP NOTIFY every 600 s), or
// never (a Windows or Samba host, a printer, a camera with ONVIF on: they answer and announce only when they start), answers a
// question at once, so the sensor asks on the discovery card, as Windows network discovery and media and printer apps do: an SSDP
// search, three WS-Discovery Probes, one mDNS question and the Hikvision SADP inquiry (a camera with ONVIF off answers nothing
// else), twice 5 s apart, once every 30 minutes. A question goes to a group address, never to a device, and never on a SPAN card. The answers come back by unicast to the query socket's port and are
// read only through the capture (Engine.askAnswer); the socket itself is never read.

// Asker is the query socket on the discovery card: bound to the card's address and an ephemeral port, never read, and kept open
// for as long as the membership so that a late answer never meets a closed port (which would make the kernel send an ICMP
// port-unreachable to the device).
type Asker interface {
	// Port is the socket's port: answers go there.
	Port() uint16
	// Ask sends the one datagram of question q to its group address, with TTL 1 and no loopback (askTable). id is the random
	// end of a Probe's MessageID or of the SADP inquiry's Uuid (stamp); the other questions do not use it.
	Ask(q Question, id ProbeID) error
	// Close closes the socket.
	Close() error
}

// Question names one discovery question: one constant datagram to one group address and port.
type Question uint8

// The questions, each sent by exactly one call of the query socket (asker_linux.go).
const (
	QSSDP      Question = iota + 1 // searchMessage to 239.255.255.250:1900
	QWSD                           // probeMessage to 239.255.255.250:3702
	QWSDDevice                     // probeDeviceMessage to 239.255.255.250:3702
	QWSDONVIF                      // probeONVIFMessage to 239.255.255.250:3702
	QMDNS                          // mdnsMessage to 224.0.0.251:5353
	QSADP                          // sadpMessage to 239.255.255.250:37020
)

// ProbeID is the random end of a Probe's MessageID: four bytes from crypto/rand per send, written as eight lowercase hex digits.
// Real stacks drop a Probe whose MessageID they have seen (measured: no answer to the same ID again 2 s, 3 s from another socket,
// or 60 s later), so a fixed ID would be answered once per device and never again.
type ProbeID [4]byte

// newProbeID draws a ProbeID. crypto/rand.Read never fails (it crashes the program instead).
func newProbeID() ProbeID {
	var id ProbeID
	_, _ = rand.Read(id[:])
	return id
}

// searchMessage is the SSDP question: one search for root devices. ST upnp:rootdevice and not ssdp:all: an iLO answers only the
// first, and ssdp:all draws one answer per device, embedded device and service. MX 2: answers spread over two seconds. No
// USER-AGENT. A constant: nothing can change it at run time.
const searchMessage = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n"

// The WS-Discovery Probes (SOAP 1.2, WS-Addressing 2004/08, WS-Discovery 2005/04, what ONVIF devices and Windows hosts speak). No
// ReplyTo: a ProbeMatch goes to the Probe's source address and port. Three forms, because real stacks match Types strictly:
// without Types (printers, scanners, the ONVIF libraries), Types wsdp:Device (all that wsdd, the Samba hosts' stack, answers, and
// what Windows sends), and Types dn:NetworkVideoTransmitter (what ONVIF Device Manager sends, for a camera that answers only that).
// Each MessageID is a fixed UUID whose last eight hex digits (probeIDSlot) are a fresh ProbeID, written by stamp: the datagram is
// the constant with those eight characters replaced, nothing else. The UUIDs differ in their fourth group, so Probes of two
// forms never share an ID.
const (
	probeIDSlot = "XXXXXXXX"
	probeHead   = `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"`
	probeAddr = `<s:Header><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>` +
		`<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>urn:uuid:5e1d0c7a-3f2b-4a96-8c1d-`
	probeMessage       = probeHead + `>` + probeAddr + `0000` + probeIDSlot + `</a:MessageID></s:Header><s:Body><d:Probe></d:Probe></s:Body></s:Envelope>`
	probeDeviceMessage = probeHead + ` xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof">` + probeAddr + `0001` + probeIDSlot +
		`</a:MessageID></s:Header><s:Body><d:Probe><d:Types>wsdp:Device</d:Types></d:Probe></s:Body></s:Envelope>`
	probeONVIFMessage = probeHead + ` xmlns:dn="http://www.onvif.org/ver10/network/wsdl">` + probeAddr + `0002` + probeIDSlot +
		`</a:MessageID></s:Header><s:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>`
)

// The Hikvision SADP inquiry (UDP 37020): the XML Probe the maker's own SADP tool sends, byte for byte as a real camera answered
// it (DS-2CD2423G0-IW, firmware V5.5.83 build 190221), to the discovery group 239.255.255.250, the form it answers to the
// sender's port. Its Uuid is a fixed UUID whose last eight hex digits (sadpIDSlot) are a fresh ProbeID, uppercase as the tool
// writes it; the camera repeats it in its ProbeMatch, which ties the answer to the question (sentLedger). A camera answered the
// same Uuid twice, so the random end is not needed for an answer, only for that tie. The answer is about 1.5 KB, sent twice
// (to the sender and to the group): about 25 times the question's bytes, so the inquiry goes once a pass.
const (
	sadpIDSlot  = "YYYYYYYY"
	sadpMessage = `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>5E1D0C7A-3F2B-4A96-8C1D-0003` + sadpIDSlot +
		`</Uuid><Types>inquiry</Types></Probe>`
)

// stamp is a question constant with its ID slot replaced by id: probeIDSlot by eight lowercase hex digits (a Probe's MessageID),
// sadpIDSlot by eight uppercase ones (the SADP inquiry's Uuid). It is the bytes the Asker sends.
func stamp(probe string, id ProbeID) []byte {
	b := []byte(probe)
	if i := strings.Index(probe, probeIDSlot); i >= 0 {
		hex.Encode(b[i:i+len(probeIDSlot)], id[:])
	} else if i := strings.Index(probe, sadpIDSlot); i >= 0 {
		hex.Encode(b[i:i+len(sadpIDSlot)], id[:])
		copy(b[i:], bytes.ToUpper(b[i:i+len(sadpIDSlot)]))
	}
	return b
}

// sadpUUID is the Uuid a stamped SADP inquiry carries: what its ProbeMatch repeats.
func sadpUUID(id ProbeID) string {
	b := stamp(sadpMessage, id)
	const open, end = "<Uuid>", "</Uuid>"
	i := bytes.Index(b, []byte(open)) + len(open)
	j := bytes.Index(b, []byte(end))
	return string(b[i:j])
}

// probeMessageID is the MessageID a stamped Probe carries: what its ProbeMatches name in RelatesTo.
func probeMessageID(probe string, id ProbeID) string {
	b := stamp(probe, id)
	const open, end = "<a:MessageID>", "</a:MessageID>"
	i := strings.Index(string(b), open) + len(open)
	j := strings.Index(string(b), end)
	return string(b[i:j])
}

// mdnsID is the transaction ID of the mDNS question: a legacy unicast answer repeats it (RFC 6762 section 6.7).
const mdnsID = 0x7664

// mdnsMessage is the mDNS question: one legacy unicast query (from the query socket's ephemeral port, not 5353, so the answers
// come to the box alone, by unicast, RFC 6762 section 6.7) asking PTR, class IN, for the service types the parser reads
// (mdnsKinds) and _device-info. Avahi and Apple's mDNSResponder answer every question of such a datagram they can answer, with the
// TXT, SRV and A records in the answer (measured: 409-451 bytes from Avahi, unfragmented). Header: ID mdnsID, no flags, eight
// questions.
const mdnsMessage = "\x76\x64\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00" +
	"\x04_ipp\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x05_ipps\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x08_printer\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x0f_pdl-datastream\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x08_scanner\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x0b_googlecast\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x04_hap\x04_tcp\x05local\x00\x00\x0c\x00\x01" +
	"\x0c_device-info\x04_tcp\x05local\x00\x00\x0c\x00\x01"

// askPasses are the questions of one round: the first pass, then the second askGap later, twelve datagrams. Every question is in
// both passes: a new MAC is confirmed only by a second frame 2 s or more after its first (the book's two-frame rule), and a stack
// answers only the form it matches (wsdd only wsdp:Device, a strict camera only the ONVIF type), each answer sent twice at once,
// so a device asked by one form once would answer with two frames in the same instant and never be confirmed by them. A second
// pass also covers a datagram UDP lost. Each Probe carries a fresh MessageID, each SADP inquiry a fresh Uuid.
var askPasses = [2][]Question{
	{QSSDP, QWSD, QWSDDevice, QWSDONVIF, QMDNS, QSADP},
	{QSSDP, QWSD, QWSDDevice, QWSDONVIF, QMDNS, QSADP},
}

// probeOf is the Probe constant of a WS-Discovery question, "" for the others.
func probeOf(q Question) string {
	switch q {
	case QWSD:
		return probeMessage
	case QWSDDevice:
		return probeDeviceMessage
	case QWSDONVIF:
		return probeONVIFMessage
	}
	return ""
}

const (
	askFirstAfter = time.Minute      // the first round waits this long after the query socket opens (a process that crash-loops asks nothing)
	askEvery      = 30 * time.Minute // then one round every 30 minutes
	askFloor      = 5 * time.Minute  // and, within one process, never two rounds closer than this, whatever happens to the membership or the settings
	askGap        = 5 * time.Second  // the second pass of a round (askPasses)
)

// nextAskLocked is when the next round is due, false while there is no query socket (Runner.dmu held).
func (r *Runner) nextAskLocked() (time.Time, bool) {
	if r.disc.asker == nil {
		return time.Time{}, false
	}
	if !r.lastAsk.IsZero() && !r.disc.askerSince.After(r.lastAsk) {
		return r.lastAsk.Add(askEvery), true
	}
	due := r.disc.askerSince.Add(askFirstAfter) // a new socket (start, module on again, a new card or address)
	if !r.lastAsk.IsZero() && r.lastAsk.Add(askFloor).After(due) {
		due = r.lastAsk.Add(askFloor)
	}
	return due, true
}

// askLoop sends the rounds of questions until ctx ends: each round the two passes of askPasses askGap apart, on the query socket
// that is open then. It sends nothing while there is no socket (module off, no discovery card, no OpenAsker).
func (r *Runner) askLoop(ctx context.Context) {
	if r.openAsker == nil {
		return
	}
	for {
		r.dmu.Lock()
		due, ok := r.nextAskLocked()
		r.dmu.Unlock()
		var wait <-chan time.Time
		var timer *time.Timer
		if ok {
			timer = time.NewTimer(max(due.Sub(r.clock()), 0))
			wait = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-r.askKick: // the socket opened, closed or moved: the due time changed
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-wait:
		}
		a := r.askPass(ctx, nil, askPasses[0])
		if a == nil {
			continue
		}
		t := time.NewTimer(askGap)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		r.askPass(ctx, a, askPasses[1])
	}
}

// askPass sends the questions of one pass on the open query socket, under the lock that closes it. first nil: the round's first
// pass, which sets the round's time and starts a new round of the ledger of sent IDs; else only when the socket is still that one.
// The SPAN guard is asked right before each datagram (the SPAN card may have been enslaved since the last beat, or since the last
// datagram); a refusal ends the membership and the socket, and nothing more is sent. A datagram that fails to go counts
// discovery_failed and the others still go. It returns the socket it asked on, nil when it asked none.
func (r *Runner) askPass(ctx context.Context, first Asker, qs []Question) Asker {
	r.dmu.Lock()
	defer r.dmu.Unlock()
	a := r.disc.asker
	if a == nil || first != nil && a != first {
		return nil
	}
	if first == nil {
		if due, ok := r.nextAskLocked(); !ok || r.clock().Before(due) {
			return nil // the socket changed while the timer ran
		}
		r.lastAsk = r.clock()
		r.sent.newRound()
	}
	r.mu.Lock()
	st := r.want
	r.mu.Unlock()
	for _, q := range qs {
		if g := r.guard(st, r.disc.card); g != "" {
			r.refuseLocked(ctx, g)
			return nil
		}
		var id ProbeID
		switch p := probeOf(q); {
		case p != "":
			id = newProbeID()
			r.sent.probe(probeMessageID(p, id)) // before the datagram: an answer may come before Ask returns
		case q == QSADP:
			id = newProbeID()
			r.sent.sadp(sadpUUID(id))
		case q == QMDNS:
			r.sent.mdns()
		}
		if err := a.Ask(q, id); err != nil {
			r.count("discovery_failed")
			r.log.WarnContext(ctx, "sensor-passive: a discovery question was not sent", "card", r.disc.card, "question", q.String(), "error", err)
		}
	}
	return a
}

// String names a question for the log.
func (q Question) String() string {
	switch q {
	case QSSDP:
		return "ssdp"
	case QWSD:
		return "ws-discovery"
	case QWSDDevice:
		return "ws-discovery-device"
	case QWSDONVIF:
		return "ws-discovery-onvif"
	case QMDNS:
		return "mdns"
	case QSADP:
		return "sadp"
	}
	return "unknown"
}

// tendAskerLocked keeps the query socket on the discovery card's address while there is a membership: opened with it, opened
// again when the address changes, closed with it (Runner.dmu held).
func (r *Runner) tendAskerLocked(ctx context.Context, cards []Interface) {
	if r.openAsker == nil {
		return
	}
	addr := netip.Addr{}
	if r.disc.m != nil {
		addr = firstInternal(cards, r.disc.card)
	}
	if r.disc.asker != nil && r.disc.askerAddr == addr && r.disc.askerCard == r.disc.card {
		return
	}
	r.closeAskerLocked()
	if !addr.IsValid() {
		return
	}
	a, err := r.openAsker(r.disc.card, addr)
	if err != nil {
		r.count("discovery_failed")
		r.log.WarnContext(ctx, "sensor-passive: cannot open the discovery query socket, will try again", "card", r.disc.card, "error", err)
		return
	}
	r.disc.asker, r.disc.askerAddr, r.disc.askerCard, r.disc.askerSince = a, addr, r.disc.card, r.clock()
	r.askPort.Store(uint32(a.Port()))
	r.kickAsk()
}

func (r *Runner) closeAskerLocked() {
	if r.disc.asker == nil {
		return
	}
	_ = r.disc.asker.Close()
	r.disc.asker, r.disc.askerAddr, r.disc.askerCard = nil, netip.Addr{}, ""
	r.askPort.Store(0)
	r.kickAsk()
}

func (r *Runner) kickAsk() {
	select {
	case r.askKick <- struct{}{}:
	default:
	}
}
