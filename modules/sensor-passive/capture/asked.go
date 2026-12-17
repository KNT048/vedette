package capture

import (
	"slices"
	"strings"
	"sync"
)

// askedIDs is what the Engine asks of whoever sends the box's discovery questions: did this process send a question with this
// identifier lately? An answer to a question the box never asked (a LAN host that guessed the query socket's port) is refused. The
// sender keeps the identifiers of the current round and of the previous one, so an answer that arrives after the next round has
// begun still counts. nil: no question is asked, and no unicast answer of WS-Discovery, mDNS or SADP is read (SSDP answers carry
// no identifier and are told by the query port alone).
type askedIDs interface {
	// SentMessageID says whether relatesTo, the RelatesTo header of a WS-Discovery answer ("urn:uuid:…"), is the MessageID of a
	// Probe sent in the current or the previous round.
	SentMessageID(relatesTo string) bool
	// SentDNSID says whether id, the transaction ID of an mDNS answer, is the one the box's mDNS question carries.
	SentDNSID(id uint16) bool
	// SentSADPUUID says whether uuid, the Uuid of a SADP ProbeMatch, is the Uuid of an inquiry sent in the current or the
	// previous round (letter case aside: a device may write the hex digits in either case).
	SentSADPUUID(uuid string) bool
}

// sentLedger is the Runner's askedIDs: the MessageIDs of the Probes and the Uuids of the SADP inquiries of the current round and of
// the previous one, and whether the mDNS question went out in either. A round has six Probes and two inquiries; an older ID is
// forgotten, so an answer to a question of a round before last, or of another process, is refused.
type sentLedger struct {
	mu       sync.Mutex
	cur      []string
	prev     []string
	sadpCur  []string
	sadpPrev []string
	mdnsCur  bool
	mdnsPrev bool
}

// newRound forgets the round before last.
func (l *sentLedger) newRound() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prev, l.cur = l.cur, nil
	l.sadpPrev, l.sadpCur = l.sadpCur, nil
	l.mdnsPrev, l.mdnsCur = l.mdnsCur, false
}

// sadp notes the Uuid of a SADP inquiry about to be sent.
func (l *sentLedger) sadp(uuid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sadpCur = append(l.sadpCur, uuid)
}

// probe notes the MessageID of a Probe about to be sent.
func (l *sentLedger) probe(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cur = append(l.cur, id)
}

// mdns notes that the mDNS question is about to be sent.
func (l *sentLedger) mdns() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mdnsCur = true
}

// SentMessageID implements askedIDs.
func (l *sentLedger) SentMessageID(relatesTo string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return relatesTo != "" && (slices.Contains(l.cur, relatesTo) || slices.Contains(l.prev, relatesTo))
}

// SentDNSID implements askedIDs.
func (l *sentLedger) SentDNSID(id uint16) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return id == mdnsID && (l.mdnsCur || l.mdnsPrev)
}

// SentSADPUUID implements askedIDs.
func (l *sentLedger) SentSADPUUID(uuid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	same := func(s string) bool { return strings.EqualFold(s, uuid) }
	return uuid != "" && (slices.ContainsFunc(l.sadpCur, same) || slices.ContainsFunc(l.sadpPrev, same))
}
