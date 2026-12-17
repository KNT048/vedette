package capture

// askedIDs is what the Engine asks of whoever sends the box's discovery questions: did this process send a question with this
// identifier lately? An answer to a question the box never asked (a LAN host that guessed the query socket's port) is refused. The
// sender keeps the identifiers of the current round and of the previous one, so an answer that arrives after the next round has
// begun still counts. nil: no question is asked, and no unicast answer of WS-Discovery or mDNS is read (SSDP answers carry no
// identifier and are told by the query port alone).
type askedIDs interface {
	// SentMessageID says whether relatesTo, the RelatesTo header of a WS-Discovery answer ("urn:uuid:…"), is the MessageID of a
	// Probe sent in the current or the previous round.
	SentMessageID(relatesTo string) bool
	// SentDNSID says whether id, the transaction ID of an mDNS answer, is the one the box's mDNS question carries.
	SentDNSID(id uint16) bool
}
