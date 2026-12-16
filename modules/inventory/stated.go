package inventory

import (
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// What a device announces about itself ranks above what a scan guesses (INV-44). A switch's LLDP system description states its
// OS with the exact release ("JUNOS 15.1R7.9"); nmap's OS fingerprint guesses a family and a range, and the guess can change
// between two scans ("JUNOS 8.5 - 11.2", then "JUNOS 12"). So the OS ranking is: a person > the device's agent > its SNMP
// answer > its own announcement (LLDP, CDP, MNDP) on its vendor's card > nmap's fingerprint > any other passive hint (a DHCP
// client's OS family, a Windows browse announcement).
//
// An LLDP, CDP or MNDP frame can carry another device's MAC, so a statement counts only when the device's own network card is the
// stating vendor's: the rows of content/catalog/network-os.json with card_ouis, read with the one card check findings reads too
// (core/productid Statement.OnCard). A new vendor is one row of that data.

// lldpStated says whether os, an OS a passive frame read from a device's own announcement (LLDP, CDP, MNDP), is a statement the
// device's card vouches for: it matches a row of network-os.json that names the IEEE maker of mac among its card_ouis. No MAC, a
// private MAC or another vendor's card: false.
func lldpStated(os, mac string) bool {
	st, ok := productid.ReadStatement(os)
	return ok && st.OnCard(mac)
}

// The basis of a value, beside its source and confidence (contract.ts Observed.basis): how Vedette knows it.
const (
	basisStated = "stated" // the device announced it about itself (its LLDP statement, lldpStated, and the model of the same frame)
	basisGuess  = "guess"  // nmap's OS fingerprint: a guess, shown as one and never as a confidence level
)

// osBasis is the basis of an OS observation: a fingerprint guess of nmap (never the device's own NTLM answer), the device's
// LLDP statement, or "" (the source and confidence say it all).
func osBasis(value, source, mac string) string {
	switch {
	case source == "nmap" && observe.SelfStatedBasis(value) != "":
		return observe.SelfStatedBasis(value) // the device's own statement without a login (observe.SelfStatedBasis)
	case source == "nmap" && !ntlmAnswer(value):
		return basisGuess
	case source == "passive" && lldpStated(value, mac):
		return basisStated
	}
	return ""
}

// markStated sets stated on each OS observation of list that is the device's LLDP statement (lldpStated), read against the MAC
// that wins in list (the newest one, INV-1), or the device's own statement without a login (observe.SelfStatedBasis, written by a scan
// as source nmap). A list without a MAC states no LLDP OS.
func markStated(list []obs) {
	var mac obs
	for _, o := range list {
		if o.field == "mac" && (mac.id == "" || better(o, mac)) {
			mac = o
		}
	}
	for i, o := range list {
		list[i].stated = o.field == "os" && (o.source == "passive" && mac.id != "" && lldpStated(o.value, mac.value) ||
			o.source == "nmap" && observe.SelfStatedBasis(o.value) != "")
	}
}

// modelBasis is the basis of a model observation: "stated" when it is passive and came with an OS statement of the same LLDP frame
// (frameOS: the device's passive OS seen at the same moment, "" when none) that its card vouches for (lldpStated), so the model
// and the OS of one frame read alike; "" otherwise (an mDNS or SSDP model, a frame on another vendor's card).
func modelBasis(source, frameOS, mac string) string {
	if source == "passive" && frameOS != "" && lldpStated(frameOS, mac) {
		return basisStated
	}
	return ""
}
