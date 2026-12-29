package findings

import (
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
)

// The words of a status and of its reasons in English: the text the finding page shows (web findingStatus) and every message that
// speaks of a finding (alerts, reports, the AI) says, from this one place. TestStatusTextMatchesTheWeb keeps it equal to the page's.

// StatusName is the name of the open status of an urgency layer ("Public exploit"); a value outside 1..5 reads as update
// recommended.
func StatusName(layer int) string {
	switch layer {
	case UrgencyUnderAttack:
		return "Active attack"
	case UrgencyExploited:
		return "Exploited"
	case UrgencyPublicExploit:
		return "Public exploit"
	case UrgencyCriticalEdge:
		return "Critical on edge"
	}
	return "No known exploit"
}

// StatusMeaning is the sentence that says what an open status asks of a person.
func StatusMeaning(layer int) string {
	switch layer {
	case UrgencyUnderAttack:
		return "Vedette saw an attack on this device in your network. Isolate or patch it now."
	case UrgencyExploited:
		return "Attackers use this in real attacks (CISA KEV, vendor and research reports). Patch now."
	case UrgencyPublicExploit:
		return "Working exploit code is published (for example on GitHub, Exploit-DB or Metasploit). No attacks are reported yet. Patch this week."
	case UrgencyCriticalEdge:
		return "A critical vulnerability that needs no login, on a firewall, VPN, router or NAS: the devices attackers hit first. Patch now."
	}
	return "A known vulnerability with no sign of attacks. Update in your normal cycle."
}

// ReasonsLine is the urgency reasons of the view as one line, built the way the finding page builds its line (ReasonsLine.tsx): a layer at a
// time, most urgent first, each with its sources ("name, detail"), the earliest date of the layer, and after it "not yet in CISA KEV" (an
// exploited layer with no CISA entry) and "fix by <day>" (the earliest day a list asks for): "Exploited: Rapid7, Mandiant
// (19 Nov 2026); not yet in CISA KEV · Public exploit: GitHub, 244 stars (18 Nov 2026)". Every date carries its year, as
// the fix-by day beside it does. The reasons are the ones the page lists
// (View.Reasons: the layers at or below the stored one, those with a date). "" when there are none.
func (v View) ReasonsLine() string {
	var layers []int
	by := map[int][]ViewReason{}
	for _, r := range v.Reasons {
		if r.Since.IsZero() {
			continue // the page lists no reason without a date
		}
		if _, ok := by[r.Layer]; !ok {
			layers = append(layers, r.Layer)
		}
		by[r.Layer] = append(by[r.Layer], r)
	}
	slices.Sort(layers)
	var parts []string
	for _, l := range layers {
		var names []string
		var first time.Time
		var due string
		listed := false
		for _, r := range by[l] {
			n := r.Name
			if d := clipBytes(r.Detail, 120); d != "" {
				n += ", " + d
			}
			names = append(names, n)
			if first.IsZero() || r.Since.Before(first) {
				first = r.Since
			}
			if _, err := time.Parse(time.DateOnly, r.Due); err == nil && (due == "" || r.Due < due) {
				due = r.Due
			}
			listed = listed || r.Source == "cisa-kev"
		}
		text := StatusName(l) + ": " + strings.Join(names, ", ") + " (" + orgtime.CalendarDay(first) + ")"
		if l == UrgencyExploited && !listed {
			text += "; not yet in CISA KEV"
		}
		if d, err := time.Parse(time.DateOnly, due); err == nil {
			text += "; fix by " + orgtime.CalendarDay(d)
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, " · ")
}

// VerificationLine is how Vedette knows the device is affected, the second line under the status in the words of every screen
// (VerificationLine.tsx, web verification): "Confirmed · safe check", "Confirmed · device reports version", "Confirmed · by <person>",
// "Confirmed · version <person> entered", "Unconfirmed · network banner". A notice or a mail about a finding says it with this, so it
// reads as the finding's page.
func (v View) VerificationLine() string {
	c := v.Confirmation()
	return WithReadByAI(VerificationWords(c.Verified, c.Basis, c.By, c.Entered), c.ReadByAI)
}

// WithReadByAI is a verification line that also says the affected versions were read by AI, so every text that carries the line (a
// notice, the report's mail) labels them.
func WithReadByAI(line string, readByAI bool) string {
	if !readByAI {
		return line
	}
	return line + " · versions read by AI"
}

// VerificationWords is the verification line of a confirmation given by its parts (a report keeps them apart from the finding): by is
// the person of a person's confirmation ("" when unknown), entered says Vedette confirmed it on the version that person entered.
func VerificationWords(verified Verified, basis DetectionBasis, by string, entered bool) string {
	switch verified {
	case VerifiedScan:
		return "Confirmed · safe check"
	case VerifiedDevice:
		return "Confirmed · device reports version"
	case VerifiedPerson:
		switch {
		case by == "":
			return "Confirmed · by a person"
		case entered:
			return "Confirmed · version " + by + " entered"
		}
		return "Confirmed · by " + by
	}
	return "Unconfirmed · " + BasisWords(basis)
}

// BasisWords names what an unconfirmed finding rests on, as the screens say it ("network banner"); an empty or unknown basis reads as a
// network banner, as the finding's view reads it.
func BasisWords(b DetectionBasis) string {
	switch b {
	case DetectScan:
		return "safe check"
	case DetectDeviceVersion:
		return "device-reported version"
	case DetectPackage:
		return "package version"
	case DetectStatement:
		return "entered version"
	case DetectPerson:
		return "person's word"
	}
	return "network banner"
}
