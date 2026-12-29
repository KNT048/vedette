package sensoractive

import "errors"

// refusalClauses are the words of every reason a device check is refused for before a packet is sent: the inventory's scan policy
// (ScanPolicy's reasons, passed through Decision.Reason), the box's own states and the person's consent. Each is a clause that
// follows "Not checked: " (whyWords) or "The device may no longer be checked: " (refusedWords). TestEveryReasonHasWords fails when a
// reason constant of the package has no words here or in outcomeWords.
var refusalClauses = map[string]string{ //nolint:gosec // G101 reads a key such as "passive" as a password: these are user-facing words
	reasonNeedsConsent: "the device is outside the automatic scans, so each check needs your confirmation, and a restart of Vedette " +
		"forgets it. Pick the device again and confirm the check",
	reasonMoved:               "the device changed address after you confirmed the check. Pick it again and confirm the check at its new address",
	reasonOutOfScope:          "it is outside the automatic scope (outside the scan networks and not included one by one, or its address is excluded)",
	reasonExcluded:            "its address is on the exclusion list",
	reasonNoIP:                "it has no IP address. Add its address on the device page",
	reasonBox:                 "it is the Vedette box itself or one of its decoys",
	reasonNever:               "it is set to never be scanned (on its device page)",
	reasonByHand:              "it was added by hand and its network scan is off (on its device page)",
	reasonFragilePassive:      "it is marked fragile, so it only gets its one gentle scan",
	reasonUnclassifiedPassive: "its type is not known yet, so it only gets its one gentle scan",
	reasonScanningOff:         "active scanning is turned off (Scans, Advanced)",
	reasonScopeNotConfirmed:   "scanning is not allowed on this box yet (Scans, Advanced, Network discovery)",
	reasonSNMPOff:             "SNMP is turned off for it (on its device page)",
}

// otherSources ends the words of an outcome that identified no software: what this scan did not read is not all the device has.
// Software entered on the device page, or reported by an agent or SNMP, is compared whatever a scan read.
const otherSources = "Software added on the device page, or reported by an agent or SNMP, is still compared with the CISA list"

// outcomeWords are the words of every outcome of a check that ran and recorded no software with a version (Identification.Why,
// results.go): the run page's line, a whole sentence. Each says only what this one scan saw: the words are stored with the run, so a
// sentence about the device as a whole ("nothing is compared", "add its software") would be false for a device whose software comes
// from another source, and false later for any device once a person adds it. TestOutcomeWordsSayOnlyWhatTheScanSaw.
var outcomeWords = map[string]string{
	WhyHostDown:  "Checked: the device did not answer (it may be switched off, asleep or off the network)",
	WhyExtraOnly: "Checked: the scan of its 1000 most used ports did not see the device; only the scan of its extra ports did, so this check identified no software. " + otherSources,
	WhyNoOpenPorts: "Checked: the device answered, but every port tried was closed, so this check identified no software. " +
		otherSources,
	WhyFiltered: "Checked, but incomplete: the device answered, but no port it was asked about answered back (the device or a firewall " +
		"dropped or slowed the probes). Check it again later",
	WhyNoVersion: "Checked: it has open ports, but no service gave its product or version, so this check identified no software. " +
		otherSources,
	WhyOSGuess: "Checked: nmap only guessed the operating system and no service gave a version. A guess is not compared with the " +
		"CISA list. " + otherSources,
	WhyOSUnsure: "Checked: no service gave its product or version, and nmap's guess of the operating system was too unsure to " +
		"record, so this check identified no software. " + otherSources,
	WhyOSNoPatch: "Checked: the device named its Windows release but not its monthly update level, so this reading is not compared " +
		"with the CISA list (it would flag every flaw fixed since that release). A full version added on the device page, or reported " +
		"by the osquery agent, is compared",
	WhyGentleOnly: "Checked gently: only a gentle port scan ran (the device is fragile or not classified yet), which identifies no " +
		"software. " + otherSources,
	WhyTimedOut: "Checked, but incomplete: nmap gave up before it finished (the device or a firewall slowed the probes), so nothing " +
		"new was recorded. Check it again later",
	WhyUnavailable: "The scan worker is not available",
}

// refusalUnknown is the clause of a refusal reason this package has no words for (a reason the inventory adds later): never the code.
const refusalUnknown = "its scan settings do not allow it"

// refusalClause is the clause of refusal reason why, and whether the package knows it.
func refusalClause(why string) (string, bool) {
	c, ok := refusalClauses[why]
	if !ok {
		return refusalUnknown, false
	}
	return c, true
}

// whyWords is the run page's line for why a device check recorded nothing (Identification.Why, or the reason a window's check was
// blocked for): a refusal reads "Not checked: " and its clause, an outcome its sentence; a reason it does not know reads as a refusal
// by the device's scan settings, never as the raw code.
func whyWords(why string) string {
	if w, ok := outcomeWords[why]; ok {
		return w
	}
	c, _ := refusalClause(why)
	return "Not checked: " + c
}

// blockedError is ErrBlocked with the reason of the refusal (a scan policy reason, or out_of_scope/box from the checks after it), so
// the run page says which rule refused the device (whyWords). errors.Is(err, ErrBlocked) holds; its text is as before.
type blockedError struct{ why string }

func (e *blockedError) Error() string { return ErrBlocked.Error() + ": " + e.why }
func (e *blockedError) Unwrap() error { return ErrBlocked }

// blockedBy is the ErrBlocked of reason why.
func blockedBy(why string) error { return &blockedError{why: why} }

// blockedWords is the run page's line for a window's check the policy refused (err is ErrBlocked): the rule by name when the
// package knows it, else the general sentence.
func blockedWords(err error) string {
	var b *blockedError
	if errors.As(err, &b) {
		if c, ok := refusalClause(b.why); ok {
			return "Not checked: " + c
		}
	}
	return "Not checked: the device's safety rules or the scope do not allow it"
}
