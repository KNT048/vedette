package sensoractive

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/recog"
)

// The maker and system of an answer that the reviewed table (content/snmp) and the layouts do not give, for every maker: the maker from
// IANA's registry of enterprise numbers, the system from the fingerprints of the device's description (content/recog: ours and Rapid7's).
// Both are the device's own answer to a read the customer set up, so they count as what the layouts read does. A system is kept only when
// it reads as a statement (productid ReadStatementFor): a system a list holds for the maker, or the firmware of the device's model, with
// a version; never a bare family.

// companyTail are the legal words a registry name ends with.
var companyTail = regexp.MustCompile(`(?i)(?:[ ,]+(?:inc|incorporated|ltd|limited|llc|corp|corporation|co|gmbh|ag|ab|plc)\.?)+$`)

// readSystem returns the model and OS of the answer f: what the layouts gave, else what the fingerprints read. It fills f's maker when
// f has none. The fingerprint data not loading leaves them as they are.
func readSystem(f *SNMPFacts, model, os string) (string, string) {
	set, err := recog.Shared()
	if err != nil {
		return model, os
	}
	read, _ := set.ReadSNMP(f.SysObjectID, f.SysDescr)
	if f.Vendor == "" {
		if r, ok := set.MakerOfOID(f.SysObjectID); ok {
			f.Vendor = strings.TrimSpace(companyTail.ReplaceAllString(r.Vendor, ""))
		}
	}
	if os != "" {
		return model, os
	}
	maker := cmp.Or(f.Vendor, read.Vendor)
	// the model the fingerprint read counts only with a system it names, as that model's firmware
	named := cmp.Or(model, read.Model)
	if _, ok := productid.ReadStatementFor(maker, named, read.OS); !ok {
		return model, ""
	}
	f.Vendor = maker
	return named, read.OS
}
