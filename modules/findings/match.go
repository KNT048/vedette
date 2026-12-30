package findings

import (
	"cmp"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/cveset"
	"github.com/knt048/vedette/core/debver"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/versionscheme"
)

// Basis says how a finding was established.
type Basis string

// The three bases of a finding (INV-2).
const (
	BasisScan    Basis = "scan"    // a safe scan template confirmed it
	BasisVersion Basis = "version" // the known version is inside the affected range
	BasisProduct Basis = "product" // only the product matches; version unknown or not checked
	BasisPerson  Basis = "person"  // a person confirmed it (Service.Verify): evidence beyond a version match, like a scan
)

// Confidence by basis. product/vendor-only values are the mock's (match.ts).
// ConfVersion sits between a bare product match (0.5) and a scan confirmation (>= 0.95).
const (
	ConfVendorOnly = 0.3
	ConfProduct    = 0.5
	ConfVersion    = 0.7
	ConfScan       = 0.95
)

// Severity is the level given at creation.
type Severity string

// The severities the matcher assigns (INV-5). Critical and high only for a version inside the affected range;
// a match whose version could not be compared is medium.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
)

// Software is one inventory software row of an asset.
type Software struct {
	ID, Display, Vendor, Product, Version string
	// ReadName is the name the source read for the line ("VMware ESXi 8.0 Update 3 (build 24022510)"), which Display replaces
	// with a person's name for the line when they entered one without a version ("VMware ESXi"). Facts a device states in its
	// name, such as its build, are read from it (readName), never from Display; "" in rows that carry no reading of their own.
	ReadName string
	// KevKeys are the KEV keys the inventory matched this software to
	// ("vendorproject|product", see productid.NormalizeKey).
	KevKeys []string
	// CPE is an optional CPE 2.3 string of the software; a malformed one is ignored.
	CPE string
	// Source is who reported the row (inventory MatchSoftware.Source: "agent", "manual", "scan", a sensor), "" when unknown.
	// Packaged: an agent read it from the device's package database (deb/rpm), so the distribution ships its fixes
	// (inventory INV-28 (3)); only an "agent" row counts.
	Source   string
	Packaged bool
	// PkgVersion and PkgSource: a packaged deb row's full Debian version ("1:9.6p1-3ubuntu13.14") and source package
	// ("openssh"), read against what Ubuntu or Debian say about the CVE (Vuln.Distro); "" otherwise.
	PkgVersion, PkgSource string
	// PkgOrigin is who built a packaged row as the device's package manager tells (inventory's pkg_meta origin, core/observe):
	// PkgOriginDistribution when an archive of the device's own distribution lists the installed version, "vendor" for another party's
	// build, "" when not known (an older agent, no list holds it). Only the distribution's own build is judged by a rule that reads
	// what the distribution's data does not list (releasedAfterFix). PkgOriginUpstream marks an agent's reading of the upstream release
	// the machine runs (runningUpstream).
	PkgOrigin string `json:",omitempty"`
	// Banner is what a service says about its build beside the version (nmap's extrainfo, "Ubuntu Linux; protocol 2.0"); "" when
	// none. Untrusted; only read for the platform it names.
	Banner string
	// ReportedSource is, on a person's correction of a reported row (Source "manual", inventory INV-41), the source of the row it
	// replaces: the distribution and platform rules of that source still hold (builtBy, #950); "" otherwise.
	ReportedSource string
	// Correction names the person's correction this row is ("it@acme.example corrected OpenSSH 10.2 (nmap) to OpenSSH 10.2p1 on
	// 17 Nov 2026"), for the history of a finding it closes or reopens; "" otherwise.
	Correction string
	// Replaced is, on a line's row, the value a person had given the line that a newer reading replaced within the last 30 days
	// (inventory INV-73); nil when none. A finding of the line that the first match after it opens or closes says so in its history
	// (replacedNote).
	Replaced *Replaced `json:",omitempty"`
	// SetBy is, on a person's entry (Source "manual"), who entered the version: a finding a person's change of it closes is
	// handled by that person, not by Vedette, and one it opens again names them; "" when not known or not a person's entry.
	SetBy string
	// Superseded names, on a reported row, a person's correction of an earlier reading of it that rests since the source moved on
	// (inventory INV-41, #950); "" otherwise.
	Superseded string
	// Key is the row's identity in inventory (source, vendor, product, version): a row that comes back with the Key of a "not installed"
	// mark is that very row (INV-6c). MarkedAt is, on a row of Asset.NotInstalled, when the person said it is not installed.
	Key      string
	MarkedAt time.Time
	MarkedBy string // on a row of Asset.NotInstalled: who said it is not installed ("" when unknown)
	// SeenAt is when the row's source last reported it (zero when unknown): for an agent's row, the day of the list its version
	// comes from, which the finding page names once no agent reports the device.
	SeenAt time.Time
	// Guess: a sensor only guessed the row (inventory's os_guess reading: an OS fingerprint, an ESXi build the build table does not
	// list); it is never matched until a person gives the software with its version.
	Guess bool
	// SelfStated: the reading is what the device states about its own firmware on its management interface, as the scan that read it
	// marked it (inventory MatchSoftware.SelfStated: an iLO's page, an ESXi host's API); never a guess. Its version is the device's word
	// (trustedReading).
	SelfStated bool `json:",omitempty"`
	// stated: the row holds the very release of the network OS the device states about itself (statedRow, set by deviceSoftware):
	// whoever recorded it, its version is the device's own word.
	stated bool
	// Platform is a person's answer about the system the line runs on (inventory INV-60: a correction of the line, never of the device's
	// OS), while the evidence it was given against holds; zero when none. It decides a platform question (platformCheck, installOf),
	// never proves (the closing gate reads no person's platform).
	Platform PlatformSaid `json:",omitzero"`
	// Ports are the TCP ports a network scan read the row on (inventory MatchSoftware.Ports), lowest first: the service a finding of it
	// is about. nil for every other row.
	Ports []int `json:",omitempty"`
	// LinePorts and LineReadAt are, on every row of the line, what all its network readings say, also the ones inventory folds into
	// another row (inventory MatchSoftware.LinePorts): the open TCP ports they were read on, lowest first, each with its newest reading,
	// and the newest network reading of the line (zero when none). A mitigation is checked on them (checkMitigations).
	LinePorts  []PortRead `json:",omitempty"`
	LineReadAt time.Time  `json:",omitzero"`
	// AIProduct is the catalogue product the customer's AI chose for the line when nothing else identifies it (aiidentity.go: one
	// choice per cleaned publisher and name, set on the line when findings reads its device); nil otherwise. It only opens: a version
	// inside one of its ranges is a finding, and what its ranges say otherwise decides nothing (devMatch.aiGuard). Its package metadata
	// gives one the same way, with Method IdentityMetadata (metaidentity.go), before the AI is asked.
	AIProduct *AIProduct `json:",omitempty"`
	// Meta is who built and who made a packaged row as its package database tells (inventory's pkg_meta: hosts and labels only): read
	// for the identity of a vendor's package (metaidentity.go); zero for every other row.
	Meta observe.PkgMeta `json:",omitzero"`
	// metaTie: the vendors the row's metadata points at and their products, when it names no single product: the AI is offered them
	// (unlinkedOf); nil otherwise.
	metaTie *metaTie
	// winAs: the row is one reading of a Windows line whose full build is a client and a server release with no CPE naming which
	// (withWindowsCandidates): the releases it may be, the client first; the row carries one of their CPEs. nil otherwise.
	winAs []string
}

// builtBy is the source whose build rules the row follows: the reported row's for a person's correction of it, else its own.
func (s Software) builtBy() string {
	if s.Source == "manual" && s.ReportedSource != "" {
		return s.ReportedSource
	}
	return s.Source
}

// Announcement is one OS a device announces about itself (Asset.StatedOS): the text a network-os.json row reads, and when the device
// last announced that version (zero when unknown).
type Announcement struct {
	OS string
	At time.Time
}

// Asset is what the matcher needs to know about a device.
type Asset struct {
	ID    string
	Name  string // hostname, or the IP when there is none
	OS    string // current operating system as inventory folds it ("Ubuntu 26.04.1 LTS", LLDP "JUNOS 15.1R7.9"); "" when unknown
	Model string // the model the device states ("EX4200-48T"); "" when unknown (Juniper series)
	// StatedOS are the OSes the device announces about itself on the network (LLDP, CDP, MNDP: "JUNOS 15.1R7.9"), as inventory
	// counts them (one per OS, the lowest version of the last day, on the vendor's card confirmed at its address), even when another
	// source's value won OS; nil when none (deviceSoftware reads them, never nmap's guess). Each is the device's word as much as the
	// others: a forged one adds what is checked, it never replaces another.
	StatedOS []Announcement
	// AskedOS is the firmware the device stated in answer to the box's firmware read (inventory INV-71: a printer's IPP
	// attributes): its own maker's firmware, the lowest version within 15 days of its newest answer; nil when none. The box asked it at
	// its own address and card, so no card check applies, but it is the device's word, never verified: its line is stated
	// (firmwareStated), never a trusted reading. SNMPOS wins over it.
	AskedOS []Announcement
	// AgentOS is the OS the device's own agent reports (osquery, Wazuh, the box's own reading), even when another source's value
	// won OS (a person's); "" when no agent reported one. Only it is evidence of the platform of an agent row (#790:
	// the folded OS of a Wazuh-only device can be nmap's or DHCP's guess).
	AgentOS string
	// SNMPOS is the OS the device states in answer to Vedette's own SNMP read of its address (source snmp), "" when none: unlike an
	// LLDP frame, which any host on the wire can send with another device's MAC, it is the device answering at its own address
	// (only it may make a Junos statement count for scan-seen rows).
	SNMPOS string
	// SNMPOSAt is when the device last stated SNMPOS (zero when unknown): the time of the version of its network OS row (deviceOS,
	// known_version.seen_at).
	SNMPOSAt time.Time
	// SNMPModel is the model the device states in answer to Vedette's own SNMP read of its address (source snmp), "" when none, and
	// SNMPModelAt when it last stated it. Model may be a passive statement (an LLDP frame, an mDNS or SSDP answer), which any host can
	// send; only SNMPModel read in the same answer as SNMPOS (trustedModel) lets a vendor's record of other hardware decide.
	SNMPModel   string
	SNMPModelAt time.Time
	// modelFresh says SNMPModel was stated recently enough at the time of the match (snmpFresh): set by atNow where the match or the
	// closing gate reads the device at a time (newDevMatch, gateGoneOf); false anywhere else, where no SNMP model is trusted.
	modelFresh bool
	// MAC is the device's MAC at its own address (inventory's current MAC of a device with an IP), "" when none: with an OUI of Juniper
	// Networks it lets an LLDP statement of Junos count for the device's scan-seen rows (networkStated).
	MAC string
	// ManualOS is the OS a person set on the device (inventory INV-41), "" when none: a person's answer to "Could not be checked",
	// evidence of the platform of every row (platformOS).
	ManualOS string
	Software []Software
	// OSCorrection names a person's corrected OS ("it@acme.example set the OS to Alpine Linux 3.23 on 17 Nov 2026", inventory INV-41),
	// for the history of a finding it closes or reopens (#950); "" when none.
	OSCorrection string
	// ModelCorrection names a person's model of the device (inventory INV-66, "it@acme.example set the model to MX480 on 17 Nov 2026"; with "; the
	// device states EX4300-48T, which decides" when its own model is the Model above): the series and hardware notes say that a person set it;
	// "" when none.
	ModelCorrection string
	// StaleCorrections names the device's resting corrections (inventory INV-41), for the history of a finding that stops
	// matching because of one; nil when none.
	StaleCorrections []string
	// NotInstalled are the reported rows a person said are not installed on the device (inventory INV-41 (6)), as the source reports
	// them, with Correction naming the person; they are not in Software. The open findings only they produce close (INV-6c).
	NotInstalled []Software
	// rejectedBy is, per cleaned publisher and name, the products a person said the line is not ("Not this product", by
	// CatalogueProduct.key) and who said it: a finding opened through the AI's choice of one of them closes as that person's
	// (identityRejectedBy); nil when none. Shared, never changed.
	rejectedBy map[nameKey]map[string]string
	// sharedGone tells a finding resting on a shared identification lost it to the feed, read from the same identities as the
	// lines' products (withAIProducts); zero (never gone) when the match did not read them. Shared, never changed.
	sharedGone sharedGone
	// winList is the whole stored exploited list a Windows release row's build month is read from when
	// the match gets only a part of it (Reconcile's backlog and recent writes); nil: the match's own list.
	winList []Vuln
	// windowLines are the device's (CVE, line) pairs (lineKey, storedLine) that hold a CVE outside the reporting window (windowHolds):
	// such an entry is read in full on those lines, for a sure finding only on every other line (windowMode). nil: none.
	windowLines map[string]bool
	// memo keeps what is derived from the device's whole row list once while the list stays the same (deviceMemo); nil: derived at
	// each use.
	memo *deviceMemo
	// checkedBefore is when the device was matched before this match (fnd_device_check, read in the write before it records this one);
	// zero when never. A line's Replaced made after it is news to this match (replacedNote).
	checkedBefore time.Time
}

// deviceMemo is what a device's rows give whatever CVE is read, kept for one use of an unchanged Asset: its architecture (deviceArch,
// agentArch: each reads every row) and its rows' readings (newDevMatch). The closing gate reads each gone finding through its own
// devMatch, so a device closing thousands of findings at once (a kernel row whose running release arrived after its first list)
// derived them thousands of times inside the write transaction; set by applyMatch for its Asset and by newDevMatch for its own
// construction, never stored past them. groups: the device's binaries of one source package (sourceGroupsOf), which every row's
// reading looks up (swInfoOn: sourceNames).
type deviceMemo struct {
	archDone        bool
	arch, agentArch string
	rows            *memoRows
	groupsDone      bool
	groups          sourceGroups
}

// memoRows is newDevMatch's reading of the device's rows for one Windows list (winList, compared by identity: one pass's list).
type memoRows struct {
	winList []Vuln
	sws     []Software
	infos   []swInfo
	keys    []rowNames
}

// rowsDerived counts newDevMatch's derivations of a device's rows (TestGate_ManyGoneFindingsReadTheRowsOnce).
var rowsDerived atomic.Int64

// sameList says x and y are the same list of one pass (the same backing array and length).
func sameList(x, y []Vuln) bool {
	return len(x) == len(y) && (len(x) == 0 || &x[0] == &y[0])
}

// Affected is one NVD cpeMatch entry (vulnerable=true) of a CVE.
type Affected struct {
	CPE   string // CPE 2.3 criteria; a malformed one is ignored
	Range VersionRange
	// AffectedOnly: a CVE record row read beside NVD's whose product's list is not complete (feeds matchRows): a version inside it is
	// affected, a version outside it proves nothing (the record and NVD disagree: the affected answer wins), except a row across release
	// lines beside NVD's fix of the version's own line (asideReader). VendorList: a row of a
	// record list that states what every unlisted version is (complete): an exact version it lists decides like a range.
	AffectedOnly, VendorList bool
	// Lost: a CVE record row of a product an entry of which the record reader could not keep (feeds Range.Lost): beside AffectedOnly,
	// no other reading of the record may prove the line not affected while such a row names it (lostRow).
	Lost bool
	// VendorCNA: the CVE record's assigner is the row's vendor (feeds Range.VendorCNA): a list of exact releases it gives is the vendor's
	// enumeration, where a third party's names the build it tested (explainUnchecked); with the record's fix references, a fix of the vendor's (fixKnown).
	VendorCNA bool
	// CNARow: the row is the CVE record's CNA container's (feeds Range.Origin OriginCNA), whoever the CNA is; false for NVD's and an
	// ADP's rows and wherever the caller does not know (only the catalogue's entries set it): a release it lists exactly may open a
	// finding when a fix on its train is known (cnaExactDecided), so a missing flag never opens one.
	CNARow bool
	// ADPRow: the row is another publisher's ADP container's (feeds Range.Origin OriginADP), read beside NVD's rows for a product only it
	// names (feeds adpBeside): it only ever says "affected" (AffectedOnly), and a finding it alone opens names the ADP as the origin of
	// the ranges (recordDecidedBy).
	ADPRow bool
	// Systems are the operating systems a model's reading limits the row to (RecordReading rows only; reading.go), none for every one.
	Systems []string
	// DefaultUnaffected: a CVE record row of an entry whose defaultStatus is "unaffected" as the row is read (feeds
	// AffectedRow.DefaultUnaffected: a third party's is read as unknown): the entry states every version it does not list unaffected.
	DefaultUnaffected bool
	// LineFix: a release a partial CVE record states fixed above this row's end, for the release line the row ends on (a lone
	// "unaffected" version above every affected row: OSV's fixed); read only by pastRecordFix.
	LineFix string
	// Platforms are the operating systems ("vendor:product") of NVD's "running on" condition of the entry's configuration: the
	// environment the affected product runs on (cpeMatch vulnerable false), never an affected product itself (platformOnly). nil for
	// none and for the CVE record's rows. "*" (feeds PlatformsMore) ends the list when the condition holds more than those systems.
	// PlatformsRead says feeds read the row with a reader that keeps the whole condition (feeds AffectedRow.PlatformsRead): false for a
	// row written before (its systems may lack the condition's applications) and for the CVE record's rows. A CVE's NVD rows are written
	// together, so beside a row with it set, a row without it is the CVE record's (runsElsewhere).
	Platforms     []string
	PlatformsRead bool
	// Hardware is the hardware ("juniper:srx300"; "*" for more than feeds keeps) of NVD's "running on" condition of the entry's
	// configuration: the OS is affected on that hardware only. HardwareRead says feeds read the row with a reader that keeps it
	// (feeds AffectedRow.HardwareRead); false for a row written before (NVD may name hardware it does not show) and the record's rows.
	// Read only to keep NVD's affected answer where the hardware may be the device's (otherHardwareOverNVD), never to narrow it.
	Hardware     []string
	HardwareRead bool
	// parsed is CPE already parsed; nil: parse when read.
	parsed *CPE
}

// ParseCPEs parses once the CPE of every entry of a list just built (Affected and VendorLists), entries with the same CPE sharing one
// parse, with its normalised names, reads each entry's rows as a whole (readTogether), and reads once whether they name Oracle's Java SE
// (oracleNamed): the matcher reads an
// entry's CPE for every software line it compares, and parsing it each time was most of a large device's match. Call it before the list is shared (a cache's list is never written after): a malformed CPE stays unparsed and is read as
// before (ignored).
func ParseCPEs(vulns []Vuln) {
	done := map[string]*CPE{}
	parse := func(afs []Affected) {
		for i := range afs {
			if afs[i].parsed != nil {
				continue
			}
			c, ok := done[afs[i].CPE]
			if !ok {
				if p, err := ParseCPE(afs[i].CPE); err == nil {
					p = p.withNames()
					c = &p
				}
				done[afs[i].CPE] = c
			}
			afs[i].parsed = c
		}
	}
	for i := range vulns {
		parse(vulns[i].Affected)
		parse(vulns[i].VendorLists)
		parse(vulns[i].StatedUnaffected)
		if r := vulns[i].Read; r != nil {
			parse(r.Affected)
		}
		vulns[i].readTogether()
		vulns[i].oracle, vulns[i].oracleRows, vulns[i].rowsVendors = oracleScan(vulns[i].Affected), vulns[i].Affected, affectedVendors(vulns[i].Affected)
	}
}

// cpe is the entry's parsed CPE.
func (af Affected) cpe() (CPE, error) {
	if af.parsed != nil {
		return *af.parsed, nil
	}
	return ParseCPE(af.CPE)
}

// Vuln is a KEV entry with the optional NVD affected configurations.
type Vuln struct {
	CVE string
	// oracle: oracleNamed of oracleRows, read once by ParseCPEs; an entry whose Affected is no longer those rows reads them again
	oracle     bool
	oracleRows []Affected
	// rowsVendors: the normalised vendors of oracleRows' CPEs (cpeVendor), read once by ParseCPEs with oracle
	rowsVendors []string
	// editions: what the maker's own record says of each product it builds in editions (ownEditions), read once by ParseCPEs: read only
	editions map[string]editionList
	// Stamp changes whenever the CVE's record may say something new (feeds RecordStamps): a check of its advisories is keyed on it.
	Stamp      string
	Vendor     string // KEV vendorProject
	Product    string // KEV product
	Name       string // KEV vulnerabilityName: it names the Juniper series a Junos flaw is about
	Ransomware bool
	EPSS       float64   // 0 when unknown
	DateAdded  time.Time // when CISA added the entry to KEV; zero when unknown (Reconcile treats that as backlog)
	// Published is the day NVD published the CVE; zero when unknown, which counts as recent (never old).
	Published time.Time
	// OutsideWindow: the CVE is outside the reporting window (feeds Store.OutsideWindow). A line that holds a finding of it reads it in
	// full (window.go, windowHolds), where that finding is judged as any other; every other line reads it for a sure finding only
	// (sureOld) and is never asked a question about it.
	OutsideWindow bool
	// HasTemplate: a safe scan template checks the CVE (nuclei). The age rule never drops such a pair (#803): the
	// scan engines plan their checks from the device's findings, so the finding must stay for a scan to confirm or clear it (scanDecides:
	// once a source has a record of the CVE).
	HasTemplate bool
	Affected    []Affected
	Source      string // "" or "cisa-kev": the CISA list; "vulncheck-kev": VulnCheck KEV; names the list in evidence texts
	RangesFrom  string // where Affected comes from: "" NVD, RangesCVEOrg or RangesCVEOrgPartial the CNA's CVE.org record
	// Schemed are the ranges a vendor states in its own notation (an ESXi build per release train), read in the version scheme of
	// the product they name: the matcher decides a line by them before the generic comparison when they reach its release line
	// (schemeJudge), and FixOf names the vendor's fixed release of the device's train from them.
	Schemed []SchemedRange
	// Described are the statements of NVD's description of the CVE about releases of a product ("Oracle Java SE 7 Update 17 and
	// earlier"; DescribedStatements): describedJudge reads them for a line past the last release its train's exact rows list.
	Described []Described
	// Lines are what vendor line sources state about the CVE per release line (feeds_line_status), LineCovers the products they speak
	// about it for, LineSupport the support of those products' lines: lineJudge reads them first (M-13).
	Lines       []LineRow
	LineCovers  []LineCover
	LineSupport []LineSupport
	// UnlistedUnaffected are the products whose own CNA states in the CVE record that every version it does not list is unaffected
	// (CVE JSON 5 defaultStatus, feeds UnlistedUnaffected), as CPE names: a release line the rows do not list is then decided by the
	// vendor's word, not left undecided (unlistedLine).
	UnlistedUnaffected []string
	// VendorLists are the rows of those products' lists (feeds UnlistedUnaffected): every version the product's own CNA lists as
	// affected. Read only by the closing gate (rangeProofs), which states every other version of the product unaffected; the matcher
	// reads its own rows (Affected).
	VendorLists []Affected
	// VendorRecord are the rows of the CVE record its product's own CNA wrote that the match does not compare (feeds
	// MatchRead.VendorUnread: a vendor whose versions findings reads with rules of its own, a product with a version scheme, a range
	// in the vendor's notation): only their products and systems are read, by vendorSpeaks.
	VendorRecord []Affected
	// StatedUnaffected are the ranges the product's own CNA states unaffected in the CVE record (CVE JSON 5 "status": "unaffected",
	// feeds MatchRead.Unaffected) of products the generic comparison reads: a version inside one is not affected by the vendor's word
	// when no row that names the line may say it is affected (statedUnaffected); the closing gate reads them as such (rangeProofs).
	StatedUnaffected []Affected
	// Read is the CVE's record as an AI model read it, where it counts (reading.go); nil otherwise. No part of Affected: it only opens.
	Read *RecordReading
	// ReadAnswered: NVD or the record's own fields answer for the CVE now (feeds MatchRead.Answered), so no model's reading of it
	// counts, and a finding one opened is judged like any other; ReadOff: the source of the readings is turned off.
	ReadAnswered, ReadOff bool
	// Origin is who stated Affected: RangeNVD, RangeCNA or RangeADP ("" reads RangesFrom): NVD's when NVD has any, the CVE record's
	// rows read beside them marked (Affected.AffectedOnly, VendorList); the finding stores it (range_origin), RangeCNA when the record's
	// rows beside NVD's are what call it affected (recordDecided).
	Origin string
	// NVDAnswered: the feeds module recorded an answer for the CVE's affected configurations (feeds_affected_cve: NVD's, or the
	// CVE.org record's), even an empty one. False before the NVD pull, with it off or failing: an empty Affected then says nothing
	// about NVD, so the "could not be checked" list does not claim "no NVD data" (#910, #920).
	NVDAnswered bool
	// Distro is what Ubuntu and Debian say about the CVE in their own packages, and Alpine per branch (read only for
	// a CVE of the platform list, distroFixes): per release and source package, fixed in a version or not affected. Empty when the
	// distribution feeds are off or have no word on it.
	Distro []DistroFix
	// DistroLoading: the distributions one of whose feeds is on but holds no row yet (feeds' DistroLoading): a platform-limited
	// CVE whose fixed list that distribution's data gives stays a question then, instead of NVD deciding (it would raise a false finding).
	DistroLoading map[string]bool
	// DistroKept: per distribution ("ubuntu", "debian", "alpine"), the source packages (and "@release" markers) its stored rows of CVEs
	// on no exploited list were kept for (feeds' DistroKept), sorted; no entry when nothing narrows them. A package the list does not
	// hold has no rows of such CVEs yet: the next pull of the feed brings them (distroWaits).
	DistroKept map[string][]string
	// DistroFirstLoad: per distribution, which of its feeds still owe their first download on the box, within the hours it can take
	// (feeds' DistroFirstLoad): a package such a distribution built waits for its data (distroWaits).
	DistroFirstLoad map[string]DistroLoad
	// DistroOn: the distributions ("ubuntu", "debian") whose feed of fixed and affected rows is on and loaded or loading (feeds' DistroOn). A
	// package such a distribution built is judged by its data alone (distroDecides); with its feeds off, NVD's ranges decide as before.
	DistroOn map[string]bool
	// DistroFresh: per distribution ("ubuntu", "debian") whose every feed that states rows is on, not given up and pulled well within
	// feeds' DistroFreshAge, what those feeds' whole files list (feeds' DistroFresh): the releases every one of them lists, the oldest
	// time of their content, and per release the CVEs any of them lists in any package; no entry for any other distribution. Only such a
	// distribution's silence about a release it lists, for a CVE published before that content, decides its own build (distroUnlisted,
	// INV-14). Shared by every entry of a pass: read only.
	DistroFresh map[string]DistroFresh
	// FixRefs: the CVE record's own CNA tagged a reference patch or release notes, or any fix tag while its stored references are still
	// the CNA's (feeds' FixReferenced FixRefShipped; NVD's tags are not read); read with the rows of a record the product's own vendor
	// assigned (Affected.VendorCNA), it states that the vendor shipped a fix (fixKnown). FixAdvisory: its CNA tagged a vendor advisory
	// only (FixRefAdvisory), which may give a workaround alone: read so only beside a release of the version's own line the version is
	// past (fixKnown).
	FixRefs, FixAdvisory bool
	// RequiredAction is the exploited list's required action for the entry ("Apply updates per vendor instructions."); "" for a CVE
	// on no list. Read only by fixKnown, for a row the entry's own key reaches.
	RequiredAction string
	// Unsupported: the CVE's record carries the CVE Program's unsupported-when-assigned tag (feeds UnsupportedWhenAssigned): the vendor
	// no longer supported the product when the CVE was assigned. Read only for an entry on an exploited list (endOfLife).
	Unsupported bool
	// EvidenceAt is the latest date of the CVE's evidence of exploitation that the evidence itself states (feeds' EvidenceAt: an
	// exploited list's date added, a qualifying exploited signal's or dated public exploit's first day, this network's latest
	// intrusion alert naming it); zero when none. Past EvidenceAge the matcher opens nothing for it (evidenceAged, INV-14z).
	EvidenceAt time.Time
	// Signalled: some exploitation signal names the CVE, of any age (feeds' ExploitationSignalled: an exploited-list entry, an exploited
	// statement, a public exploit or scan template, an intrusion alert here). A distribution's "affected, no fix yet" of such a CVE is a
	// finding; of any other it is a decided pair with no finding (exploited).
	Signalled bool
	// FixBounds are, per product every row of which states a fix from the vendor's own source (NVD, or the product's own CNA), those
	// fixes and the latest time any of them can have been stated (feeds FixBounds); a product with any other row (open, unreadable,
	// a third party's, undated) has none. Releases are the release lines of the products the rows name, with the day each was first
	// released (feeds ReleaseLines); their Lines slices are shared between entries: read only. The closing gate's shadow reads both
	// (lineAfterFix): a release line first released after the fix is not affected.
	FixBounds []FixBound
	Releases  []ProductReleases
	// Ends is how far every row of the CVE, of every origin, says each product is affected (feeds ProductEnds), read only for a CVE one
	// of whose release lines came out long after it (lineCameLater); nil otherwise.
	Ends []ProductEnds
}

// ProductEnds is every upper bound the rows of a CVE state for Product: fixed releases (Before, excluded) and last affected ones
// (UpTo, included). Open: some row has no end, is for every version, or cannot be read.
type ProductEnds struct {
	Product      ProductRef
	Open         bool
	Before, UpTo []string
}

// DistroFresh is a distribution's data read as fresh (Vuln.DistroFresh): the releases every file of it that states rows lists, sorted,
// the oldest time of those files' content, and by release the CVEs any of the files lists for it, whatever the package and the status.
type DistroFresh struct {
	Releases  []string
	ContentAt time.Time
	Listed    map[string]cveset.Set
	// Docs and NamesAny are Red Hat's alone (DistroRHEL): the CVEs whose VEX document the box holds at its current copy and has read
	// for the releases it names, and those of them whose document names some release of Red Hat Enterprise Linux (rhelUnlisted).
	Docs, NamesAny cveset.Set
}

// listedHere says the fresh data of distribution d lists the CVE for release (in any package): false when the release is not one it
// lists or the data is not fresh.
func (v Vuln) listedHere(d, release string) bool {
	set, ok := v.DistroFresh[d].Listed[release]
	return ok && set.Has(v.CVE)
}

// FixBound is, for Product, every fix the CVE's sources state (Fixes) and an upper bound on when the last of those statements was made
// (At: the latest update time of the sources whose rows of the product state them: NVD's last modification of the CVE, or the time
// the box's copy of the CVE record was current). Origin is the source of that time (RangeNVD or RangeCNA).
type FixBound struct {
	Product ProductRef
	At      time.Time
	Origin  string
	Fixes   []string
}

// ReleaseLine is one release line of a product ("160", "17.5"), the day it was first released and the day its last support ended.
type ReleaseLine struct {
	Line     string
	Released time.Time
	EOL      time.Time // zero while someone still maintains the line, or when no source says
}

// ProductReleases is the release lines of one product, as the release-date source names it by CPE (endoflife.date).
type ProductReleases struct {
	Product ProductRef
	Lines   []ReleaseLine
}

// exploited says some exploitation signal names the CVE: it is an exploited list's entry, or Signalled.
func (v Vuln) exploited() bool { return v.listed() || v.Signalled }

// RangesCVEOrg and RangesCVEOrgPartial mark a Vuln whose affected versions come from the CNA's CVE.org record because
// NVD has none. Only a complete list (the CNA states what an unlisted version is) may prove "not affected"; on a
// partial one a version outside every row stays a product match, never closed.
const (
	RangesCVEOrg        = "cve.org"
	RangesCVEOrgPartial = "cve.org-partial"
)

// SchemedRange is one range a vendor states in its notation, read in its product's version scheme.
type SchemedRange struct {
	Product string                // the core/productid key of the product it names
	Scheme  *versionscheme.Scheme // the product's version scheme
	Span    versionscheme.Span
	Origin  string // RangeNVD, RangeCNA, RangeADP
	// Unaffected is a range the vendor states NOT affected ("0 before 24.4R1") for every device (feeds unaffectedRows); ModelOnly an
	// affected range that holds only on some models (Juniper's EX4000). Both only ever support "not affected" (schemeJudge), never "affected".
	Unaffected, ModelOnly bool
	// Platforms are the hardware a ModelOnly row holds on, as the record names it ("QRX Series", "ZX4100"); nil when not known.
	// Complete says the row is the vendor's own record stating every version it does not list unaffected (defaultStatus unaffected from
	// the product's own CNA): with Platforms, the vendor's word that the product is affected on that hardware only (otherHardware); on a
	// row that is one release, what lets a release the list does not name be closed (trainCleared).
	Platforms []string
	Complete  bool
	// VendorCNA: the row is the CVE record of the product's own vendor (its CNA assigned it), not a third party's (an ADP's, another
	// CNA's): only such a record, or NVD's rows, states a fix or an unaffected release the closing gate reads.
	VendorCNA bool
	// Unread is a vendor's affected row of the product that does not read in its scheme (Juniper's "22.2" lessThan "22.2*"): no
	// span, never judged; it only says the rows that read are not the vendor's whole word (olderThanEveryStart does not apply).
	Unread bool
	// UnreadLine is the release line an unread row is about, when every bound it states reads in the scheme and all name one line
	// (VMware's "7.0" through "7.0": the whole line 7.0); nil when not known (a bound that does not read, a row that states no version).
	UnreadLine *versionscheme.Version
}

// rangeOrigin is the origin of the ranges the matcher compares for v (fnd_finding.range_origin).
func (v Vuln) rangeOrigin() string {
	switch {
	case v.Origin != "":
		return v.Origin
	case v.fromCVEOrg():
		return RangeCNA
	}
	return RangeNVD
}

// listName is how texts name the list the entry is on: VulnCheck's entries are never called CISA's.
func (v Vuln) listName() string {
	if v.Source == SourceVulnCheck {
		return "VulnCheck KEV"
	}
	return "CISA"
}

// SourceVulnCheck is Vuln.Source and KevInfo.Source of an entry only VulnCheck KEV lists.
const SourceVulnCheck = "vulncheck-kev"

func (v Vuln) fromCVEOrg() bool {
	return v.RangesFrom == RangesCVEOrg || v.RangesFrom == RangesCVEOrgPartial
}

// rangesBy names the source of v's affected versions in a sentence (first: at its start).
func (v Vuln) rangesBy(first bool) string {
	switch {
	case !v.fromCVEOrg():
		return "NVD"
	case first:
		return "The CVE.org record"
	}
	return "the CVE.org record"
}

// DistroLoad is which of a distribution's feeds still owe their first download: Fixed, its fixed and affected rows; Statements, Ubuntu's
// "not affected" statements.
type DistroLoad struct{ Fixed, Statements bool }

// DistroFix is one distribution's word on a CVE for one source package of one release (feeds.DistroFix).
type DistroFix struct {
	Distro  string // "ubuntu", "debian" or "alpine" (DistroAlpine)
	Release string // "24.04", "12", "3.23" (an Alpine branch)
	Package string // source package
	Status  string // "fixed", "not_affected", "open" (affected, no fix yet) or "under_investigation" (distroTriage)
	Fixed   string // the first fixed version (status fixed)
	// Pro: the word is about the package as Ubuntu Pro (ESM) ships it: the fix is in Ubuntu Pro only (status fixed), or Ubuntu tracks
	// the package for the release only in an Ubuntu Pro pocket, so its fix would come through Ubuntu Pro (status open)
	Pro    bool
	Reason string // status open from Debian: why no security update comes (feeds.DistroReason*), "" otherwise
	// AlmaOwn: a fix of AlmaLinux's own advisory (feeds.DistroFix.AlmaOwn), a build AlmaLinux made itself: it decides AlmaLinux devices
	// only, never a Red Hat Enterprise Linux or Rocky Linux package (chooseRPM)
	AlmaOwn bool
}

// distroTriage is the status of a distribution's word "this CVE is being triaged for this package" (feeds.DistroTriage: Ubuntu's
// under_investigation, Debian's undetermined): it decides nothing, and the pair stays undecided with DistroTriaging.
const distroTriage = "under_investigation"

// Evidence is the explanation shown with a finding.
type Evidence struct {
	Summary   string
	Template  string // scan template id, only for basis scan
	Request   string
	Response  string
	CheckedAt time.Time
	// Agent: the version compared is the one the device's own agent reports installed (an "agent" software row: osquery, Wazuh,
	// the box's package list), not a banner, a scan's guess or a person's entry. The page then says "Detected by the
	// agent" and does not ask the person to look the version up.
	Agent bool
	// AgentRow: a product-only match (basis product) on a row the device's own agent reported: the agent gave the installed
	// version and Vedette could not compare it with NVD's data, so the page does not say the version is missing or ask to add it.
	AgentRow bool
	// Prior is, on a finding a person confirmed (basis person), the basis it had before: Undo returns to it. Stored, never sent.
	Prior Basis
	// Source is, on a version match (basis version), who stated the version when it is the device itself over a channel that
	// answers for it: SourceSNMP (the device's answer to Vedette's SNMP read with its community) or SourceAgent (the device's own
	// agent: its OS or package list); "" otherwise (a banner, an OS guess, a person's entry). Set only when the version is inside a
	// range with an end that covers it (a fix exists past it): then the finding is confirmed (INV-2, Finding.ByDevice).
	Source string
	// Read is the reading of the software row the matcher compared (who read it, its version and package release, when): stored with a
	// version match, never sent. A later proof that the same software's version moved outside every range is an update the device got
	// (Finding.FixedByUpdate) only against it; nil on a finding written before it was kept (priorReading then reads the sentence).
	Read *Reading
	// Identity is, on a finding opened through the product chosen for the line (Software.AIProduct: by the customer's AI, or from its
	// package metadata), that choice: the finding page says "Identified by AI as <title>" or "Identified from package metadata as
	// <title>" and offers "Not this product". nil for any other finding.
	Identity *IdentityNote `json:",omitempty"`
	// Community is, on a finding a reading opened (range origin ai_read), that the reading came from the shared research feed of other
	// boxes (research mode community, LineStatement.IsCommunity), not from this box's own research: the lists say "From the community"
	// instead of "Found by your AI". A copy of the reading's mode, set where the reading opens the finding (checked.go) and written
	// again with the evidence on every match, so it follows the reading the finding stands on now.
	Community bool `json:",omitempty"`
	// ByReading: the versions the device was compared with are a model's reading of the CVE's record (reading.go), whatever opened the
	// finding: what words the finding says so (Finding.ReadByAI). Written again with the evidence on every match.
	ByReading bool `json:",omitempty"`
	// OnSystem: the reading that opened the finding is limited to operating systems and the line was known to run one of them, so a box
	// that later loses sight of the system withdraws nothing (readingGone).
	OnSystem bool `json:",omitempty"`
	// Hardware is, on an open finding of a Junos OS line whose CVE the vendor's own record lists only on other hardware than the model
	// the device states (hardwareNoteOf), that record's hardware, the model and why Vedette keeps it open: the finding page and the
	// lists offer a person's "Not relevant" with it. Written again with the evidence on every match and with a hold of cause
	// hardware_unproved (TrHeld); nil otherwise.
	Hardware *HardwareNote `json:",omitempty"`
	// Held is, on an open finding the match no longer detects that nothing proves gone, the closing gate's cause (GateCause): the
	// finding stays open and listed until the data detects it again (cleared then), proves it gone, or a person handles it (TrHeld).
	Held GateCause `json:",omitempty"`
	// HeldWhy is, on a held finding, the note of its newest held event (gateGone.why: what changed and what the data states, "" when
	// the cause says it all): a hold whose note changes (the device moved to another version) is told again. Stored only.
	HeldWhy string `json:",omitempty"`
	// Recheck is, on a finding Vedette closed as data_corrected before the closing gate decided such closes (migration 0009 marks
	// them), the closing gate's one look still to come: the next match that reads its CVE asks the gate and opens it, held, unless the
	// gate proves it gone (TrRecheck). Stored only.
	Recheck bool `json:",omitempty"`
	// MitigationSilence is, on a finding the network went quiet on while a person's mitigation held it (silenceVia: its network-only
	// line gone, a safe check clear; WhyMitigationSilence), that this silence is the measure's own effect, not proof the flaw is gone.
	// It stays through a reopen, another handling and a hold, so the line's absence never closes the finding later (gateGoneOf), and
	// goes with the next detection (whose evidence replaces this). Stored only.
	MitigationSilence bool `json:",omitempty"`
}

// IdentityNote is the identification a finding rests on when the line's own names do not reach the CVE (Evidence.Identity).
type IdentityNote struct {
	Method          string // IdentityAI or IdentityMetadata
	Vendor, Product string // the catalogue product chosen
	Title           string // its readable name
	// Publisher and Name are what the choice is stored under: the line's cleaned publisher and name (IdentityKey) for the AI's, the
	// CNA (metaPublisher) and the package's name for its metadata's.
	Publisher, Name string
	// Basis says, for an identity from package metadata, which of the package's fields pointed at the vendor; "" for the AI's.
	Basis string `json:",omitempty"`
	// ConfirmedBy and ConfirmedAt: a person confirmed the metadata's product for the finding's line (confirmidentity.go), so the
	// match read it as the line's own product; "" and zero otherwise.
	ConfirmedBy string    `json:",omitempty"`
	ConfirmedAt time.Time `json:",omitzero"`
	// Shared: the product is the signed identity feed's (another Vedette box's AI chose it), used because this box's AI has not
	// answered for the name; Method is IdentityAI. The API names it method ai_shared.
	Shared bool `json:",omitempty"`
}

// Reading is one reading of a software row as the matcher compared it (Evidence.Read).
type Reading struct {
	Software string    // the software's name without its version ("WinRAR")
	Source   string    // the row's source (Software.Source: agent, snmp, manual, nmap, scan, ...), "" when unknown
	Version  string    // the version compared ("6.24")
	Pkg      string    // the package release of a distribution's package ("10.2_p1-r1", "1:9.6p1-3ubuntu13.14"), "" otherwise
	At       time.Time // when the source read it (Software.SeenAt), zero when unknown
}

// readingOf is the reading of row s as the matcher compares it.
func readingOf(s Software, in swInfo) *Reading {
	pkg := clean(strings.TrimSpace(s.PkgVersion))
	if in.upstreamBuild { // compared as its upstream release
		pkg = ""
	}
	return &Reading{Software: softwareName(s.Display, s.Version), Source: s.Source, Version: clean(in.ver), Pkg: pkg, At: s.SeenAt}
}

// The device-stated sources of Evidence.Source.
const (
	SourceSNMP  = "snmp"
	SourceAgent = "agent"
)

// deviceStated reports whether the evidence says the device itself stated the version that is inside the affected range.
func (e *Evidence) deviceStated() bool {
	return e != nil && (e.Source == SourceSNMP || e.Source == SourceAgent)
}

// Match is a finding the matcher would create: suspected, or confirmed when the device itself stated the version (Evidence.Source).
type Match struct {
	CVE             string
	SoftwareID      string
	SoftwareDisplay string
	Basis           Basis
	Confidence      float64
	Severity        Severity
	Evidence        Evidence
	why             string // The sentence of a match the distribution's fix proves on a platform-limited CVE (MatchResult.OtherPlatform)
	// upstream: a match on NVD's upstream ranges of a package whose distribution names no fix of it (upstreamJudges, for data of fixed
	// releases only), or the suspected finding of a triaged exploited CVE (triagedAffected): never the device's confirmed word
	upstream bool
	// byReading: the finding rests on a model's reading of the record's text alone (readingMatch): range origin RangeReading
	byReading bool
	// onSystem: that reading is limited to operating systems, and the line is known to run one of them (Evidence.OnSystem)
	onSystem bool
	// every: a product match on a line without a version Vedette can read whose entry's rows list every version of the product as
	// affected. Only whether the product runs here is missing, so it is no version evidence (INV-4f): the CVE is asked about on the line
	// (Unchecked.every), never a finding, until a person confirms it or a version typed on the line decides it.
	every bool
	// eol: the same match on an exploited entry that states its product end of life (Vuln.endOfLife, INV-4n): no fix will come, so
	// the version would decide nothing either; it is a finding (versionBacked), never a question, and its fix is to replace the product.
	eol bool
	// everyRow: a version match on a row of every version (NVD's version-less row, the CVE record's "every version is affected"), which
	// no version decides; byDistro: the distribution's own word on its package decided it (distroMatch). Read by sureOld.
	everyRow, byDistro bool
	// lineUnlisted: a "no proof" whose version is on a release line the rows do not speak for (unlistedLine): undecided, asked about
	// with ranges_start_at_branch_only, never a finding and never closed on it.
	lineUnlisted bool
	// waits: the distribution's security data for the package is not on the box yet (distroWaits): no finding, none proved gone.
	waits bool
	// silenced: the producer of the rule that ruled the reading out because it opens nothing any more (quieted: prodDistroUnlisted,
	// prodPastAffected, prodEvidenceAged); "" otherwise. No proof: an open finding of the pair is held with the rule's cause.
	silenced string
	// agreed: the verdict rests on every reading of the record giving it (everyReading); the sentence names them. "" otherwise.
	agreed string
	// stated: the "not affected" rests on a range the product's own CNA states unaffected (statedUnaffected): the vendor's word, read
	// whatever NVD's list names.
	stated bool
	// others: a product match whose NVD list names only other products than the row (#904, nvdOthersOnly): those products ("app
	// installer"), "" otherwise. The agent's version is then compared with nothing, so an agent row is no evidence (confirmedMatch).
	others string
	// backed: a product match that still rests on version evidence: the device's Windows revision is below the fix build NVD
	// gives for the release of the other kind on the same build (winLaterNote, e.g. CVE-2024-43572 on Server 2025 26100.1742).
	backed bool
	// gap: for a match MatchResult.NameOnly drops, why no version could be compared (nameOnlyWhy), for the history sentences; said:
	// the evidence sentence the product match had (what the finding said before name-only matches were dropped), kept for the tests of the rules behind it.
	gap, said string
	listed    bool // NameOnly: the CVE is on the device's could-not-check list (the audit line says so only then, #939)
	// ask: a platform-limited CVE that needs a person's answer on the row (outQuestion): no finding, a could-not-check row.
	// fix: the distribution's fixed releases it was asked against (from Vuln.Distro), for AskedWhy; nil when none.
	fix *platformFix
	ask askKind
	// answer: with ask, the package release a person gave that is no release of the distribution (the question says so).
	answer string
	// answers: with ask platform, the answers of the question with what each decides (platformAnswersFor); nil otherwise.
	answers []UncheckedAnswer
	// otherProduct: no outcome, because the entry is about another product than the row (edgeLegacyOnly: an identity, not a proof that
	// the row is not affected): the pair is not related, and the closing gate holds an open finding of it with that cause (identity_rule).
	otherProduct bool
	// platformSaid: with ask, what the row's evidence names when it names only platforms the platform list says the CVE does not affect
	// (platformState.other); "" otherwise.
	platformSaid string
	// pkgFixed: a proof from the distribution's fixed package release, not from another platform.
	pkgFixed bool
	// each: on the proof NotAffected carries for a CVE, the proof of every software line of the product, this one included (a device
	// with two lines of the product has two sentences: each closed finding takes its own line's, never the other line's).
	each []Match
	// provedOn: for a proof from a version, the version or package release the matcher compared ("" when none: another platform, a
	// distribution's blanket word); stored on the finding it closes (Finding.ProvedVersion).
	provedOn string
	// bounded: a version match inside a range with an end (a fix to install), a CVE record's "every version" (fromZero), below the
	// distribution's fixed package, an exact patch level NVD pins for the version's own patch level (patchLevelDecided), or a release
	// the CVE record's CNA lists with a fix stated above it on its train (cnaExactDecided); not an exact version NVD lists, a range
	// with only a start, or every version (#910: the only match a row NVD alone ties to the entry may give, viaNVD; #913).
	bounded bool
	// Lines are the matches of the same entry on the device's other software lines (another ID than SoftwareID) that stand on their
	// own (version evidence, or a CVE a safe check reads), the best match of each line: a CVE on Java 8 and Java 21 is two findings.
	Lines []Match
	// gate: on a "not affected" or "ruled out", what the closing gate reads from the step that decided it (gateshadow.go); recorded
	// beside the outcome, never read to decide it.
	gate *gateShadow
	// reach: matchOne's nvdReaches of the pair when it read the row through NVD's list (viaNVD): 0 when it did not ask, 1 + whether it
	// holds otherwise; kept by devMatch.noteReach so the coverage does not ask again. Never read to decide anything.
	reach uint8
	// farOff: only a further name of the line reaches the entry (readNames), and the line's version is outside every row about it (outsideRows):
	// rows that do not say every version's status prove nothing by that, and the name alone opens nothing either (scanKeeps)
	farOff bool
	// silent: with outNone, why the matcher left the pair with nothing (silent.go: one of silentCauses), "" for a pair the data does not
	// relate; on judge's outcome, the cause its branch gives the pair if viaNVD drops it (silentOf). Never read to decide anything.
	silent string
}

// otherLines is Match.Lines of best: of the other matches of the entry, the best one of each other software line that would stand
// as a finding by itself (the age and name-only rules of best applied to it).
func otherLines(best Match, matched []Match, v Vuln, now time.Time) []Match {
	var out []Match
	at := map[string]int{}
	for _, m := range matched {
		if m.SoftwareID == "" || m.SoftwareID == best.SoftwareID {
			continue
		}
		if (aged(v, now) && !confirmedMatch(m) || !versionBacked(m)) && !v.scanKeeps(m) {
			continue
		}
		if i, ok := at[m.SoftwareID]; ok {
			if betterMatch(m, out[i]) {
				out[i] = m
			}
			continue
		}
		at[m.SoftwareID] = len(out)
		out = append(out, m)
	}
	return out
}

// MatchResult separates what is new from what the asset already has, so the
// caller knows which pairs to create and which only to touch (idempotent by
// (asset_id, cve), INV-6).
type MatchResult struct {
	// Reached are the software lines with a version that at least one entry of the catalogue reached (the entry names the product:
	// the match found a finding, a question, or proved the version outside every range). A device with none cannot be checked: nothing
	// could be compared with anything (devicecheck.go).
	Reached []string `json:"-"` // not part of the answer the fixtures keep
	// Related, when Reached is empty, are the software lines with a version (as Reached reads them: never a Windows build without its
	// revision) that the data relates to an entry (relatedPair) though no entry reached them: their pairs are stored, undecided or
	// outside the reporting window, so the device was checked all the same (devicecheck.go). Empty when Reached is not.
	Related  []string `json:"-"`
	New      []Match
	Existing []Match // pair already present (open or closed): never recreated or reopened
	// NeedVersion lists, per software, the exploited CVEs of its product that cannot be checked because the
	// software has no usable version: one item for the device, not one finding per CVE.
	NeedVersion []VersionNeeded
	// NotAffected lists the CVEs the device has a finding for that the matcher proves do not apply: every
	// software of the entry's product has a readable version outside every NVD range (or its OS release is not one
	// the entry lists), none needs a version, none matches. Evidence.Summary is the sentence that closes the finding.
	NotAffected []Match
	// Unlisted lists the CVEs the device has a finding for whose "Multiple Products" entry NVD lists only other products
	//: no finding, and no proof either (NVD's list can lag the vendor's advisory), so the finding stays open for a
	// person. Evidence.Summary is the sentence of its no_longer_matches history row.
	Unlisted []Match
	// OtherPlatform lists, whatever the device already has, the CVEs ruled out only because the evidence names another platform
	// than the one the CVE affects (CVE-2026-123158 on an OpenSSH that says it is Ubuntu's build). Evidence.Summary is
	// the reason ("… affects only …; the software reports 9.6p1 Ubuntu 3ubuntu13.20."), for a page that lists none of them, such as
	// exposure's. A device that has the finding also gets it in NotAffected, with the sentence that closes it.
	OtherPlatform []Match
	// Aged lists, whatever the device already has, the matches the age rule drops (S-TIER-4): the KEV CVE was
	// published more than AgeLimit ago and the match is product-only (basis product: no version compared). No finding is made
	// for it; the service closes an open suspected finding of
	// that pair with Evidence.Summary (AgedNote first) as its note, and a later confirmed match reopens it. Exposure lists
	// them as ruled out, with the reason.
	Aged []Match
	// NotComparable lists the exploited CVEs of the network OS the device states (network-os.json) when its version has no order
	// Vedette can compare (scheme none, classic Cisco IOS "15.2(4)M3"; #910 phase 1): no finding and no "add the version" item,
	// for the "could not be checked" list (reason not_comparable); and, on the OS row whose version it orders, the entries CISA's key
	// names but whose NVD list names only another product (Reason NotComparableOtherProduct, #919).
	NotComparable []NotComparable
	// NameOnly lists, whatever the device already has, the matches that rest on the product name only: basis product with
	// no version evidence (not NVD's "every version", not a Windows fix build the revision is below), other than a CVE a scan
	// template checks on a row the agent did not report (the scan is its check). No finding is made for it; the CVE goes to
	// Unchecked like any row Vedette could not compare, and the service closes an open suspected product finding of that pair with
	// Evidence.Summary (NameOnlyNote first) as its note. A later match that compares a version reopens it.
	NameOnly []Match
	// Unchecked lists, per software row, the CVEs of software the device has that gave no finding, no NeedVersion item and no proof
	// on that row's line (#910 phase 1, uncheckedRow, askRow): a row CISA's key or NVD's list names that Vedette could not compare,
	// a distribution's package its distribution's data has no word on, a version only the device or a person may state, a product
	// match the age rule drops, and NotComparable. A finding or an item of the CVE on another line does not take a row's place
	// (apart). Independent of have.
	Unchecked []Unchecked
	// Silenced lists the (row, CVE) pairs a rule of what the match no longer opens ruled out (silence.go: a distribution's data that
	// never lists the CVE for the release, a version past every affected one with a fix known, an exploited CVE whose evidence is
	// too old): no finding, no question, no proof. The pass keeps a question of such a pair a person answered (answeredSilenced): their
	// answer holds. Independent of have.
	Silenced []Unchecked
	// Asked lists, whatever the device already has, the platform-limited CVEs no row decides until a person answers: the
	// platform is not known, or it is the distribution of the fixed list and the package release is not. No finding; each is in
	// Unchecked with its question, and the service closes an open suspected finding of the pair with Evidence.Summary (AskedNote
	// first). The answer reopens it (a release below the fix) or proves it (closed with that reason).
	Asked []Match
}

// AgeLimit is the age from which a KEV CVE becomes a finding only on confirmed evidence: published before now minus
// 365 days, judged at each match, so a CVE ages out by itself.
const AgeLimit = 365 * 24 * time.Hour

// AgedNote starts the note of a finding the age rule closed (S-TIER-4); ReopenOnMatch recognises it.
const AgedNote = "Older than 12 months and matched by the product name only"

// aged reports whether v is older than AgeLimit: its age runs from the LATER of the
// day NVD published it and the day the exploited list added it (DateAdded: CISA's, or VulnCheck's for an entry only it lists),
// so KEV news is never hidden (CVE-2008-4250 added in 2026 is recent). An unknown day of either kind is never aged: a missing
// date never closes a finding.
func aged(v Vuln, now time.Time) bool {
	cut := now.Add(-AgeLimit)
	return !v.Published.IsZero() && v.Published.Before(cut) && !v.DateAdded.IsZero() && v.DateAdded.Before(cut)
}

// confirmedMatch reports whether a matcher's match on an old KEV CVE stands: it
// compared a version (whoever gave it: the agent, the distribution, SNMP or LLDP, a person, a service's
// banner) or a scan engine hit it. A product-only match is dropped (an old CVE NVD lists every version of the product affected by,
// on a line without a readable version, stays asked about: Unchecked.every): the noise of XP-era rows on Server 2025, while
// CVE-2018-13379 on an unpatched FortiGate stays. Labels are unchanged (a banner stays suspected, a typed version is the person's word). A product
// match on a row the device's own agent reported (Evidence.AgentRow) stands too: the agent gave the installed version and only
// Vedette could not compare it, which is agent evidence, not a guess (an unpatched Windows Server 2025 build 26100.1742 had
// CVE-2024-43572 and CVE-2024-43573 closed for their age). Not when NVD's list names only other products than the row (#904,
// Match.others: CVE-2015-1671 lists .NET Framework, Lync, Silverlight and Live Meeting, CISA "Microsoft Windows"): the agent's
// version is then compared with nothing NVD names, so the age rule drops it like any product-only guess.
//
// A product match on an agent row is no longer confirmed: the agent gave a version Vedette could not
// compare, which is no version evidence. confirmedMatch is versionBacked.
func confirmedMatch(m Match) bool {
	return versionBacked(m)
}

// versionBacked says whether a match rests on version evidence: a version or scan match, or a Windows fix build the device's revision
// is below (Match.backed). NVD's list of every version on a line without a readable version (Match.every) is not: the product's name is
// all that matched, and a name alone never opens a finding (INV-4f); the line is asked whether the product runs there.
func versionBacked(m Match) bool {
	return m.Basis != BasisProduct || m.backed || m.eol
}

// answered says a source has a record of the CVE: NVD answered for its affected versions, or a record (NVD's or the CVE Program's) gave its
// publication day. An entry an exploited list has just added has neither until the feeds bring one: nothing says yet which versions it
// is about.
func (v Vuln) answered() bool {
	return v.NVDAnswered || len(v.Affected) > 0 || !v.Published.IsZero()
}

// scanDecides says a match of v on the product's name alone stays a finding, for the safe check to confirm or clear: a check reads the
// CVE, and a source has a record of it. Before any has, the pair is a question (no_nvd_data, waiting for the data): the closing gate rightly
// holds a finding of an exploited CVE on anything weaker than a statement, so one opened on the name would stay although the record then
// leaves the version out.
func (v Vuln) scanDecides() bool { return v.HasTemplate && v.answered() }

// scanKeeps says m, a match of v on the product's name alone, stays a finding for the safe check (scanDecides). Not one whose version is outside
// the list and whose name a rule or a table gave the line (Match.farOff): it is asked about, like a CVE no check reads.
func (v Vuln) scanKeeps(m Match) bool { return v.scanDecides() && !m.farOff }

// Gap is, for a match MatchResult.NameOnly lists, why no version could be compared ("Vedette cannot compare version 15.2(4)M3 of …").
func (m Match) Gap() string { return m.gap }

// NameOnlyNote starts the note of a finding closed because it rested on the product name only; ReopenOnMatch recognises it.
const NameOnlyNote = "Closed: no version evidence"

// nameOnlyWhy says, for a match NameOnly drops, why no version was compared: the reason the "Could not be checked" list gives it
// (uncheckedReason), in a sentence, and plainly for a Windows build core/winrel does not know (an Insider build newer than the table).
func nameOnlyWhy(s Software, in swInfo, v Vuln, r UncheckedReason, listed bool) string {
	sw := clean(s.Display)
	switch {
	case len(v.Affected) == 0 && !v.NVDAnswered: // Vedette has not read NVD's answer, NVD may have one
		return fmt.Sprintf("Vedette is waiting for NVD's data for %s", v.CVE)
	case !listed && len(v.Affected) == 0 || r == UncheckedNoNVDData:
		return fmt.Sprintf("NVD has not published which products %s affects yet", v.CVE)
	}
	if b, ok := winUnknownBuild(s, in); ok && r == UncheckedNotComparable {
		// Vedette knows its own table and the releases Microsoft's release information lists (feed Windows releases), so a
		// build neither has is an Insider Preview build, for which Microsoft publishes no fixed builds, or newer than the list on the box
		where := "is not a Windows release Vedette knows (an Insider or other pre-release build)"
		if b > winrelNewest() {
			where = "is newer than every Windows release Vedette knows (an Insider build, or a release not yet in its list)"
		}
		return fmt.Sprintf("Windows build %d %s, so Vedette cannot compare %s with the builds NVD lists for %s", b, where, clean(in.ver), v.CVE)
	}
	switch r {
	case UncheckedNoNVDVersions:
		if versionGiven(in.ver) { // NVD may name releases or updates, just nothing Vedette can order
			return fmt.Sprintf("NVD lists %s for %s without versions Vedette can compare with %s", sw, v.CVE, clean(in.ver))
		}
		return fmt.Sprintf("NVD lists %s for %s without versions", sw, v.CVE)
	case UncheckedNotNamed: // the products may be this one under a name Vedette does not tie to it
		return fmt.Sprintf("NVD lists %s for %s, names Vedette does not tie to %s", v.CVE, nvdProducts(v.Vendor, v.Affected), sw)
	}
	if _, _, _, lone := pinnedInside(in, v, keyIDs(v)); lone != "" { // one edition listed, the device's not known
		return fmt.Sprintf("NVD lists %s for the %s edition of %s only, and Vedette cannot tell which edition this is", v.CVE, lone, sw)
	}
	return fmt.Sprintf("Vedette cannot compare version %s of %s with the versions NVD lists for %s", clean(in.ver), sw, v.CVE)
}

// nameOnlySummary is the note of a finding closed for having no version evidence: NameOnlyNote, why, and where the CVE is now.
func nameOnlySummary(v Vuln, why string, listed bool) string {
	where := fmt.Sprintf("so %s is now listed under \"Could not be checked\" for this device", v.CVE)
	if !listed {
		where = fmt.Sprintf("so Vedette does not list %s as a finding", v.CVE)
	}
	return fmt.Sprintf("%s: %s. A finding needs a version Vedette can compare or a scan that finds the flaw, %s. Vedette reopens this finding if a later match compares the version.", NameOnlyNote, why, where)
}

// agedSummary is the note of a finding the age rule closes.
func agedSummary(v Vuln) string {
	return fmt.Sprintf("%s: %s was published on %s and added to %s's list on %s, both more than 12 months ago, and Vedette could not compare a version (it matched the product name only). Vedette reopens this finding when it can compare the version (from the agent, the device or one you enter) or a scan that reads the version finds it.",
		AgedNote, v.CVE, orgtime.CalendarDay(v.Published), v.listName(), orgtime.CalendarDay(v.DateAdded))
}

// agedGapSummary is agedSummary with why no version was compared (nameOnlyWhy) and where the CVE is now.
func agedGapSummary(v Vuln, why string) string {
	return fmt.Sprintf("%s: %s was published on %s and added to %s's list on %s, both more than 12 months ago, and %s. It is listed under \"Could not be checked\" for this device; Vedette reopens this finding when it can compare the version.",
		AgedNote, v.CVE, orgtime.CalendarDay(v.Published), v.listName(), orgtime.CalendarDay(v.DateAdded), why)
}

// agedOthersSummary is the note of a finding the age rule closes because NVD's list names only other products than its row (#904).
// It names the software once; a very long display or product list is clipped by AutoResolve (MaxNote) like any note.
func agedOthersSummary(v Vuln, m Match) string {
	return fmt.Sprintf("%s: %s was published on %s and added to %s's list on %s, both more than 12 months ago, and NVD lists it for %s, not %s, so no version could be compared. Vedette reopens this finding if NVD's data names this software or a scan finds it.",
		AgedNote, v.CVE, orgtime.CalendarDay(v.Published), v.listName(), orgtime.CalendarDay(v.DateAdded), m.others, m.SoftwareDisplay)
}

// SettledKEV is how long a "Multiple Products" entry must have been in KEV before NVD's product list for it is taken as
// settled, so that an old product finding NVD's list leaves out may close by itself. Recent entries stay
// open at medium with the note, because NVD's list lags the vendor's advisory in the months after publication.
const SettledKEV = 365 * 24 * time.Hour

// VersionNeeded is a software whose product is on the exploited list but whose version is missing or unreadable.
type VersionNeeded struct {
	SoftwareID, Software string
	Version              string   // as stored; "" when missing
	CVEs                 []string // the CVEs that the version would decide, in list order, each once
}

func isMultiProduct(product string) bool {
	return strings.EqualFold(strings.TrimSpace(product), "multiple products")
}

// ValidCVE reports whether s matches ^CVE-\d{4}-\d{4,}$.
func ValidCVE(s string) bool {
	rest, ok := strings.CutPrefix(s, "CVE-")
	if !ok {
		return false
	}
	year, seq, ok := strings.Cut(rest, "-")
	if !ok || len(year) != 4 || len(seq) < 4 {
		return false
	}
	for _, part := range []string{year, seq} {
		for i := 0; i < len(part); i++ {
			if !isDigit(part[i]) {
				return false
			}
		}
	}
	return true
}

// MatchAsset matches the asset's software against the KEV entries. have holds
// the CVEs the asset already has a finding for (any status). Vulns with an
// invalid CVE id are skipped. Per CVE at most one match is produced, the
// strongest one (version before product, then input order).
//
// Per software: the KEV key must match (or, for "Multiple products", the vendor; then
// only an NVD entry naming the software itself can give a finding), or NVD's
// CPE list for the entry names the software (#910, viaNVD: CISA names a component such
// as "Chromium V8" or "Win32k", or another product); that path gives only a version
// match or a proof, never a product match nor an "add the version" item.
// Then the NVD configurations decide: the version inside a range gives
// basis version, outside every applicable range gives no finding, a given
// version that cannot be compared (no NVD data, a scheme Vedette cannot read,
// such as Cisco "15.2(4)M3") gives basis product at severity medium. A software
// with no version at all (missing, a placeholder such as "0", or words without a
// number such as "latest") gives no finding for an undecided CVE: the CVE is
// counted in the software's NeedVersion item instead, unless NVD lists every
// version of the product as affected (then basis product, medium).
func MatchAsset(a Asset, vulns []Vuln, have map[string]bool, now time.Time) MatchResult {
	return newDevMatch(a, vulns, now).result(nil, have)
}

// devMatch is one device prepared for the matcher against one list of entries: its rows read once (deviceSoftware, swInfo, KEV keys
// normalised), the rows each entry's NVD list may name, and each entry's reading of the rows, computed when first asked and kept.
// result assembles the MatchResult of the whole list or of a part of it, for the findings the device has, without reading the rows
// again. The result of a part is exactly MatchAsset of that part when the device's Windows list (Asset.winList) is the whole list, as
// the match pass gives it: an entry's reading depends on the device, the Windows list and the entry alone.
type devMatch struct {
	a         Asset
	vulns     []Vuln
	now       time.Time
	sws       []Software
	infos     []swInfo
	keys      []rowNames     // rowKeys of each row
	named     []map[int]bool // #910: per row, the entries whose NVD list may name it
	allRows   []int
	namedRows map[int][]int // entry -> the rows its NVD list may name, in row order
	reads     []*entryRead  // per entry, its reading of the rows; nil until asked
	// own is, per row the AI identified (Software.AIProduct), the row read by its own names alone; nil for every other row.
	own []*ownRow
	// reach: per (entry, row), nvdReaches as the row's reading asked it (noteReach), for the coverage's relation (reachOf); nil until
	// the first.
	reach map[int]bool
	// relatedRow: per row, it reached a pair the coverage relates (pairStates sets it); nil until counted.
	relatedRow []bool
	// speak: the rows by the names speakRows reads, built on first use; speakAt[i] == speakGen marks the rows of the entry being read.
	speak    *speakIndex
	speakAt  []uint32
	speakGen uint32
	// report: the pass's report of the closing gate is on (Service.ShadowGate): each finding the match closes as gone records the
	// gate's answer too. Its rows record what the gate reads from every closing step whatever it says (shadowGate).
	report bool
}

// ownRow is a row the AI identified as its own names alone read it: its reading, its KEV keys and the entries NVD's list may name it in.
type ownRow struct {
	info  swInfo
	keys  rowNames
	named map[int]bool
	// numbering: whether the row's version is of the chosen product's numbering (aiNumbering), computed once; 0 until then.
	numbering int8
}

// entryRead is one entry's reading of every row of the device (matchOne on each), before the findings the device has decide what
// becomes of it.
type entryRead struct {
	best, proved, unlisted, platform, other, asked *Match
	bestRow                                        int
	otherVer                                       string      // other's version
	unproved                                       bool        // a software of this product with a No that proves nothing, or one that needs a version
	needs                                          bool        // a row needs a version to tell
	unchecked                                      []Unchecked // #910: rows of the product that could not be checked
	matched                                        []Match     // every row the entry matches: each software line is its own finding (Match.Lines)
	provedEach                                     []Match     // the proof of every row proved not affected, in row order
	needRows                                       []int       // the rows that need a version, in row order
	outs                                           []rowOut    // every row the entry reached and how (coverage.go), in row order
	// apart are the rows the entry reached that an identity rule says are another product than the entry's (Match.otherProduct), in row
	// order.
	apart []int
	// silenced are the rows a rule of what the match no longer opens ruled out (quieted), in row order: listed only so that a person's
	// answer to an earlier question of the pair holds (MatchResult.Silenced).
	silenced []Unchecked
	// weak are the rows whose chosen product (Software.AIProduct: the AI's or the package metadata's) reached the entry while the
	// row's own names did not, and that the guard left with nothing (aiGuard: a "not affected" or a match without a version of the
	// chosen product decides nothing): the coverage counts such a pair undecided, identity_unproven. In row order.
	weak []int
	// named are the rows of a CVE outside the reporting window that its ranges name (sureRow reads such a row for a sure finding only, so
	// its proof never closes anything): the rows the entry reached all the same, for MatchResult.Reached. In row order.
	named []int
	// visited are the rows the reading read, in row order: every other row speakRows set aside, which no reader of the entry reaches
	// (nvdReaches), so pairStates relates it by the record's and the distribution's names alone (relatedBy).
	visited []int
}

func newDevMatch(a Asset, vulns []Vuln, now time.Time) *devMatch {
	a = a.atNow(now)
	winList := a.winList
	if winList == nil {
		winList = vulns
	}
	vulns = withASABounds(vulns) // every reader of an entry's rows below (the match, the closing gate) reads the same bounds
	var sws []Software
	var infos []swInfo
	var keys []rowNames
	if m := a.memo; m != nil && m.rows != nil && sameList(m.rows.winList, winList) {
		// the same device and list read again (the closing gate, one gone finding at a time): its rows' readings, copied (the gate
		// marks its own copy, and an AI key is appended to the outer keys)
		sws, infos, keys = m.rows.sws, slices.Clone(m.rows.infos), slices.Clone(m.rows.keys)
	} else {
		rowsDerived.Add(1)
		ra := a // the rows' derivation reads the whole list once (deviceArch), not once per row
		if ra.memo == nil {
			ra.memo = &deviceMemo{}
		}
		sws = withoutSites(a, deviceSoftware(a)) // its rows, and the network OS it states with its version
		infos = make([]swInfo, len(sws))
		keys = make([]rowNames, len(sws))
		for i, s := range sws {
			infos[i] = rowInfo(s, ra)
			if d, ok := winDevice(infos[i]); ok {
				infos[i].winNamed = winNamed(winList, d.rel.Product) // the whole list, so both Reconcile writes agree
				infos[i].winBuild = winBuildMonth(winList, d)        // From the whole list, never a part of it
			}
			keys[i] = rowKeys(s, infos[i])
		}
		host := edgeHostOf(a, infos) // Whether Edge Legacy may still be on the device's Windows
		for i := range infos {
			infos[i].edgeHost = host
		}
		setBeside(sws, infos)
		for i := range keys {
			if keys[i].further != nil {
				keys[i].further = infos[i].further // with the lines beside it
			}
		}
		if m := a.memo; m != nil {
			m.rows = &memoRows{winList: winList, sws: sws, infos: slices.Clone(infos), keys: slices.Clone(keys)}
		}
	}
	further := furtherCandidates(furtherOf(infos), vulns)
	named := withCandidates(ownCandidates(sws, vulns), further)
	distroCandidates(infos, vulns, named)
	var own []*ownRow
	for i, s := range sws {
		if len(s.AIProduct.ids()) == 0 || s.AIProduct.Confirmed != nil { // none, a part of the product's family, or a product a person
			continue // confirmed for the line (its own then): the row reads by its own names alone
		}
		if own == nil {
			own = make([]*ownRow, len(sws))
		}
		plain := s
		plain.AIProduct = nil
		own[i] = &ownRow{info: infos[i].unchosen(), keys: keys[i], named: withCandidates(ownCandidates([]Software{plain}, vulns), further[i:i+1])[0]}
		if k := s.AIProduct.Kev; k != "" { // an exploited-list entry the AI chose reaches the row by the entry's own key
			keys[i].keys = append(slices.Clip(keys[i].keys), productid.NormalizeKey(k))
		}
	}
	allRows := make([]int, len(sws))
	namedRows := map[int][]int{}
	for i := range sws {
		allRows[i] = i
		for vi := range named[i] {
			namedRows[vi] = append(namedRows[vi], i)
		}
	}
	for vi := range namedRows {
		slices.Sort(namedRows[vi])
	}
	return &devMatch{a: a, vulns: vulns, now: now, sws: sws, infos: infos, keys: keys, named: named, allRows: allRows, namedRows: namedRows,
		reads: make([]*entryRead, len(vulns)), own: own}
}

// read is entry vi's reading of the device's rows, computed once. A row whose pair with the entry cannot say anything (speakRows) is not
// read: most rows an entry's vendor names are other products of that vendor.
func (d *devMatch) read(vi int) *entryRead {
	if e := d.reads[vi]; e != nil {
		return e
	}
	v := d.vulns[vi]
	r := rowReader{d: d, vi: vi, v: v, ek: keyOf(v)}
	e := &entryRead{bestRow: -1}
	rows := d.allRows
	if v.Vendor == "" && v.Product == "" { // a catalogue CVE on no list: only a row its NVD list may name can be reached
		rows = d.namedRows[vi]
	}
	var asks []Unchecked                                    // askRow's rows, kept below only on a line no other row of it has a word on
	every := d.speakRows(v)                                 // false: only the rows speakRows marked (and keyed ones) can say anything about v
	if v.Read != nil && v.Vendor == "" && v.Product == "" { // a row only the reading names is read too
		rows = d.withRead(rows, every)
	}
	for _, i := range rows {
		keyed := keyedBy(d.keys[i], r.ek)
		if !keyed && !every && d.speakAt[i] != d.speakGen {
			if skippedPair != nil { // tests: the pair read anyway must say nothing
				silent := &entryRead{bestRow: -1}
				var none []Unchecked
				r.row(silent, &none, i, false)
				reached := d.named[i][vi] && d.reachOf(i, vi) // what the coverage takes for granted of a row not read (readersNone)
				skippedPair(v.CVE, d.sws[i].ID, reflect.DeepEqual(*silent, entryRead{bestRow: -1}) && len(none) == 0 && !reached)
			}
			continue
		}
		e.visited = append(e.visited, i)
		if d.a.windowMode(v, storedLine(d.sws[i].ID)) == readSure { // an old CVE on a line no finding of it holds (window.go)
			r.sureRow(e, i, keyed)
			continue
		}
		r.row(e, &asks, i, keyed)
	}
	if len(asks) > 0 {
		e.unchecked = append(e.unchecked, d.unspoken(asks, e, v)...)
	}
	d.reads[vi] = e
	return e
}

// sureRow adds row i's reading of an entry outside the reporting window, on a line that holds no finding of it, to e: its match when
// sureOld takes it (with the row's outcome, for the coverage), and nothing else. The row is read as any row, into a reading of its own.
func (r *rowReader) sureRow(e *entryRead, i int, keyed bool) {
	own := &entryRead{bestRow: -1}
	var none []Unchecked
	r.row(own, &none, i, keyed)
	sure := false
	for _, m := range own.matched {
		if !sureOld(m, r.d.infos[i], r.v, r.d.now) {
			continue
		}
		sure = true
		e.matched = append(e.matched, m)
		if e.best == nil || betterMatch(m, *e.best) {
			e.best, e.bestRow = &m, i
		}
	}
	for _, o := range own.outs {
		e.named = append(e.named, o.row) // the entry names the line's product, whatever the sure rule makes of it
	}
	if !sure {
		return
	}
	for _, o := range own.outs {
		if o.out == outMatch {
			e.outs = append(e.outs, o)
		}
	}
}

// skippedPair, set by tests, is told of every (entry, row) pair read skipped and whether reading it would have said nothing (silent).
var skippedPair func(cve, softwareID string, silent bool)

// rowReader reads one entry against the device's rows (devMatch.read), one row at a time.
type rowReader struct {
	d       *devMatch
	vi      int
	v       Vuln
	ek      entryKey
	key     []identity // keyIDs(v), read once for the rows CISA's key reaches
	haveKey bool
}

// row adds row i's reading of the entry to e, and to asks the row askRow asks about.
func (r *rowReader) row(e *entryRead, asks *[]Unchecked, i int, keyed bool) {
	d, v, vi, ek := r.d, r.v, r.vi, r.ek
	a, now := d.a, d.now
	keep := func(m Match) *Match { return &m } // only a kept match leaves the loop: the loop's own stays on the stack
	s := d.sws[i]
	if d.infos[i].winOnly != 0 { // a Windows build without its update revision: one gate before every reading (winBuildOnly)
		r.buildOnlyRow(e, i, keyed)
		return
	}
	if keyed && !r.haveKey {
		r.key, r.haveKey = keyIDs(v), true
	}
	key := r.key
	nm := d.named[i][vi]
	m, out, info, keyed := readNames(a, s, d.infos[i], v, d.keys[i], ek, key, nm, now)
	if m.reach != 0 { // read with the row's own reading (dm.infos): what the coverage's relation asks too (relatedBy)
		d.noteReach(i, vi, m.reach == 2)
	}
	if p := s.AIProduct; p != nil && p.Confirmed != nil && out == outMatch { // the finding says what its product rests on
		m.Evidence.Identity = p.note()
		m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " No catalogue names this package. " + oneLine(p.Basis, 300) +
			" A person confirmed that this software is " + clean(cmpNonEmpty(p.Title, p.Product)) + ".")
	}
	held := false // the chosen product's range holds a version of another numbering (aiGuard)
	byAI := false
	if d.own != nil && d.own[i] != nil {
		var ownInfo swInfo
		chosen := out
		if m, out, ownInfo, byAI, held = d.aiGuard(i, vi, ek, key, m, out); !byAI { // the row reads as its own names alone read it, here too
			info, nm = ownInfo, d.own[i].named[vi]
			if chosen != outNone && out == outNone && !held && !m.lineUnlisted {
				e.weak = append(e.weak, i)
			}
		}
	}
	// a model's reading of the record's text opens what nothing else decides (reading.go): never over a finding, a proof of "not
	// affected", a person's answer, data still loading or an identity rule
	if out != outMatch && out != outNotAffected && out != outSaid && !m.otherProduct && !m.waits {
		if rm, ok := readingMatch(a, s, info, v, keyed, now); ok {
			m, out, held = rm, outMatch, false
		}
	}
	if out == outNone && info.pkgBuilt() && distroSilence(info, v) == DistroNoFixYet {
		// the distribution's "affected, no fix yet" on its package: no other installation's proof closes the line (unspoken)
		e.unproved = true
	}
	if m.otherProduct { // the entry is about another product than the row: nothing to ask, nothing to count
		e.apart = append(e.apart, i)
		return
	}
	fromMatch := false
	q, quiet := quieted(a, s, info, v, keyed, nm, held, m, out, now)
	if quiet {
		// a rule of what the match no longer opens: ruled out with its sentence, no question, no finding, no proof (silence.go); the
		// pair is listed for a person's answer to an earlier question of it
		fromMatch = out == outMatch
		m, out, held = q, outRuledOut, false
		e.silenced = append(e.silenced, uncheckedOf(s, v, ""))
	}
	if m.lineUnlisted { // no outcome: asked about only on a line no other reading decides (unspoken), as a row askRow lists
		if r, ok := uncheckedRow(a, s, info, v, nm, m, out); ok {
			u := uncheckedOf(s, v, r)
			u.lineUnlisted = true
			u.at = i + 1
			*asks = append(*asks, u)
		}
		return
	}
	if out != outNone {
		e.outs = append(e.outs, rowOut{row: i, out: out, gate: m.gate, fromMatch: fromMatch, waits: m.waits})
	}
	if out == outMatch && m.Basis == BasisProduct && m.others != "" && s.ID == osSoftwareID(a.ID) {
		// #919: the device's own OS, with a version its scheme orders, that CISA's key names but NVD's list does
		// not (CVE-2018-0171, "IOS and IOS XE", NVD only classic cisco:ios): could not be checked, not a product finding;
		// #910 rule 2 reads it as NVD naming another product (not_named, unless NVD gives no version at all)
		e.other, e.otherVer, e.unproved = keep(m), s.Version, true
		if r, ok := uncheckedReason(s, info, v, false); ok {
			e.unchecked = append(e.unchecked, uncheckedOf(s, v, r))
		}
		return
	}
	switch {
	case held && out == outNone: // the line's own names say nothing: possible, for the version's numbering
		u := uncheckedOf(s, v, UncheckedNotComparable)
		u.aiNumbering = true
		e.unchecked = append(e.unchecked, u)
	case out == outRuledOut || out == outNone && (nm || keyed):
		if r, ok := uncheckedRow(a, s, info, v, nm, m, out); ok {
			e.unchecked = append(e.unchecked, uncheckedOf(s, v, r))
		} else if r, silence, ok := askRow(a, s, info, v, keyed, nm); ok && out == outNone {
			u := uncheckedOf(s, v, r)
			u.silence, u.distro = silence, distroWaitOf(info)
			u.at = i + 1
			*asks = append(*asks, u)
		}
	}
	switch out {
	case outNotAffected:
		if e.proved == nil {
			e.proved = keep(m)
		}
		e.provedEach = append(e.provedEach, m)
		if m.why != "" && e.platform == nil {
			e.platform = keep(m)
		}
	case outRuledOut:
		e.unproved = true
		if m.Evidence.Summary != "" && e.unlisted == nil {
			e.unlisted = keep(m)
		}
	case outMatch:
		m.Evidence.Hardware = hardwareNoteOf(a, s, info, v) // the vendor lists the CVE only on other hardware than the stated model
		m.Evidence.Summary += winAsNote(s, info)            // read as one of the releases its build may be: said so
		e.matched = append(e.matched, m)
		// on a tie, a match with version evidence wins (versionBacked): whether the CVE is a
		// finding never depends on the order of the rows; between two without it, the agent's row wins, so its note and
		// agent_row do not depend on the order either (#909)
		if e.best == nil || betterMatch(m, *e.best) {
			e.best, e.bestRow = keep(m), i
		}
	case outQuestion: // No finding until a person answers; listed with the question
		e.unproved = true
		if e.asked == nil {
			e.asked = keep(m)
		}
		u := uncheckedOf(s, v, m.ask.reason())
		u.Answer, u.answers = m.answer, m.answers
		e.unchecked = append(e.unchecked, u)
	case outSaid: // a person's answer about the line's system: decided, asked nothing, proved nothing
		e.unproved = true
	case outNeedVersion:
		e.unproved, e.needs = true, true
		e.needRows = append(e.needRows, i)
	}
}

// unspoken is the rows of asks (askRow's, and readings on a release line the record does not list) whose installation no row of their
// line has a word on for v: an outcome (a finding, a proof, a version or a person's answer it needs, a question). A row already listed
// as unchecked keeps its line asked about, and a distribution's "affected, no fix yet" on any of its packages decides the line. A line holds several readings: two readings of
// one installation share their evidence, so one decided or asked about is not asked about again for the other; another installation of
// the line (a distribution's package beside a third-party build of another release) is decided on its own evidence, so it is asked
// about, one question per line, and the line's proof does not close it (unproved).
func (d *devMatch) unspoken(asks []Unchecked, e *entryRead, v Vuln) []Unchecked {
	words := map[string][]int{} // line -> its rows that have a word on v; -1: a word about the whole line
	asked := map[string]bool{}
	for _, u := range asks {
		asked[storedLine(u.SoftwareID)] = true
	}
	for _, o := range e.outs {
		words[storedLine(d.sws[o.row].ID)] = append(words[storedLine(d.sws[o.row].ID)], o.row)
	}
	for _, u := range e.unchecked {
		words[storedLine(u.SoftwareID)] = append(words[storedLine(u.SoftwareID)], -1)
	}
	for i, s := range d.sws {
		if in := d.infos[i]; asked[storedLine(s.ID)] && in.pkgBuilt() && distroSilence(in, v) == DistroNoFixYet {
			// affected evidence about one installation decides the line, as a finding does: nothing more to ask
			words[storedLine(s.ID)] = append(words[storedLine(s.ID)], -1)
		}
	}
	var out []Unchecked
	done := map[string]bool{}
	for _, u := range asks {
		line := storedLine(u.SoftwareID)
		spoken := slices.ContainsFunc(words[line], func(r int) bool { return r < 0 || u.at == 0 || d.sameInstallation(r, u.at-1) })
		if done[line] || spoken {
			continue
		}
		done[line] = true // one question per line
		if len(words[line]) > 0 {
			e.unproved = true // another installation's proof is not this one's
		}
		out = append(out, u)
	}
	return out
}

// vagueOf says version vague names fewer release numbers than precise and every one of them is precise's ("8.3" of "8.3.6", whatever
// follows the numbers: "8.3+93ubuntu2"): it names the train precise is a release of, not another release.
func vagueOf(vague, precise string) bool {
	v, okV := parseVersion(vague)
	p, okP := parseVersion(precise)
	return okV && okP && len(v.rel) > 0 && len(v.rel) < len(p.rel) && slices.Equal(v.rel, p.rel[:len(v.rel)])
}

// sameInstallation says rows i and j of the device's readings are one installation of their line: the same upstream version (or one of
// them gives none; a version given that does not read is the same only as the same text) and, when both name a source package, the same one or the same package release (two packages one upload of the
// release builds: "5.1-2ubuntu0.4" of the product and of its extras). Two readings of the device's package database where one version
// is a less precise prefix of the other ("8.3" of a package that names only the release train, "8.3.6" of the package that installs it)
// are one installation too: the precise reading's evidence decides it. Two releases of a product installed side by side, or the
// distribution's package beside a build of another release, are two installations, each decided on its own evidence.
func (d *devMatch) sameInstallation(i, j int) bool {
	if i == j {
		return true
	}
	a, b := d.infos[i], d.infos[j]
	// none: the reading gives no version at all; a version that does not read ("20230101.git1a2b3c") or reads as a placeholder on a
	// package with its own release ("0.0~git20230101") still names one installation, the same only as the same text
	none := func(k int, ver string) bool {
		return !versionGiven(ver) && strings.TrimSpace(d.sws[k].PkgVersion) == ""
	}
	unread := func(k int, ver string) bool { return !versionKnown(ver) && !none(k, ver) }
	switch {
	case unread(i, a.ver) || unread(j, b.ver):
		if strings.TrimSpace(a.ver) != strings.TrimSpace(b.ver) {
			return false
		}
	case none(i, a.ver) || none(j, b.ver):
		return true
	default:
		if c, ok := compareBound(a.ver, b.ver); !ok || c != 0 {
			return d.sws[i].Packaged && d.sws[j].Packaged && (vagueOf(a.ver, b.ver) || vagueOf(b.ver, a.ver))
		}
	}
	pa, pb := strings.TrimSpace(d.sws[i].PkgSource), strings.TrimSpace(d.sws[j].PkgSource)
	ra, rb := strings.TrimSpace(d.sws[i].PkgVersion), strings.TrimSpace(d.sws[j].PkgVersion)
	return pa == "" || pb == "" || pa == pb || ra != "" && ra == rb
}

// aiGuard is row i's reading of entry vi (and whether the AI's choice made it) when the AI chose the row's product (Software.AIProduct), from its reading m, out with that
// product: the AI's choice only opens. A version inside the chosen product's ranges (a match with version evidence) is a finding,
// labelled with the identity (Evidence.Identity), unless the row's own names already decide the entry; anything else the chosen
// product's ranges say (outside them, a version needed, a question) decides nothing, and the row reads as its own names alone read it:
// a pair the box has no other word on stays as it was, possible when it was possible, and nothing is closed on the AI's word. The
// identity proves the product, not the version's numbering: a version inside the range that is not of the product's numbering
// (aiNumbering) opens nothing either, and held says so (the CVE is possible for the version's numbering).
func (d *devMatch) aiGuard(i, vi int, ek entryKey, key []identity, m Match, out outcome) (Match, outcome, swInfo, bool, bool) {
	r, s, v := d.own[i], d.sws[i], d.vulns[vi]
	m0, out0, info, _ := readNames(d.a, s, r.info, v, r.keys, ek, key, r.named[vi], d.now)
	// every: rows of every version on a line without a readable version are no evidence, yet the line is asked whether the chosen
	// product runs there (everyAsked), labelled with the choice: a question, never a finding, so the choice still opens nothing alone
	if out == outMatch && (versionBacked(m) || m.every) && out0 != outNotAffected && !m0.lineUnlisted && (out0 != outMatch || !versionBacked(m0)) {
		if !m.every && !d.aiNumbering(i) {
			return m0, out0, info, false, true
		}
		m.Evidence.Identity = s.AIProduct.note()
		if s.AIProduct.Method == IdentityMetadata {
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " No catalogue names this package. " + oneLine(s.AIProduct.Basis, 300) +
				" It is identified as " + clean(cmpNonEmpty(s.AIProduct.Title, s.AIProduct.Product)) + " from that metadata, which the package states itself.")
		} else if s.AIProduct.Linked {
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " The first match of this product found no CVE under its own names: the AI linked it to " +
				clean(s.AIProduct.Vendor+":"+s.AIProduct.Product) + ", a product name NVD's CPE dictionary has.")
		} else if s.AIProduct.Basis == basisListed {
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " No standard data names this software: the Vedette project's daily AI reading of program names placed it as " +
				clean(cmpNonEmpty(s.AIProduct.Title, s.AIProduct.Product)) + ", shared through the signed community feed.")
		} else if s.AIProduct.Shared {
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " No standard data names this software: the AI of another Vedette box identified it as " +
				clean(cmpNonEmpty(s.AIProduct.Title, s.AIProduct.Product)) + ", shared through the signed community feed; this box's AI has not answered for it.")
		} else {
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " No standard data names this software: the AI identified it as " +
				clean(cmpNonEmpty(s.AIProduct.Title, s.AIProduct.Product)) + " among the products of Vedette's catalogue.")
		}
		return m, out, info, true, false
	}
	return m0, out0, info, false, false
}

// noteReach keeps nvdReaches of row i and entry vi as the row's reading asked it.
func (d *devMatch) noteReach(i, vi int, reaches bool) {
	if d.reach == nil {
		d.reach = map[int]bool{}
	}
	d.reach[vi*len(d.sws)+i] = reaches
}

// reachOf is nvdReaches of row i and entry vi: what the row's reading found, else asked now.
func (d *devMatch) reachOf(i, vi int) bool {
	if r, ok := d.reach[vi*len(d.sws)+i]; ok {
		return r
	}
	return nvdReaches(d.a, d.sws[i], d.infos[i], d.vulns[vi])
}

// result is the MatchResult of the entries idx of the list (every entry, in list order, when idx is nil) for a device that has a
// finding of the CVEs in have: MatchAsset of those entries.
func (d *devMatch) result(idx []int, have map[string]bool) MatchResult {
	vulns := d.vulns
	if idx != nil {
		vulns = make([]Vuln, len(idx))
		for k, vi := range idx {
			vulns[k] = d.vulns[vi]
		}
	}
	a, sws, infos, now := d.a, d.sws, d.infos, d.now
	var res MatchResult
	seen := make(map[string]bool, len(vulns))
	need := map[string]int{}     // software id -> index in res.NeedVersion
	decided := map[string]bool{} // CVE -> a finding or an "add the version" item has it (#910: NotComparable then does not list it)
	for k, v := range vulns {
		vi := k
		if idx != nil {
			vi = idx[k]
		}
		if !ValidCVE(v.CVE) || seen[v.CVE] {
			continue
		}
		seen[v.CVE] = true
		e := d.read(vi)
		res.Silenced = append(res.Silenced, e.silenced...)
		reach := func(row int) {
			// a Windows build without its update revision compares with nothing (winBuildOnly): never a reached line
			if s := sws[row]; strings.TrimSpace(s.Version) != "" && infos[row].winOnly == 0 && !slices.Contains(res.Reached, s.ID) {
				res.Reached = append(res.Reached, s.ID)
			}
		}
		for _, o := range e.outs { // a row the entry reached: its product is one the catalogue names
			reach(o.row)
		}
		for _, row := range e.named { // an older CVE that names the product but is read for a sure finding only: the product is known all the same
			reach(row)
		}
		for _, i := range e.needRows {
			s := sws[i]
			n, ok := need[s.ID]
			if !ok {
				n = len(res.NeedVersion)
				need[s.ID] = n
				res.NeedVersion = append(res.NeedVersion, VersionNeeded{SoftwareID: s.ID, Software: clean(s.Display), Version: clean(s.Version)})
			}
			if c := res.NeedVersion[n].CVEs; len(c) == 0 || c[len(c)-1] != v.CVE {
				res.NeedVersion[n].CVEs = append(c, v.CVE)
			}
		}
		best, proved, unlisted, platform, other, asked := e.best, e.proved, e.unlisted, e.platform, e.other, e.asked
		unproved, needs, bestRow := e.unproved, e.needs, e.bestRow
		unchecked := slices.Clip(e.unchecked) // appended to below: never into the kept reading
		if best == nil && other != nil {
			res.NotComparable = append(res.NotComparable, NotComparable{CVE: v.CVE, SoftwareID: other.SoftwareID, Software: other.SoftwareDisplay,
				Version: clean(e.otherVer), Reason: NotComparableOtherProduct})
		}
		if best == nil && platform != nil && !unproved {
			r := *platform
			r.Evidence.Summary, r.why = r.why, ""
			res.OtherPlatform = append(res.OtherPlatform, r)
		}
		if asked != nil && (best == nil || best.byReading) { // a finding only a reading opened takes no other line's question away
			res.Asked = append(res.Asked, *asked)
		}
		switch {
		case best == nil && !needs:
			res.Unchecked = append(res.Unchecked, unchecked...)
		case best == nil: // the rows that need a version have their item; the product's other lines are still asked about
			res.Unchecked = append(res.Unchecked, d.apart(unchecked, e, nil)...)
		}
		if best == nil {
			decided[v.CVE] = needs
			switch {
			case !have[v.CVE]:
			case proved != nil && !unproved: // Only a proof for every software of the product
				p := *proved
				p.each = slices.Clip(e.provedEach)
				res.NotAffected = append(res.NotAffected, p)
			case unlisted != nil:
				// however long ago CISA added it, NVD's list naming other products proves nothing about this one: the closing gate holds a
				// finding of it (others_named)
				res.Unlisted = append(res.Unlisted, *unlisted)
			}
			continue
		}
		if aged(v, now) && !confirmedMatch(*best) && !v.scanKeeps(*best) { // An old KEV CVE only with a version compared or a scan hit; a scannable one stays for the scan
			r := *best
			r.said = best.Evidence.Summary
			reason, listed := uncheckedReason(sws[bestRow], infos[bestRow], v, false)
			r.gap, r.listed = nameOnlyWhy(sws[bestRow], infos[bestRow], v, reason, listed), listed
			r.Evidence.Summary = agedSummary(v)
			switch {
			case r.others != "": // #904: why the agent's version was compared with nothing
				r.Evidence.Summary = agedOthersSummary(v, r)
			case listed: // Why, plainly ("Windows build 26300 is newer than …"), and where the CVE is now
				r.Evidence.Summary = agedGapSummary(v, r.gap)
			}
			if best.every {
				r.gap = everyWhy(sws[bestRow], v)
			}
			res.Aged = append(res.Aged, r)
			// every version listed, no version read: asked on each such line, never dropped
			unchecked = append(unchecked, d.everyAsked(e, v, unchecked)...)
			if !needs { // the product match nothing else decided: it was not checked either (#910), nor the product's other rows
				if r, ok := reason, listed; ok &&
					!slices.ContainsFunc(unchecked, func(u Unchecked) bool { return u.SoftwareID == sws[bestRow].ID }) {
					unchecked = append(unchecked, uncheckedOf(sws[bestRow], v, r))
				}
				res.Unchecked = append(res.Unchecked, unchecked...)
			} else {
				res.Unchecked = append(res.Unchecked, d.apart(unchecked, e, nil)...)
			}
			decided[v.CVE] = needs
			continue
		}
		if !versionBacked(*best) && !v.scanKeeps(*best) { // No finding on the product name alone; a scannable CVE stays, on any row (the scan checks it, #939)
			r := *best
			reason, listed := uncheckedReason(sws[bestRow], infos[bestRow], v, false)
			if listed && isMultiProduct(v.Product) && len(rowEntries(sws[bestRow], infos[bestRow], v)) == 0 {
				listed = false // a vendor's "Multiple Products" reaches every row of the vendor: only one NVD's list names is listed (#920)
			}
			r.gap, r.said, r.listed = nameOnlyWhy(sws[bestRow], infos[bestRow], v, reason, listed), r.Evidence.Summary, listed
			unchecked = append(unchecked, d.everyAsked(e, v, unchecked)...) // every version, no version read: asked on each such line
			if best.every {
				r.gap, r.listed = everyWhy(sws[bestRow], v), true
			}
			r.Evidence.Summary = nameOnlySummary(v, r.gap, r.listed)
			res.NameOnly = append(res.NameOnly, r)
			if !needs { // like the age rule's: the CVE was not checked, nor the product's other rows
				if listed && !slices.ContainsFunc(unchecked, func(u Unchecked) bool { return u.SoftwareID == sws[bestRow].ID }) {
					unchecked = append(unchecked, uncheckedOf(sws[bestRow], v, reason))
				}
				res.Unchecked = append(res.Unchecked, unchecked...)
			} else {
				res.Unchecked = append(res.Unchecked, d.apart(unchecked, e, nil)...)
			}
			decided[v.CVE] = needs
			continue
		}
		decided[v.CVE] = !best.byReading || needs
		b := *best
		b.Lines = otherLines(b, e.matched, v, now)
		found := map[string]bool{storedLine(b.SoftwareID): true} // the lines of the finding
		for _, l := range b.Lines {
			found[storedLine(l.SoftwareID)] = true
		}
		// a line beside another line's finding is not decided by it: asked about, also when it matched by name alone
		res.Unchecked = append(res.Unchecked, d.apart(append(unchecked, d.nameOnlyBeside(e, v, found, unchecked)...), e, found)...)
		if have[v.CVE] {
			res.Existing = append(res.Existing, b)
		} else {
			res.New = append(res.New, b)
		}
	}
	if os, orderable, ok := deviceOS(a); ok && !orderable {
		byCVE := make(map[string]Vuln, len(vulns))
		for _, v := range vulns {
			if _, ok := byCVE[v.CVE]; !ok { // the first, as the loop above reads it
				byCVE[v.CVE] = v
			}
		}
		// an exploited CVE whose evidence is too old opens nothing on the network OS either (evidenceAged, INV-14z): listed apart, so a
		// person's answer to an earlier question of it holds
		scheme := slices.DeleteFunc(notComparable(os, vulns), func(n NotComparable) bool {
			if !evidenceAged(byCVE[n.CVE], now) {
				return false
			}
			res.Silenced = append(res.Silenced, uncheckedOf(os, byCVE[n.CVE], ""))
			return true
		})
		res.NotComparable = append(res.NotComparable, scheme...)
		in := newSWInfo(os, "")
		for _, n := range scheme { // the OS row is not in sws here: its entries are listed only from this
			if decided[n.CVE] { // a finding or an "add the version" item of another row decides it (#910 rule 1)
				continue
			}
			if r, ok := uncheckedReason(os, in, byCVE[n.CVE], true); ok {
				res.Unchecked = append(res.Unchecked, uncheckedOf(os, byCVE[n.CVE], r))
			}
		}
	}
	d.explainUnchecked(res.Unchecked, vulns)
	if len(res.Reached) == 0 {
		res.Related = d.related(idx)
	}
	return res
}

// related is MatchResult.Related of the entries idx (every entry when nil): the lines with a version reach would read that the data
// relates to an entry (relatedBy, asked of the readers only for a row the entry's reading read, as pairStates asks it), but for a row
// an identity rule places on another product (entryRead.apart).
func (d *devMatch) related(idx []int) []string {
	var rows []int
	for i, s := range d.sws {
		if strings.TrimSpace(s.Version) != "" && d.infos[i].winOnly == 0 {
			rows = append(rows, i)
		}
	}
	var out []string
	n := len(d.vulns)
	if idx != nil {
		n = len(idx)
	}
	for k := 0; k < n && len(rows) > 0; k++ {
		vi := k
		if idx != nil {
			vi = idx[k]
		}
		v := d.vulns[vi]
		if !ValidCVE(v.CVE) {
			continue
		}
		e, ek := d.read(vi), keyOf(v)
		rows = slices.DeleteFunc(rows, func(i int) bool {
			if slices.Contains(e.apart, i) || relatedBy(d, i, vi, ek, readersOf(slices.Contains(e.visited, i))) == relNone {
				return false
			}
			if id := d.sws[i].ID; !slices.Contains(out, id) {
				out = append(out, id)
			}
			return true
		})
	}
	return out
}

// apart is the unchecked rows of us on no line that has its own word on the entry: a row that needs a version (its "add the version"
// item lists the entry) and a line of the entry's finding (found). Every other line of the product is still asked about.
func (d *devMatch) apart(us []Unchecked, e *entryRead, found map[string]bool) []Unchecked {
	taken := maps.Clone(found)
	if taken == nil {
		taken = map[string]bool{}
	}
	for _, i := range e.needRows {
		taken[storedLine(d.sws[i].ID)] = true
	}
	var out []Unchecked
	for _, u := range us {
		if !taken[storedLine(u.SoftwareID)] {
			out = append(out, u)
		}
	}
	return out
}

// nameOnlyBeside is, for an entry whose finding is on the lines found, an unchecked row for each other line it matched without version
// evidence (a match on the name or key alone, which otherLines leaves out of the finding) that us does not list yet: the reason the
// name-only path gives its own row (uncheckedReason; a vendor's "Multiple Products" row NVD's list does not name is no candidate).
func (d *devMatch) nameOnlyBeside(e *entryRead, v Vuln, found map[string]bool, us []Unchecked) []Unchecked {
	listed := map[string]bool{}
	for _, u := range us {
		listed[storedLine(u.SoftwareID)] = true
	}
	var out []Unchecked
	for _, m := range e.matched {
		line := storedLine(m.SoftwareID)
		if line == "" || found[line] || listed[line] {
			continue
		}
		i := slices.IndexFunc(d.sws, func(s Software) bool { return s.ID == m.SoftwareID })
		if i < 0 {
			continue
		}
		s, in := d.sws[i], d.infos[i]
		r, ok := uncheckedReason(s, in, v, false)
		if !ok || isMultiProduct(v.Product) && len(rowEntries(s, in, v)) == 0 {
			continue
		}
		listed[line] = true
		if m.every {
			u := everyUnchecked(s, in, v)
			u.identity = m.Evidence.Identity
			out = append(out, u)
			continue
		}
		out = append(out, uncheckedOf(s, v, r))
	}
	return out
}

// everyAsked is, for entry v, an unchecked row for each line it matched only through rows of every version on a line without a version
// Vedette can read (Match.every) that us does not list yet: the CVE is asked about on each such line, never a finding and never dropped
// (INV-4f). A person's "affected" (it runs here) makes its finding; a version typed on the line decides it as any version does.
func (d *devMatch) everyAsked(e *entryRead, v Vuln, us []Unchecked) []Unchecked {
	listed := map[string]bool{}
	for _, u := range us {
		listed[u.SoftwareID] = true
	}
	var out []Unchecked
	for _, m := range e.matched {
		if !m.every || listed[m.SoftwareID] {
			continue
		}
		i := slices.IndexFunc(d.sws, func(s Software) bool { return s.ID == m.SoftwareID })
		if i < 0 {
			continue
		}
		listed[m.SoftwareID] = true
		u := everyUnchecked(d.sws[i], d.infos[i], v)
		u.identity = m.Evidence.Identity
		out = append(out, u)
	}
	return out
}

// everyUnchecked is the unchecked row of a line without a readable version that v's rows of every version name (Match.every): no
// version when the line gives none, else one Vedette cannot compare.
func everyUnchecked(s Software, in swInfo, v Vuln) Unchecked {
	r := UncheckedNoVersion
	if in.given {
		r = UncheckedNotComparable
	}
	u := uncheckedOf(s, v, r)
	u.every = true
	return u
}

// everyWhy is the gap of a name-only match on rows of every version (Match.every): what is missing is whether the product runs here.
func everyWhy(s Software, v Vuln) string {
	return fmt.Sprintf("%s lists every version of %s as affected by %s, and Vedette has no version of it it can read, so only a person can confirm that it runs on this device, or add its version",
		v.rangesBy(true), clean(s.Display), v.CVE)
}

// settled reports whether CISA added v to KEV at least SettledKEV before now; an unknown date is never settled.
func settled(v Vuln, now time.Time) bool {
	return !v.DateAdded.IsZero() && !v.DateAdded.After(now.Add(-SettledKEV))
}

// outcome of one software against one KEV entry.
type outcome uint8

const (
	outNone        outcome = iota // not this product, or a version outside every range
	outMatch                      // a finding
	outNeedVersion                // this product, but only a version would tell
	outRuledOut                   // this product, ruled out without a proof about the version (keeps a finding open)
	outNotAffected                // this product, and its version is proved outside every range
	outQuestion                   // a platform-limited CVE only a person's answer decides (Match.ask)
	// outSaid: a person's answer about the line's system says it runs on none the CVE affects (Software.Platform): no finding, no
	// question, and no proof (the closing gate holds an open finding of it).
	outSaid
)

// nvdProducts names the products of NVD entries for a sentence: "fusion, horizon client, remote console", the first three
// in list order and how many more. Only the vendor's own products are named when NVD lists any (a Fortinet entry may also
// list a Siemens product that embeds it).
func nvdProducts(vendor string, afs []Affected) string {
	var names, own []string
	seen := map[string]bool{}
	for _, af := range afs {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		p, ok := c.Product.Literal()
		if !ok || seen[p] {
			continue
		}
		seen[p] = true
		names = append(names, strings.ReplaceAll(p, "_", " "))
		if cv, _ := c.Vendor.Literal(); productid.Norm(cv) == productid.Norm(vendor) {
			own = append(own, names[len(names)-1])
		}
	}
	if len(own) > 0 {
		names = own
	}
	if len(names) > 3 {
		return clean(strings.Join(names[:3], ", ")) + fmt.Sprintf(" and %d more", len(names)-3)
	}
	return clean(strings.Join(names, ", "))
}

func rank(b Basis) int {
	switch b {
	case BasisProduct:
		return 1
	case BasisVersion:
		return 2
	case BasisPerson:
		return 3
	case BasisScan:
		return 4
	}
	return 0
}

// betterMatch says whether m beats best for one CVE across the device's rows: the stronger basis, then version evidence
// (versionBacked), then one that is not farOff, then the agent's row; otherwise the first row stays.
func betterMatch(m, best Match) bool {
	switch {
	case rank(m.Basis) != rank(best.Basis):
		return rank(m.Basis) > rank(best.Basis)
	case versionBacked(m) != versionBacked(best):
		return versionBacked(m)
	case m.farOff != best.farOff: // before one that opens nothing (scanKeeps)
		return best.farOff
	}
	return m.Evidence.AgentRow && !best.Evidence.AgentRow
}

// keyedTo reports whether the software's KEV keys match the entry: its key, or for "Multiple Products" its vendor, each as the one
// product of one maker however the list and the line spell it (productid.LooseKey: the line "Fortinet Technologies Inc|FortiOS" is
// CISA's "Fortinet|FortiOS"), or one of its further names. in is the line as the matcher reads it.
func keyedTo(s Software, in swInfo, v Vuln) bool {
	if v.Vendor == "" && v.Product == "" || len(s.KevKeys) == 0 {
		return false // a catalogue CVE on no exploited list has no key
	}
	return keyedBy(rowKeys(s, in), keyOf(v))
}

// entryKey is an entry's exploited-list key as keyedTo compares it, normalised once: its key, or for "Multiple Products" its vendor's
// prefix. none: no row can be keyed to it (a catalogue CVE on no list, a vendor or product holding the key separator).
type entryKey struct {
	none, multi bool
	key         string               // productid.Key of vendor and product, or of the vendor alone for "Multiple Products"
	loose       string               // productid.LooseKey of vendor and product, or MakerKey + "|" for "Multiple Products"; "" for none
	list        productid.ListedName // vendor and product for a line's further names; empty for "Multiple Products"
}

func keyOf(v Vuln) entryKey {
	if v.Vendor == "" && v.Product == "" || strings.Contains(v.Vendor, "|") || strings.Contains(v.Product, "|") {
		return entryKey{none: true}
	}
	if isMultiProduct(v.Product) {
		k := entryKey{multi: true, key: productid.Key(v.Vendor, "")}
		if m := productid.MakerKey(v.Vendor); m != "" {
			k.loose = m + "|"
		}
		return k
	}
	return entryKey{key: productid.Key(v.Vendor, v.Product), loose: productid.LooseKey(v.Vendor, v.Product), list: productid.ListedNameOf(v.Vendor, v.Product)}
}

// looseMark starts a row key that is a productid.LooseKey (rowKeys), so it is compared only with an entry's loose key.
const looseMark = "\x00"

// rowKeys is the row's KEV keys normalised as keyedTo compares them, then each one's productid.LooseKey (marked looseMark), and the row's
// further names, as in holds them.
func rowKeys(s Software, in swInfo) rowNames {
	kev := s.KevKeys
	if in.reviewed.HasOthers() {
		kev = slices.DeleteFunc(slices.Clone(kev), func(k string) bool {
			v, p, _ := strings.Cut(k, "|")
			return otherProductsName(s, in, v, p)
		})
	}
	out := make([]string, len(kev), 2*len(kev))
	for i, k := range kev {
		out[i] = productid.NormalizeKey(k)
	}
	for _, k := range kev {
		if l := productid.LooseOfKey(k); l != "" {
			out = append(out, looseMark+l)
		}
	}
	n := rowNames{keys: out}
	if len(out) > 0 { // a line without a key is keyed to nothing, by any name
		n.further = in.further
	}
	return n
}

// keyedBy is keyedTo on a row's keys and an entry's key normalised once (rowKeys, keyOf).
func keyedBy(keys rowNames, k entryKey) bool {
	if k.none {
		return false
	}
	for _, x := range keys.keys {
		l, loose := strings.CutPrefix(x, looseMark)
		switch {
		case !loose && k.multi && strings.HasPrefix(x, k.key) || !loose && !k.multi && x == k.key:
			return true
		case loose && k.loose != "" && (k.multi && strings.HasPrefix(l, k.loose) || !k.multi && l == k.loose):
			return true
		}
	}
	return !k.multi && keys.further.reaches(&k.list)
}

// trustedReading says whether a row's version may make a finding of a CVE on no exploited list: the device's agent, a person, the
// device's own SNMP answer, the network OS the device states (deviceSoftware's OS row, or a recorded row that holds the very release
// it states: Software.stated), or the firmware a device states about itself through its management interface (SelfStated: an ESXi
// host's API, an iLO's page), never a guess. Never a version read from a banner (nmap, a scan, the passive sensor) or a row of unknown
// origin: for CVEs nobody is known to exploit, a guess is noise (a distribution's backported package answers with the upstream version
// in its banner).
func trustedReading(s Software) bool {
	switch s.Source {
	case "agent", "manual", "snmp":
		return true
	}
	return ownWordRow(s)
}

// offListReading says whether a row may be compared with a CVE on no exploited list: a trusted reading (never a version guessed
// from the network), and for a distribution's package (an agent's package row, a package release a person gave) only through the
// distribution's own word on it: an upstream range does not see the fixes a distribution backports. A distribution whose data lists
// its fixes only (Alpine) and names none for the package leaves it to the upstream ranges (upstreamJudges).
func offListReading(s Software, in swInfo, v Vuln) bool {
	if !trustedReading(s) {
		return false
	}
	if in.pkgBuilt() {
		_, ok := distroVerdict(in, v)
		return ok || upstreamJudges(in, v)
	}
	return true
}

// matchOne reads entry v for one software row: through CISA's key (keyed: keyedTo, with key its keyIDs), else through NVD's CPE list
// when named says it may name the row (viaNVD, #910).
func matchOne(a Asset, s Software, in swInfo, v Vuln, keyed bool, key []identity, named bool, now time.Time) (Match, outcome) {
	var m Match
	var out outcome
	switch {
	case s.Guess: // a sensor's guess is never matched (observe.Software.Guess)
		return Match{silent: SilentGuess}, outNone
	case keyed:
		m, out = judge(a, s, in, v, key, now)
	case named && (v.listed() || offListReading(s, in, v)):
		reaches := nvdReaches(a, s, in, v)
		m, out = viaNVD(a, s, in, v, now, reaches)
		m.reach = 1
		if reaches {
			m.reach = 2
		}
	case named && !trustedReading(s): // a version read from the network is compared with listed CVEs only
		return Match{silent: SilentReadingUntrusted}, outNone
	case named: // a distribution's package its distribution's data has no word on, for a CVE on no list (offListReading)
		return Match{silent: CoverageOtherDistroSilent}, outNone
	default:
		return Match{}, outNone
	}
	if out == outMatch || out == outNotAffected { // what was compared: a later proof tells an update from a better reading by it
		m.Evidence.Read = readingOf(s, in)
	}
	return m, out
}

// viaNVD is matchOne for a row CISA's key does not reach but NVD's CPE list for the entry names (#910, nvdNames): CISA wrote a
// component ("Chromium V8" for Chrome, "Win32k" for a Windows release) or another product ("IGEL OS" for CVE-2025-47827, which
// NVD lists for Windows Server 2025 with a fixed build). Whether the device is affected is NVD's answer only: a version inside a
// range or at an exact version NVD lists is a finding (basis version), a proof that it is outside closes one, and anything else
// (no comparable version, a list of every version) says nothing: no product finding and no "add the version" item, because CISA
// never named this software. The one exception is a line with no version whose product's ranges the vendor's own rows state in its notation
// (schemeDecides): its version decides the CVE, which joins the line's version item. A row its distribution may have built (a package database row, the Linux kernel) goes only by the
// distribution's own word: NVD's upstream ranges do not see the fixes it backports (an Android entry that also lists
// linux_kernel on Ubuntu's kernel). An Edge Legacy row is never reached: NVD writes Chromium Edge's ranges under microsoft:edge too.
// reaches is nvdReaches of the pair, which matchOne asks first.
func viaNVD(a Asset, s Software, in swInfo, v Vuln, now time.Time, reaches bool) (Match, outcome) {
	if !reaches && (in.given || !schemeDecides(a, s, in, v)) {
		return Match{}, outNone
	}
	m, out := judge(a, s, in, v, nil, now)
	if !reaches { // a line with no version whose product's ranges the vendor states in its own notation (Synology's DSM builds): only
		// its version decides v, which joins the line's one "add the version" item as an exploited CVE does; nothing else is read
		if out == outNeedVersion {
			return m, out
		}
		return Match{silent: SilentVendorElsewhere}, outNone
	}
	if (out == outNotAffected || out == outRuledOut && m.lineUnlisted) && m.agreed == "" && !m.stated && !nvdNames(in, v, false) && !schemeNames(a, s, in, v) && !lineJudge(a, s, in, v).decides() &&
		!describedJudge(s, in, v).decides() && !releaseListDecides(in, v) && !in.ruledOutByRunningOn(&v) {
		if _, ok := distroVerdict(in, v); !ok {
			return Match{silent: SilentListIncomplete}, outNone // reached only by a record row that says "affected" alone: its "outside" proves nothing
		}
	}
	if m.waits { // the distribution's data for the package is not in yet: no finding, and an open one is not proved gone
		return m, out
	}
	if out == outRuledOut && m.lineUnlisted { // no proof and no finding: the row is asked about (uncheckedRow)
		return Match{lineUnlisted: true, silent: SilentListIncomplete}, outNone
	}
	if out == outNotAffected || (out == outMatch || out == outQuestion) && (m.bounded || m.eol) { // an end of life: NVD names the line
		return m, out // itself (eolUnbounded reads its own rows only) and no version would decide it (INV-4n)
	}
	return Match{silent: silentOf(m, out)}, outNone // what judge's outcome says nothing about on this path, by its cause
}

// nvdReaches says whether viaNVD reads v for the row: the vendor's own rows name its product and may decide it (schemeNames), or
// NVD's list names it (nvdNames), it is not an Edge Legacy row, and a row its distribution may have built has the distribution's
// word. Reachability reads the same.
// A new way for an entry to reach a row here goes into speakRows too: a pair speakRows does not mark is never read.
func nvdReaches(a Asset, s Software, in swInfo, v Vuln) bool {
	if lineJudge(a, s, in, v).decides() { // a vendor's release-line statement names the product and decides the line
		return true
	}
	if schemeNames(a, s, in, v) {
		return true
	}
	if describedJudge(s, in, v).decides() { // NVD's description states the train's last affected release, or names the release affected
		return true
	}
	if releaseListDecides(in, v) { // the vendor lists the last affected release of each release line
		return true
	}
	if _, ok := distroVerdict(in, v); ok { // the distribution's word on its own package, before or without NVD naming the product
		return true
	}
	if _, ok := statedUnaffected(in, v, nil); ok { // the vendor's own record states the version unaffected, and no row says otherwise
		return true
	}
	if edgeLegacyRow(s, in) || distroBuilt(in) && !upstreamJudges(in, v) {
		return false
	}
	// NVD's rows name the line with a range that ends, or name the product for other systems only, whatever versions they list
	// (INV-14vr), or name the line itself with no bound on an entry that states its product end of life (INV-4n)
	return nvdNames(in, v, true) || in.ruledOutByRunningOn(&v) || eolReaches(in, v)
}

// nvdNames says whether an entry of NVD's list for v names the row's software (its CPE, name or alias, appliesTo) with a range
// that ends (endBound), or, for a Windows release row, any Windows release or a component Windows' monthly update services
// (winOSComponents): windowsDecide reads its release and the siblings that take the same update. An exact version NVD lists says
// nothing on this path (#913): Android's rows name the release (14.0) while its fixes come by security patch level,
// and NVD lists Edge 117.0.2045.47, the build that fixed CVE-2023-5217, as affected.
//
// A row of a complete record list (VendorList) names the row with an exact version too: the vendor stated every version's status. So
// does a CVE record's "every version is affected" (fromZero), which no NVD row writes: NVD's version-less rows have no bound at all,
// and an exact row that carries the fix the record states above its rows (LineFix): the record bounds the line there.
// An exact row that pins a patch level (namesPatchLevel: "1.9.17:p2") names it too, on the affirming side only. affirming false leaves
// out the record rows that only say "affected" (AffectedOnly): viaNVD's proof of "not affected" never rests on them.
func nvdNames(in swInfo, v Vuln, affirming bool) bool {
	if _, ok := legacyDecide(in, v); ok { // a Windows release before 10: the maker's record states its fix (windows_legacy.go)
		return true
	}
	_, win := winDevice(in)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA || af.AffectedOnly && !affirming ||
			!endBound(af.Range) && !af.Range.fromZero() && af.LineFix == "" && (!af.VendorList || !versionEvidence(af)) && (!affirming || !namesPatchLevel(c, af)) {
			continue
		}
		if own, _ := in.owns(c, af); own {
			return true
		}
		if win && winNamesWindows(c) {
			return true
		}
	}
	return false
}

// endBound says the range ends (a release fixes it) and is not one version written as a range.
func endBound(r VersionRange) bool {
	return r.EndExcl != "" || r.EndIncl != "" && r.EndIncl != r.StartIncl
}

// winNamesWindows says whether c is a Windows row or a Microsoft component Windows' monthly update services.
func winNamesWindows(c CPE) bool {
	if _, ok := winListedOf(c); ok {
		return true
	}
	vn, okV := c.Vendor.Literal()
	p, okP := c.Product.Literal()
	return okV && okP && productid.Norm(vn) == "microsoft" && winOSComponents[p]
}

// linuxKernel is NVD's Linux kernel.
var linuxKernel = identity{vendor: "linux", product: "linuxkernel"}

// distroUnread says the row is an agent's package row of a Linux distribution whose security data Vedette does not read (Red Hat and
// its rebuilds, SUSE: pkgrel.Distro names it, distroOfOS has no adapter), built by the distribution itself (not a vendor's own
// package, PkgOriginVendor). Such a distribution backports fixes under its own package releases, so NVD's upstream ranges judge
// nothing of it, on an exploited CVE as on any other (Trivy and Grype read only the distribution's data for its packages): the pair is
// asked, distro_silent with distro_no_data (askRow), until the distribution's data decides it.
func distroUnread(in swInfo) bool {
	if !in.packaged || in.pkgDistro != nil || in.pkgOrigin == PkgOriginVendor {
		return false
	}
	d := linuxDistro(in.osName)
	return d == "rhel" || d == "suse" // an Ubuntu or Debian name no adapter reads ("Ubuntu Server 22.04", "Raspbian") keeps NVD
}

// distroBuilt says the row may be a distribution's build, whose fixes NVD's upstream ranges do not see: an agent read it from the
// package database (Software.Packaged), or it is the Linux kernel (Ubuntu's, Debian's and the Red Hat family's kernels keep an older
// upstream version while they take the fixes). Never a reading of the upstream release the machine runs (runningUpstream: Alpine's and
// Arch's kernels are upstream stable releases, read from uname -r).
func distroBuilt(in swInfo) bool {
	if in.runningUpstream {
		return false
	}
	if in.packaged || slices.Contains(in.ids, linuxKernel) {
		return true
	}
	vn, okV := in.cpe.Vendor.Literal()
	p, okP := in.cpe.Product.Literal()
	return in.hasCPE && okV && okP && linuxKernel.matches(productid.Norm(vn), productid.Norm(p))
}

// nvdCandidates is, per row of sws, the entries of vulns whose NVD list names a vendor the row is known by (rowVendors): the only
// ones viaNVD can read for it. One pass over the list, so the matcher does not read every entry for every row.
func nvdCandidates(sws []Software, infos []swInfo, vulns []Vuln) []map[int]bool {
	return withCandidates(ownCandidates(sws, vulns), furtherCandidates(furtherOf(infos), vulns))
}

// ownCandidates are nvdCandidates by the rows' own names, without their further ones (furtherCandidates).
func ownCandidates(sws []Software, vulns []Vuln) []map[int]bool {
	vendors := make([][]string, len(sws))
	for i, s := range sws {
		vendors[i] = rowVendors(s)
	}
	return withNamedCandidates(sws, vulns, withMakerCandidates(sws, vulns, nvdCandidatesOf(vendors, vulns)))
}

// withCandidates adds the entries of more to those of out, row by row.
func withCandidates(out, more []map[int]bool) []map[int]bool {
	for i, m := range more {
		if out[i] == nil && len(m) > 0 {
			out[i] = make(map[int]bool, len(m))
		}
		maps.Copy(out[i], m)
	}
	return out
}

// nvdCandidatesOf is nvdCandidates for rows whose vendors (rowVendors) are already known.
func nvdCandidatesOf(rows [][]string, vulns []Vuln) []map[int]bool {
	byVendor := map[string][]int{}
	add := func(vn string, i int) {
		if l := byVendor[vn]; vn != "" && (len(l) == 0 || l[len(l)-1] != i) {
			byVendor[vn] = append(l, i)
		}
	}
	for i, v := range vulns {
		last := ""
		for _, vn := range entryVendors(v) {
			if vn == last { // an entry repeats its vendor on every row: a Windows CVE has hundreds
				continue
			}
			last = vn
			add(vn, i)
			if mk := productid.MakerKey(vn); mk != "" && mk != vn {
				add(makerMark+mk, i) // the maker under any spelling (rowVendors)
			}
		}
	}
	out := make([]map[int]bool, len(rows))
	for i, vendors := range rows {
		for _, vn := range vendors {
			for _, vi := range byVendor[vn] {
				if out[i] == nil {
					out[i] = map[int]bool{}
				}
				out[i][vi] = true
			}
		}
	}
	return out
}

// distroCandidates adds to named, per row, the entries whose distribution data names the row's source package for the device's
// release (distroVerdict can read them): a CVE a distribution fixed in a package is compared with the package even when NVD has not
// named the upstream product yet.
func distroCandidates(infos []swInfo, vulns []Vuln, named []map[int]bool) {
	byPkg := map[string][]int{} // distribution|release|package -> rows; release "*" for a distribution whose every release is read
	for i, in := range infos {
		d := in.pkgDistro
		if d == nil || in.pkgVer == "" || in.pkgSrc == "" {
			continue
		}
		rel := in.pkgRel
		switch {
		case d.anyRelease:
			rel = "*"
		case rel == "":
			continue
		}
		for _, n := range in.pkgNames() {
			k := d.id + "|" + rel + "|" + d.source(n)
			byPkg[k] = append(byPkg[k], i)
		}
		for _, sk := range streamKeys(in) { // a build of Ubuntu Pro's streams: their rows name it by their keys
			k := d.id + "|" + rel + "|" + sk
			byPkg[k] = append(byPkg[k], i)
		}
	}
	if len(byPkg) == 0 {
		return
	}
	for vi, v := range vulns {
		for _, f := range v.Distro {
			for _, rel := range [2]string{f.Release, "*"} {
				for _, i := range byPkg[f.Distro+"|"+rel+"|"+f.Package] {
					if named[i] == nil {
						named[i] = map[int]bool{}
					}
					named[i][vi] = true
				}
			}
		}
	}
}

// entryVendors are the normalised vendors an entry's data names: its NVD or CVE record rows' CPE vendors, and the vendors of the
// products its vendor rows name (Vuln.Schemed: they reach the rows of their product, schemeNames). In data order, with repeats.
func entryVendors(v Vuln) []string {
	var out []string
	if len(v.Affected) > 0 && len(v.oracleRows) == len(v.Affected) && &v.oracleRows[0] == &v.Affected[0] {
		out = slices.Clip(v.rowsVendors) // read by ParseCPEs from these rows; an append copies
	} else {
		out = affectedVendors(v.Affected)
	}
	for _, r := range v.Schemed {
		if r.Unread && !r.Span.Words { // a row read from words raises: it names its product
			continue
		}
		vn, _, _ := strings.Cut(r.Product, "|")
		if vn = productid.Norm(vn); vn != "" {
			out = append(out, vn)
		}
	}
	for _, c := range v.LineCovers { // a vendor's line statement reaches its product's rows
		vn, _, _ := strings.Cut(c.Product, "|")
		if vn = productid.Norm(vn); vn != "" {
			out = append(out, vn)
		}
	}
	return append(out, affectedVendors(v.StatedUnaffected)...) // a range the product's own CNA states unaffected reaches it too
}

// affectedVendors are the normalised vendors of rows' CPEs (cpeVendor), in row order, with repeats.
func affectedVendors(rows []Affected) []string {
	var out []string
	for _, af := range rows {
		if vn := cpeVendor(af); vn != "" {
			out = append(out, vn)
		}
	}
	return out
}

// rowVendors are the normalised vendors of the names newSWInfo gives the row: its own, its aliases' (content/catalog/products) and its CPE's
// (Microsoft for a Windows release row; edgeIDs keeps Microsoft).
func rowVendors(s Software) []string {
	n := identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}
	out := append([]string{n.vendor}, firmwareVendors(s)...)
	if mk := productid.MakerKey(s.Vendor); mk != "" { // the line's maker as any list spells it: its loose name's rows (withFold)
		out = append(out, mk, makerMark+mk)
	}
	if r := productid.NormVendor(s.Vendor); r != n.vendor { // a CVE record's range of a product the catalogue does not list
		out = append(out, r)
	}
	for _, a := range aliasesOf(s.Vendor, s.Product) {
		out = append(out, a.vendor)
	}
	for _, a := range s.AIProduct.ids() {
		out = append(out, a.vendor)
	}
	if s.CPE != "" {
		if c, err := ParseCPE(s.CPE); err == nil {
			if vn, ok := c.Vendor.Literal(); ok {
				out = append(out, productid.Norm(vn))
			}
		}
	}
	return out
}

// makerMark starts a candidate index key that is a productid.MakerKey of a row's vendor, beside the vendors themselves (nvdCandidatesOf,
// rowVendors): a line of "Fortinet Technologies Inc" reaches the rows NVD writes under fortinet.
const makerMark = "\x00maker:"

// cpeVendor is the normalised vendor of an entry's CPE, read without parsing the whole name when it has no escape; "" when it has
// none.
func cpeVendor(af Affected) string {
	if !strings.Contains(af.CPE, `\`) { // the raw name's vendor, parsed or not: no allocation of a parse
		if rest, ok := strings.CutPrefix(af.CPE, "cpe:2.3:"); ok {
			if _, rest, ok = strings.Cut(rest, ":"); ok {
				vn, _, _ := strings.Cut(rest, ":")
				return productid.Norm(vn)
			}
		}
	}
	c, err := af.cpe()
	if err != nil {
		return ""
	}
	vn, _ := c.Vendor.Literal()
	return productid.Norm(vn)
}

// keyIDs is the KEV entry's own vendor and product as an NVD identity (decide's key: it finds the entry, but a No on it alone
// proves nothing); nil for "Multiple Products".
func keyIDs(v Vuln) []identity {
	if n := (identity{vendor: productid.Norm(v.Vendor), product: productid.Norm(v.Product)}); !isMultiProduct(v.Product) && n.ok() {
		return []identity{n}
	}
	return nil
}

// judge is matchOne once the row is a candidate for v; key is keyIDs(v) for a row CISA's key reaches, nil for one only NVD's list
// names (viaNVD: CISA's name is not this software's, so an NVD row of it says nothing about the row).
func judge(a Asset, s Software, in swInfo, v Vuln, key []identity, now time.Time) (Match, outcome) {
	if named, out := otherSeries(a.Model, v); out { // CISA names other Juniper series than the device's model; no proof about the version
		note := fmt.Sprintf("%s lists %s for Juniper %s only; this device's model is %s. Check the vendor advisory and close it if it does not apply.", v.listName(), v.CVE, orList(named), clean(a.Model)) + personsModelNote(a)
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, gate: shadowStop(in, prodOtherSeries)}, outRuledOut
	}
	if why, wait := distroWaits(in, v); wait { // its data for this package is not on the box yet: nothing opens or closes until it is
		note := fmt.Sprintf("%s runs %s %s from %s's packages. %s; Vedette decides %s for this package as soon as it is in.",
			clean(a.Name), softwareName(s.Display, in.buildVer()), in.shownPkg(), in.pkgDistro.name, why, v.CVE)
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, waits: true}, outRuledOut
	}
	if distroUnread(in) { // a package its distribution built, of a distribution whose data Vedette does not read: asked, never NVD's
		return Match{silent: CoverageOtherDistroSilent}, outNone
	}
	if d, ok := distroVerdict(in, v); ok { // The distribution's own word on its package comes before NVD's upstream ranges
		if d.noFix() && !v.exploited() {
			// decided affected with no fix yet (DistroNoFixYet): no finding, which would ask for an update that does not exist; no
			// proof either, so nothing closes (the coverage counts it decided, CoverageDistroNoFix)
			return Match{silent: CoverageDistroNoFix}, outNone
		}
		return distroMatch(a, s, in, v, d, now)
	}
	if d := in.pkgDistro; d != nil && d.silenceAsks && (in.pkgVer == "" || in.pkgSrc == "" || d.own(d.source(in.pkgSrc), in.pkgVer, false)) {
		// its data has no word on its own build, or the row lacks the full version its data compares (version_needed): asked
		// (distroSilence), never NVD's; a release without its mark was made an upstream build already (newSWInfo)
		return Match{silent: CoverageOtherDistroSilent}, outNone
	}
	if distroDecides(in, v) {
		// the distribution built it and its data has no word on it: only that word decides, never NVD's upstream ranges, which do not
		// see the fixes it backports (Grype and Trivy read the distribution's data alone). The pair is asked with the distribution's
		// reason (askRow, distroSilence), or ruled out when its data never lists the CVE for the release (distroUnlisted)
		if tm, ok := triagedAffected(a, s, in, v, now); ok {
			return tm, outMatch
		}
		return Match{silent: CoverageOtherDistroSilent}, outNone
	}
	m, out := judgeRanges(a, s, in, v, key, now)
	m.upstream = m.upstream || out == outMatch && upstreamJudges(in, v) // the upstream release of a package its distribution names no fix of
	return m, out
}

// triagedAffected is the suspected finding of an exploited CVE the distribution states it is still triaging for the package while it
// also states the release's package affected with no fix yet (Ubuntu's OSV record beside its VEX triage, or a triage row older than the
// affected one while its feed is held): a triage never weakens a finding of an exploited CVE to nothing, and the stated affected is
// never confirmed by it either (Match.upstream: not the device's confirmed word). ok is false for a CVE no exploitation signal names,
// or without such a stated affected.
func triagedAffected(a Asset, s Software, in swInfo, v Vuln, now time.Time) (Match, bool) {
	if !v.exploited() || distroSilence(in, v) != DistroTriaging {
		return Match{}, false
	}
	w := v
	w.Distro = slices.DeleteFunc(slices.Clone(v.Distro), func(f DistroFix) bool { return f.Status == distroTriage })
	d, ok := distroVerdict(in, w)
	if !ok || d.kind != distroNeeded || d.fixed != "" {
		return Match{}, false
	}
	m, out := distroMatch(a, s, in, w, d, now)
	if out != outMatch {
		return Match{}, false
	}
	m.upstream = true
	m.Evidence.Agent, m.Evidence.Source = false, ""
	m.Evidence.Summary = fmt.Sprintf("%s runs %s %s from %s %s's packages. %s states that it is still triaging %s for this package, while its "+
		"data also lists its %s package as affected by %s, with no fixed release yet (%s). This is not confirmed until %s answers.",
		clean(a.Name), softwareName(s.Display, in.buildVer()), in.shownPkg(), d.name, d.release, d.name, v.CVE, clean(d.pkg), v.CVE,
		DistroSource(d.name), d.name)
	return m, true
}

// judgeRanges is judge after the distribution's word: the platform list, the vendor's own rows, Windows' releases and NVD's ranges.
func judgeRanges(a Asset, s Software, in swInfo, v Vuln, key []identity, now time.Time) (jm Match, jo outcome) {
	ps := platformCheck(a, s, in, v.CVE, v.Distro, v.DistroLoading) // what a platform-limited CVE still needs on this row
	if ps.said == "" && len(s.Platform.Not) > 0 && !HasPlatformLimit(v.CVE) && in.install.platform == "" {
		// a CVE NVD's and the CVE record's rows limit to some systems, on a line nothing else names the system of: the person said the
		// line runs on none of them, unless the device's own OS states one (heldSaid: the answer is set aside, the rows are read again)
		if scope, every := nvdPlatformScope(in, v, key); !every {
			held, stale := heldSaid(a, s, scope)
			switch {
			case held.rulesOut(scope):
				ps.said = held.sentence(v.CVE, "another system than "+platformNames(scope))
			case stale != "":
				s.Platform, ps.stale = held, stale
				in.install = installFor(s, a, in)
			}
		}
	}
	if ps.stale != "" { // what the pair's note says of a person's answer set aside
		defer func() {
			if jm.Evidence.Summary != "" {
				jm.Evidence.Summary = strings.TrimSpace(jm.Evidence.Summary + ps.stale)
			}
		}()
	}
	if ps.said != "" { // a person's answer settles it: no finding, no question, never a proof
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: "Not affected by a person's answer: " + ps.said, CheckedAt: now}}, outSaid
	}
	if ps.fixed {
		note := "Not affected: " + ps.note + " Vedette closed this by itself and reopens it if a later match says the device is affected."
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, why: ps.note, pkgFixed: true, provedOn: strings.TrimSpace(s.PkgVersion), gate: shadowPlatformFixed(v, in, ps)}, outNotAffected
	}
	if edgeLegacyOnly(in, v) { // An Edge Legacy (EdgeHTML) CVE on the Chromium-based Edge: another product, no decision about this one
		return Match{otherProduct: true}, outNone
	}
	multi := isMultiProduct(v.Product)
	w, isWin := windowsDecide(in, v, in.winNamed, now) // A Windows release row by its monthly update
	tri, within, every, proof := w.t, w.within, false, w.proof
	pinned := ""     // #939: the version is inside whatever the edition or target the row does not state
	vendorNote := "" // the proof note of the vendor's rows (schemeJudge)
	schemed := false
	var lined lineRead      // a vendor's release-line statement decided (M-13)
	var schemeRd schemeRead // the vendor's rows read in its scheme decided (schemeJudge)
	var listRd listRead     // the vendor's list of the last affected release of each line decided (releaseListRead)
	lr := lineJudge(a, s, in, v)
	if !isWin && ps.ask == askNone && !ps.below && lr.decides() {
		tri, within, vendorNote = lineDecision(s, in, v, lr)
		proof, schemed, lined = proofRange, true, lr
	} else if rd, ok := releaseListRead(in, v); ok && !isWin && ps.ask == askNone && !ps.below {
		listRd, tri, within, proof = rd, rd.tri(), rd.within(), proofRange
	} else if !isWin {
		if r, ok := schemeJudge(a, s, in, v); ok { // the vendor's own rows, read in the product's version scheme, decide first
			schemeRd = r
			tri, within, vendorNote = schemeDecision(a, v, r)
			proof, schemed = proofRange, true
		} else {
			tri, within, every, proof = decide(in, v, key)
			if tri == Unknown && in.given && (v.RangesFrom == "" || len(v.editions) > 0) {
				if r, attrs, ok, _ := pinnedInside(in, v, key); ok {
					tri, within, pinned = Yes, r, attrs
				}
			}
		}
	}
	// whose rows v holds, before the texts name the record below (cnaExactDecided tells NVD's rows by it)
	origin := v.rangeOrigin()
	if tri == Yes && !schemed && !listRd.ok() && v.RangesFrom == "" && recordDecided(in, v) { // the record's rows beside NVD's call it affected: the texts name the record
		v.RangesFrom = RangesCVEOrgPartial
	}
	partial := false // the CNA's list set the No aside (SilentListIncomplete, should the pair end with nothing)
	if tri == No && v.RangesFrom == RangesCVEOrgPartial && !schemed && !listRd.ok() && !pastRecordFix(in, v, key) {
		tri, proof = Unknown, proofNone // the CNA's list may skip branches: outside it proves nothing, unless past a fix of a train it covers
		partial = true
	}
	agreed := ""        // the readings every one of which gave the verdict (everyReading)
	var agreedBy *Proof // the statement those readings rest on, for the closing gate; nil when none is stated
	if tri == Unknown && !schemed && !isWin && in.given && ps.ask == askNone && !ps.below {
		if ag, ok := everyReading(in, v, key, s.Display); ok {
			tri, within, agreed, agreedBy = ag.t, ag.within, ag.says, ag.proof
			if tri == No {
				proof = proofRange
			}
		}
	}
	// past the last release the exact rows of the train list: NVD's description may state the train's last affected release
	var described describedRead
	if (tri == Unknown || tri == No && proof == proofNone) && !schemed && !isWin && in.given && ps.ask == askNone && !ps.below {
		if d := describedJudge(s, in, v); d.decides() {
			described, tri, proof = d, d.verdict, proofNone
			if tri == Yes {
				within = VersionRange{EndIncl: d.release} // the last affected release the description states
			}
		}
	}
	// the vendor's own record states the version unaffected (a range of status "unaffected"), and no row of the line may say it is
	// affected: the vendor's word decides what the rows leave open
	var stated *Affected
	if (tri == Unknown || tri == No && proof == proofNone) && !schemed && !isWin && in.given && ps.ask == askNone && !ps.below && !described.decides() {
		if u, ok := statedUnaffected(in, v, key); ok {
			tri, proof, agreed, stated = No, proofRange, "", &u
		}
	}
	if tri == No && lostRow(in, v, key) { // the record reader dropped a statement about the product: nothing proves it is not affected
		tri, proof, agreed, schemed, described, stated = Unknown, proofNone, "", false, describedRead{}, nil
	}
	unlisted := false // a record that lists only later release lines says nothing about the version's own (unlistedLine)
	// on a line without a version, "every version" is only what the rows state (statedEvery): a record row with no version beside a
	// bounded row about the line leaves it to the version. decide's own answer (Match.everyRow, sureOld) is not touched.
	askEvery := every && (!in.given || !versionKnown(in.ver)) && statedEvery(in, v, key)
	// an exploited entry that states its product end of life, whose rows about the line state no bound: no version decides it and no
	// fix will, so it is a finding whatever the line's version (INV-4n)
	eolSaid, eolOK := v.endOfLife()
	eolAll := tri == Unknown && eolOK && eolUnbounded(in, v, key)
	if tri == No && proof == proofRange && !schemed && !listRd.ok() && !isWin && agreed == "" && stated == nil && unlistedLine(in, v, key) {
		proof, unlisted = proofNone, true
	}
	switch {
	case tri == No && listRd.ok():
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: releaseListNote(a, s, in, v, listRd), CheckedAt: now},
			provedOn: strings.TrimSpace(in.ver), gate: shadowRanges(in, listRd.read, key, proofRange, w, false, nil)}, outNotAffected
	case tri == No && described.decides():
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: describedNotAffectedNote(a, s, v, described), CheckedAt: now},
			provedOn: strings.TrimSpace(in.ver), gate: shadowDescribed(v, in, described)}, outNotAffected
	case tri == No && schemed:
		return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: vendorNote, CheckedAt: now},
			provedOn: strings.TrimSpace(in.ver), gate: shadowSchemed(v, in, lined, schemeRd, storedLine(s.ID))}, outNotAffected
	case tri == No && proof == proofNone:
		if multi && listsOthersOnly(in, v) { // No proof (NVD's list can lag the advisory, a product may ship another's code); the person reads why
			note := fmt.Sprintf("NVD lists %s for %s, not %s; check the vendor advisory and close it if it does not apply.", nvdProducts(v.Vendor, v.Affected), v.CVE, clean(s.Display))
			gate := shadowStop(in, prodOthersOnly)
			if named, ok := othersNamed(s, in, v); ok { // the gate names the products when the line's identity places them as others
				gate = shadowOthersNamed(in, named)
			}
			return Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, gate: gate, silent: SilentOtherProduct}, outRuledOut
		}
		why := SilentNoProof
		switch {
		case unlisted:
			why = SilentListIncomplete
		case isWin:
			why = SilentOtherRelease
		}
		return Match{lineUnlisted: unlisted, gate: shadowRuledOut(in, v, key, isWin), silent: why}, outRuledOut
	case tri == No:
		note := fmt.Sprintf("Not affected: version %s of %s is outside every version range %s lists for %s. Vedette closed this by itself and reopens it if a later match says the device is affected.", clean(in.ver), clean(s.Display), v.rangesBy(false), v.CVE)
		switch {
		case proof == proofRelease:
			note = w.note
		case w.via != "":
			note = fmt.Sprintf("Not affected: version %s of %s is outside every version range NVD lists for %s (read with the ranges of %s, which takes the same monthly update). Vedette closed this by itself and reopens it if a later match says the device is affected.", clean(in.ver), clean(s.Display), v.CVE, w.via)
		}
		if hn, ok := winHotpatchNote(in, v.CVE); ok && isWin { // the build read at its month's update, not as written
			note = hn
		}
		if b := in.installClause(v, key, nil); b != "" && proof == proofRange && !isWin {
			note = strings.Replace(note, ". Vedette closed this", fmt.Sprintf(" (NVD's rows for other builds do not apply: %s). Vedette closed this", b), 1)
		}
		if proof == proofRange && agreed == "" {
			if c := asideClause(in, v, key); c != "" {
				note = strings.Replace(note, ". Vedette closed this", c+". Vedette closed this", 1)
			}
		}
		if agreed != "" {
			note = "Not affected: " + agreed + ". Vedette closed this by itself and reopens it if a later match says the device is affected."
		}
		gate := shadowRanges(in, v, key, proof, w, agreed != "", agreedBy)
		if stated != nil {
			note = statedUnaffectedNote(a, s, in, v, *stated)
			gate = shadowStatedUnaffected(in, v, key)
		}
		m := Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, agreed: agreed,
			gate: gate, provedOn: strings.TrimSpace(in.ver), stated: stated != nil}
		return m, outNotAffected
	case tri == Unknown && !in.given && !askEvery && !eolAll && (versionDecides(in, v, key) || schemeDecides(a, s, in, v)) && ps.ask != askPlatform:
		// (a platform question comes first: "Another system" settles it in one click, without the version)
		return Match{}, outNeedVersion // One "add the version" item per software, not one finding per CVE
		// #939: no NVD entry for the row gives a version, so adding one would decide nothing: a product match, which
		// becomes a could-not-check row (no_nvd_data, no_nvd_versions)
	}
	sw := withVersion(s.Display, s.Version) // a scan row's display already ends with its version ("OpenSSH 10.2")
	name := clean(a.Name)
	// snmpStated: the device answered Vedette's SNMP read with this exact version (never a person's correction of it, whose Source
	// is manual) and it is inside a range with an end: the device's own statement confirms the finding.
	snmpStated := false
	m := Match{
		CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Basis: BasisProduct, Confidence: ConfProduct,
		Severity: SeverityMedium,
	}
	others := ""
	if tri != Yes && !multi {
		others = nvdOthersOnly(in, v)
	}
	switch {
	case tri == Yes:
		m.Basis, m.Confidence, m.Severity, m.bounded = BasisVersion, ConfVersion, SeverityHigh, endBound(within) || within.fromZero() || schemeRd.raised ||
			!schemed && !isWin && (patchLevelDecided(in, v, key, within) || cnaExactDecided(s, in, v, origin, key, within))
		m.everyRow = within.fromZero() || within.IsZero() && every
		switch {
		case m.bounded:
		case within.EndExcl == "" && within.EndIncl == "": // a range with no end: no version past its start decides it
			m.silent = SilentEveryVersion
		case within.StartIncl != "" && within.StartIncl == within.EndIncl: // a row of exactly this version, no fix known
			m.silent = SilentExactVersion
		}
		if v.Ransomware || v.EPSS >= 0.5 {
			m.Severity = SeverityCritical
		}
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. Its version is inside the range affected by %s (%s)"+suspectedClause, name, sw, v.CVE, clean(within.String()))
		if schemed {
			m.Evidence.Summary = schemeAffectedNote(a, s, in, v, within)
		}
		if lined.decides() {
			m.Evidence.Summary = lineAffectedNote(a, s, v, lined)
		}
		if pinned != "" {
			m.Evidence.Summary = fmt.Sprintf("%s runs %s. NVD lists %s for %s only; Vedette cannot tell which one this is, but the version is inside the affected range of each (%s)"+suspectedClause, name, sw, v.CVE, pinned, clean(within.String()))
		}
		if w.via != "" {
			m.Evidence.Summary = fmt.Sprintf("%s runs %s. Its version is inside the range affected by %s (%s, read with the range NVD gives %s, which takes the same monthly update)"+suspectedClause, name, sw, v.CVE, clean(within.String()), w.via)
		}
		// The device's own agent reports what is installed; a detection, not a guess. Not when NVD gives no end to the range
		// (every version: no fix to name). A platform condition still open is no match at all (outQuestion).
		if s.Source == "agent" && pinned == "" && (within.EndExcl != "" || within.EndIncl != "") {
			m.Evidence.Agent = true
			m.Evidence.Summary = agentSummary(name, s, in, v, within, w, isWin)
			if schemed {
				m.Evidence.Summary = schemeAffectedNote(a, s, in, v, within)
			}
			if lined.decides() {
				m.Evidence.Summary = lineAffectedNote(a, s, v, lined)
			}
		}
		if described.decides() {
			m.Evidence.Summary = describedAffectedNote(a, s, v, described)
		}
		if listRd.ok() {
			m.Evidence.Summary = releaseListNote(a, s, in, v, listRd)
			if listRd.verdict == listOlder { // the vendor did not test this release: never the device's confirmed word
				m.Evidence.Agent = false
			}
		}
		if s.Source == SourceSNMP && pinned == "" && w.via == "" && endBound(within) && !listRd.ok() {
			snmpStated = true
		}
		if pinned == "" && !schemed && !isWin && !described.decides() && !listRd.ok() {
			m.Evidence.Summary = withInstall(m.Evidence.Summary, in.installClause(v, key, &within))
		}
		if lr.clash != "" && !lined.decides() { // a line source's "not affected" the record's ranges contradict: held (precedence.go)
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " " + lr.clash)
		}
		if n := foldNote(in, v); n != "" { // only a kind fold of the line's names reaches NVD's rows: how NVD writes the product
			m.Evidence.Summary = strings.TrimSpace(m.Evidence.Summary + " " + n)
		}
	case eolAll: // end of life stated, no row about the line bounded: a finding, the replacement its fix (FixOf)
		m.eol, m.everyRow, m.Severity = true, true, SeverityHigh
		if v.Ransomware || v.EPSS >= 0.5 {
			m.Severity = SeverityCritical
		}
		m.Evidence.Summary = eolSummary(name, sw, v, eolSaid)
	case askEvery: // no version read (#939: also one Vedette cannot read), every version listed:
		// the name alone, never a finding (versionBacked); the line is asked whether the product runs there (everyAsked)
		m.every = true
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. %s lists every version of it as affected by %s"+suspectedClause, name, sw, v.rangesBy(true), v.CVE)
	case multi:
		m.Confidence = ConfVendorOnly
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. %s lists this flaw for several %s products; check the advisory to see whether yours is one of them.", name, sw, v.listName(), clean(v.Vendor))
	case others != "": // #904: CISA names the product, NVD's list only others (the "Multiple Products" sentence for a keyed entry)
		m.others = others
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. %s lists this flaw for %s, but NVD lists %s for %s only, not %s; check the vendor advisory and close it if it does not apply.",
			name, sw, v.listName(), clean(v.Vendor+" "+v.Product), v.CVE, m.others, clean(s.Display))
	case w.note != "": // Why NVD's Windows data does not decide it
		m.backed = w.later // WinLaterNote compares the device's revision with a fix build NVD gives
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. %s", name, sw, w.note)
	case len(v.Affected) == 0: // No "run a scan" (the page may show the result of the scan that just ran)
		m.silent = CausePendingNVD
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. %s lists no affected versions for %s yet, so Vedette cannot tell whether this version is affected; compare it with the vendor advisory.", name, sw, v.rangesBy(true), v.CVE)
	default:
		m.Evidence.Summary = fmt.Sprintf("%s runs %s. Vedette cannot compare version %s with the versions %s lists as affected by %s; compare it with the vendor advisory.", name, sw, clean(in.ver), v.rangesBy(false), v.CVE)
	}
	switch {
	case partial && tri == Unknown: // the version is outside a list that does not say every version's status
		m.silent = SilentListIncomplete
	case tri == Unknown && m.silent == "" && winRelease(in) && !recordNames(s, in, v):
		// the rows name other Windows releases only (NVD's, or a CVE record's that windowsDecide does not read)
		m.silent = SilentOtherRelease
	}
	m.farOff = tri == Unknown && in.further != nil && in.given && outsideRows(in, v)
	switch {
	case ps.ask != askNone: // Only a person's answer decides; the CVE goes to "Could not be checked" with the question
		l, fix := platformLimits[v.CVE], distroFixes(v.CVE, v.Distro)
		note := fmt.Sprintf("%s Vedette cannot check %s on %s yet: it affects only %s, and %s. It is under \"Could not be checked\" with the question; Vedette reopens this if your answer says the device is affected.",
			AskedNote, v.CVE, name, l.Affects, askGap(ps.ask, v.CVE, ps.other, fix))
		q := Match{CVE: v.CVE, SoftwareID: s.ID, SoftwareDisplay: clean(s.Display), Evidence: Evidence{Summary: note, CheckedAt: now}, ask: ps.ask, answer: ps.bad,
			platformSaid: ps.other, bounded: m.bounded, fix: fix}
		if ps.ask == askPlatform {
			q.answers = platformAnswersFor(a, s, in, v, key, l.Only, fix, now)
		}
		return q, outQuestion
	case ps.below: // Below the distribution's fix for the device's branch (or older than every fix): a version finding
		m.Basis, m.Confidence, m.Severity, m.bounded, m.backed = BasisVersion, ConfVersion, SeverityHigh, true, true
		if v.Ransomware || v.EPSS >= 0.5 {
			m.Severity = SeverityCritical
		}
		m.Evidence.Summary = ps.note
		m.Evidence.Agent = s.Source == "agent" // the agent's release (or version) compared with the distribution's fix: a detection
	case ps.note != "": // The distribution lists no fix for the device's branch: NVD's range decided, and the finding says why
		m.Evidence.Summary += ps.note
	}
	m.Evidence.AgentRow = m.Basis == BasisProduct && s.Source == "agent" && in.given
	// Who stated the version confirms the finding only when it is the device itself, as it reports it now: never while a person's OS
	// correction stands (inventory INV-41 puts the person's value in every reading of the device), never an SNMP answer older than
	// SNMPFresh, and for a distribution's package only the distribution's own fix (distroMatch, ps.below), never NVD's upstream
	// range, which ignores the distribution's backports (a packaged OpenSSH 8.7p1 on Rocky 9 carries the fix of CVE-2024-6387).
	packaged := in.pkgBuilt() || s.Packaged || strings.TrimSpace(s.PkgVersion) != "" // the same "distribution package" the fix names read (pkgBuilt)
	switch {
	case m.Basis != BasisVersion || !deviceSays(a):
	case m.Evidence.Agent && ps.below:
		m.Evidence.Source = SourceAgent
	case m.Evidence.Agent && !packaged && ps.note == "":
		m.Evidence.Source = SourceAgent
	case snmpStated && !ps.below && ps.note == "" && snmpFresh(s.SeenAt, now):
		m.Evidence.Source = SourceSNMP
		m.Evidence.Summary = fmt.Sprintf("Confirmed: %s reports %s over SNMP; %s lists %s as affected by %s.", name, sw, v.rangesBy(true), rangeWords(within), v.CVE)
	}
	m.Evidence.CheckedAt = now
	return m, outMatch
}

// winRelease says the row is a Windows release (winDevice).
func winRelease(in swInfo) bool {
	_, ok := winDevice(in)
	return ok
}

// SNMPFresh is how recent the device's last successful SNMP answer must be for the version it states to confirm a finding: a device
// that has not answered Vedette's SNMP read for longer may run another version by now. Fifteen days, so a scan window open one day a
// week (a read about every 7 days) and one missed read never flip a finding between confirmed and suspected; a failed attempt does
// not move the time (only an answer does, the observation's seen_at).
const SNMPFresh = 15 * 24 * time.Hour

// snmpFresh says whether an SNMP answer seen at at is recent enough to confirm (SNMPFresh); an unknown time is not.
func snmpFresh(at, now time.Time) bool {
	return !at.IsZero() && !at.Before(now.Add(-SNMPFresh))
}

// deviceSays reports whether the readings of the device are its own: false while a person's OS correction stands (inventory
// INV-41 writes the person's value into the agent's, SNMP's and LLDP's statements), so no version can be the device's own word.
func deviceSays(a Asset) bool { return a.ManualOS == "" && a.OSCorrection == "" }

// rangeWords says a version range the way a person reads it in a sentence: "6.4.0 up to before 7.4.10", "versions before 7.4.10",
// "7.0.0 up to 7.0.6".
func rangeWords(r VersionRange) string {
	start := cmp.Or(r.StartIncl, r.StartExcl)
	from := ""
	switch {
	case r.StartIncl != "":
		from = clean(r.StartIncl) + " up to "
	case r.StartExcl != "":
		from = "later than " + clean(r.StartExcl) + " up to "
	default:
		from = "versions "
	}
	switch {
	case r.EndExcl != "":
		return from + "before " + clean(r.EndExcl)
	case r.EndIncl != "" && start == "":
		return "versions up to " + clean(r.EndIncl)
	case r.EndIncl != "":
		return from + clean(r.EndIncl)
	}
	return clean(r.String())
}

// agentSummary is the evidence of a version match on a row the device's own agent reported: it says what the agent reports
// and where the fix is, never "only suspected" nor "check the About screen" (Vedette already has the installed version). A Windows
// release row names the build ("The agent on WIN-LAB reports Microsoft Windows Server 2025 build 26100.1742. Microsoft fixed
// CVE-2024-43451 in build 26100.2314 …").
func agentSummary(name string, s Software, in swInfo, v Vuln, within VersionRange, w winVerdict, isWin bool) string {
	sw := clean(s.Display)
	if isWin {
		build := strings.TrimPrefix(clean(in.ver), "10.0.")
		via := ""
		if w.via != "" {
			via = fmt.Sprintf(", read with the range NVD gives %s, which takes the same monthly update", w.via)
		}
		if _, ok := legacyWinDevice(in); ok { // the record's end, not NVD's (windows_legacy.go)
			return fmt.Sprintf("The agent on %s reports %s. %s", name, sw, w.note)
		}
		if end := clean(within.EndExcl); end != "" {
			head := fmt.Sprintf("The agent on %s reports %s build %s. Microsoft fixed %s in build %s (NVD: %s%s)", name, sw, build, v.CVE, strings.TrimPrefix(end, "10.0."), clean(within.String()), via)
			d, _ := winDevice(in)
			switch kind, _, branch := winFix(w, d); kind { // what installing the fix takes on this release
			case "esu":
				return fmt.Sprintf("%s, an update that comes only with Extended Security Updates for %s; this device has the flaw until it installs it.", head, clean(branch))
			case "feature_update":
				return fmt.Sprintf("%s, but no update for this release carries it: this device has the flaw until it moves to %s or later.", head, clean(branch))
			}
			return head + ", so this device has the flaw until it installs that monthly update or a later one."
		}
		return fmt.Sprintf("The agent on %s reports %s build %s, inside the builds NVD lists as affected by %s (%s%s).", name, sw, build, v.CVE, clean(within.String()), via)
	}
	return fmt.Sprintf("The agent on %s reports %s installed. That version is inside the range %s lists as affected by %s (%s).",
		name, withVersion(s.Display, in.ver), v.rangesBy(false), v.CVE, clean(within.String()))
}

// decide evaluates the NVD configurations for one software. Yes carries the
// range that matched; No means every applicable configuration rules it out and
// nothing was undecidable; Unknown covers "no applicable configuration", an
// unparseable or unidentifiable entry, and anything not comparable. Only a
// definite No drops a KEV match. given says whether the software has a version at
// all (versionGiven); an Unknown without one is "add the version".
// swInfo is what the matcher derives once per software.
type swInfo struct {
	cpe    CPE
	hasCPE bool
	ver    string // the version, or the CPE's when the software has none; of a package its maker built, the release it holds (PackageRelease)
	given  bool   // ver says something about the version (versionGiven); it may still be unreadable
	// early: ver with the early build of it the row's name says it is ("11.0.0-preview.7" of a runtime named "11.0.0 Preview 7" that reports
	// 11.0.0.36331), "" when the name says none or ver says it itself. Only rows that name early builds are read with it (readAt).
	early string
	ids   []identity // the software's own names: inventory vendor/product and its aliases (cpeAliases)
	// further: its further names (nameforms.go), read as a loose name (identity.fold) of each list name they reach; nil in a reading by
	// the own names alone.
	further *lineNames
	// reviewed: its names with the products the reviewed table says it is not, kept when further is set aside
	reviewed *productid.Names
	// os and osVer: the device's operating system as an NVD product ("canonical:ubuntu_linux", "26.04.1"), when known.
	os    identity
	osVer string
	// packaged: an agent read the software from the device's package database (Software.Packaged), as a package of the device's
	// distribution: false for upstreamBuild.
	packaged bool
	// upstreamBuild: an agent read the software from the device's package database, and another party built it (upstreamPackage: its
	// version carries none of the distribution's packaging marks, its archive is a vendor's, or on Ubuntu its maintainer is not one
	// of Ubuntu's builders): the upstream product, matched like a program. Every rule reads who built the row from these two fields.
	upstreamBuild bool
	// runningUpstream: an agent's reading of the Linux kernel (Source agent, not packaged) whose origin is PkgOriginUpstream: the upstream
	// release the machine runs (the Kernel row of an Alpine or Arch machine). NVD's and the upstream project's statements judge it both ways (distroBuilt is
	// false, its build is the upstream one); a person's entry or any other row never is one.
	runningUpstream bool
	// pkgVer and pkgSrc: the package release the distribution's data is compared with and the source package of a packaged row, ""
	// otherwise. pkgVer is the installed package's full version, or its source package's when that differs (comparesSource).
	pkgVer, pkgSrc string
	// pkgBin: the installed package's version when pkgVer is its source's, "" otherwise. Who built the package is read from it
	// (buildVer), and it is the version shown.
	pkgBin string
	// pkgAlso: on the Red Hat family, the binary package names of the other binaries of the source rpm the row stands for at its release
	// (sourceNames: their rows are its parts, never matched on their own); nil elsewhere. Every rule that reads the row's package in
	// the distribution's data reads them too (pkgNames).
	pkgAlso []string
	// pkgDistro and pkgRel: the distribution whose security data judges a packaged row (nil when the feeds supply none for the OS) and
	// the device's release as that data names it ("26.04", "12", "3.23"; "" when the OS names none).
	pkgDistro *distroData
	pkgRel    string
	// pkgStream: the family of Ubuntu Pro's streams an Ubuntu package row is a build of, by its mark (ubuntuFamilyOf); familyNone
	// otherwise. Only those streams' rows speak for such a build (streamJudge).
	pkgStream ubuntuFamily
	// pkgOrigin and pkgMaint: Software.PkgOrigin and the maintainer's domain (Software.Meta.Maint) of a packaged row, "" otherwise.
	pkgOrigin, pkgMaint string
	// winNamed: the software is a Windows release row and NVD names its release in some entry of the list.
	winNamed bool
	// winOnly: the build of a Windows line read without its update revision ("10.0.26100", winBuildOnlyOf); 0 for every other row. Such
	// a line decides no Windows CVE either way (winBuildOnly).
	winOnly int
	// winBuild: the month of the monthly update a Windows release row's build carries, read from the list's fix builds
	// (winBuildMonth); zero when not known or not computed (FixedInFor), and then the month rule never closes.
	winBuild winBuild
	// edgeHost: what the device's own Windows says about Edge Legacy still being on it (edgeHostOf); the same for every row.
	edgeHost edgeHost
	// osName is the device's operating system as inventory folds it ("Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.6532"):
	// a Windows LTSC/LTSB edition is still serviced when its release has ended.
	osName string
	// banner: Software.Banner. platformOS: the device's OS when it is evidence of the platform this row was built for
	// (platformOS), "" otherwise.
	banner     string
	platformOS string
	// personPkg: the package release a person gave on the row (a manual row's Software.PkgVersion: inventory's correction), "" otherwise;
	// evidence of its platform.
	personPkg string
	// install: the build attributes the box derives for the row (installOf: edition, platform, architecture); zero when not derived.
	install installAttrs
	// channel: the pre-release channel the row's name states beside its product's ("Chrome Beta", "Microsoft Edge Canary":
	// productid.PreReleaseChannel; agent-intake names a vendor package's channel so), "" for none. Such a build ships before its
	// line's first stable release, whatever its version says: the gate refuses every proof read from versions for it
	// (Installation.Channel).
	channel string
	// shadow: the closing steps record what the closing gate would read from them (Match.gate): on in every pass's match, for the
	// coverage (which counts only the gate's decisions) and the report (Service.ShadowGate); off in a match that only lists, and then
	// they build nothing.
	shadow bool
	// program: the line is a program installed on a computer (the agent's line, or one whose CPE is an application); firmwareLine: the
	// line is a device's firmware (its CPE is an operating system, or its name ends in "firmware"). A kind fold reads rows by them (foldReach).
	program, firmwareLine bool
}

// pkgBuilt says the row is a distribution's package: an agent read it from the package database (packaged), or a person gave a
// package release (personPkg) that is one: the device runs a Linux distribution, or the text is a distribution's release format
// (pkgReleaseText: apk "10.2_p1-r1", Debian "1:10.2p1-2ubuntu3.8", RPM "8.7p1-38.el9"). A FortiGate's "v7.2.13" or a Windows build a
// person corrected is not one and keeps its upstream wording. The distribution's own updates fix a package, under its own release
// numbers, so an upstream release is never the update to name for it (fixedInSoftware, FixOf). It does not change how
// the matcher compares the row: a person's release still goes by NVD's range unless the distribution's data decides.
func (in swInfo) pkgBuilt() bool {
	return in.packaged || in.personPkg != "" && (linuxDistro(in.osName) != "" || pkgReleaseText(in.personPkg))
}

// vendorPackage says agent row s on a device whose OS is osName is a package another party than the distribution built (upstreamBuild) and the
// device's package manager does not say otherwise: a version without the distribution's marks may still be from its archive.
func vendorPackage(osName string, s Software) bool {
	if !s.Packaged || s.builtBy() != "agent" || s.PkgOrigin == PkgOriginDistribution {
		return false
	}
	_, upstream := distroBuild(osName, s)
	return upstream
}

// build is the build row in is of, the one the matcher reads a distribution's data for and the closing gate reads every proof against
// (installationOf), so that a proof the match decided on speaks for the installation it decided. A distribution's package (pkgBuilt)
// is that distribution's build of one release: an agent's package row, of the distribution and release its data is asked for
// (pkgDistro, pkgRel: distroVerdict); a package release a person gave, of the distribution the device's stated OS names and its
// release there (platformOS: the OS the platform list's fixed releases are read against, platformCheck). A package of a distribution
// whose data Vedette does not read is of an unknown build. Any other row is the upstream build: no distribution's statement speaks
// for it.
func (in swInfo) build() Origin {
	switch {
	case !in.pkgBuilt():
		return Origin{Kind: OriginUpstream}
	case in.packaged:
		if in.pkgDistro == nil {
			return Origin{}
		}
		return Origin{Kind: OriginDistro, Distro: in.pkgDistro.id, Release: in.pkgRel}
	}
	os := cmp.Or(in.platformOS, in.osName)
	d := distroOfOS(os)
	if d == nil {
		return Origin{}
	}
	return Origin{Kind: OriginDistro, Distro: d.id, Release: d.rel(os)}
}

// comparesSource says distribution d's data is compared with the version sv of source package src instead of the installed
// package's version bin: the source has a version of its own (sv), and the data lists src under its own name (d.source: a signed
// kernel source is listed under the kernel's, whose numbering its binaries carry, not the signing source's). A binary rebuild of
// that very source ("1.2-3+b1" of "1.2-3") stays its own: a fix may name the rebuild.
func comparesSource(d *distroData, src, bin, sv string) bool {
	if sv == "" || sv == bin || d.source(src) != src || !debver.Valid(sv) {
		return false
	}
	rebuild, ok := strings.CutPrefix(bin, sv+"+b")
	return !ok || rebuild == "" || strings.Trim(rebuild, "0123456789") != ""
}

// buildVer is the installed package's own version, which says who built it and for which release.
func (in swInfo) buildVer() string { return cmp.Or(in.pkgBin, in.pkgVer) }

// shownPkg is the installed package version as a sentence names it, with the source package's when the data compares that one.
func (in swInfo) shownPkg() string {
	if in.pkgBin == "" {
		return clean(in.pkgVer)
	}
	return fmt.Sprintf("%s (source package %s %s)", clean(in.pkgBin), clean(in.pkgSrc), clean(in.pkgVer))
}

// distroBuild is the distribution whose data judges an agent's packaged row s on a device whose OS is osName: nil when the feeds supply
// none for that OS. upstream is true for a package the distribution did not build (a vendor's or PPA's .deb, a native package; or one
// the device's package manager says another party's archive gave, whatever its version looks like; on an OS without data only the latter,
// and only of a builder that is no distribution): its upstream product, judged by
// the upstream ranges like a program, never by the distribution's word on its own build of the same source (d is then nil).
func distroBuild(osName string, s Software) (d *distroData, upstream bool) {
	if d = distroOfOS(osName); d == nil {
		return nil, s.PkgOrigin == PkgOriginVendor && !distributionBuilt(s)
	}
	if upstreamPackage(d, s) {
		return nil, true
	}
	return d, false
}

// distributionBuilt says some distribution built packaged row s though the device's package manager names another builder than the device's
// own: a derivative takes its parent's packages ("Ubuntu" on Linux Mint), an enterprise system Fedora's extra ones, and such a build may
// carry fixes under an older upstream release.
func distributionBuilt(s Software) bool {
	return productid.DistributionName(cmp.Or(s.Meta.Archive, s.Meta.Vendor)) || ubuntuMarkRE.MatchString(s.PkgVersion) || debianMarkRE.MatchString(s.PkgVersion)
}

// upstreamPackage says another party than distribution d built packaged row s (distroBuild): the one place that decides it, derived at
// match time and never stored (inventory's pkg_meta origin stays what the device's package manager said).
func upstreamPackage(d *distroData, s Software) bool {
	return d.upstream != nil && s.PkgSource != "" && (s.PkgOrigin == PkgOriginVendor || d.upstream(d.source(s.PkgSource), s))
}

// rowInfo is row s of device a as the match reads it (newDevMatch): swInfoOn with the OS that is evidence of its platform.
func rowInfo(s Software, a Asset) swInfo {
	in := swInfoOn(s, a)
	in.platformOS = platformOS(s, a)
	return in
}

func newSWInfo(s Software, osName string) swInfo {
	var in swInfo
	in.os, in.osVer = osIdentity(osName)
	in.osName = osName
	if s.CPE != "" {
		if c, err := ParseCPE(s.CPE); err == nil {
			in.cpe, in.hasCPE = c, true
		}
	}
	in.ver = s.Version
	if in.ver == "" && in.hasCPE {
		in.ver, _ = in.cpe.Version.Literal()
	}
	in.ver = javaUpdate(s, in.ver)
	in.early = versionscheme.NamedStage(s.Display, in.ver)
	in.given = versionGiven(in.ver)
	in.channel = productid.PreReleaseChannel(s.Display, s.Vendor+" "+s.Product)
	in.banner = s.Banner
	if s.Source == "manual" {
		in.personPkg = strings.TrimSpace(s.PkgVersion)
	}
	in.packaged = s.Packaged && s.builtBy() == "agent"
	if in.packaged {
		in.pkgVer, in.pkgSrc, in.pkgOrigin, in.pkgMaint = s.PkgVersion, s.PkgSource, s.PkgOrigin, s.Meta.Maint
		switch d, upstream := distroBuild(osName, s); {
		case upstream:
			in.packaged, in.pkgVer, in.pkgSrc, in.pkgOrigin, in.pkgMaint, in.upstreamBuild = false, "", "", "", "", true
			in.ver = versionscheme.PackageRelease(in.ver)
		case d != nil:
			in.pkgDistro, in.pkgRel = d, d.rel(osName)
			if sv := s.Meta.SourceVersion; comparesSource(d, in.pkgSrc, in.pkgVer, sv) {
				in.pkgBin, in.pkgVer = in.pkgVer, sv
			}
			if d == ubuntuData {
				in.pkgStream = ubuntuFamilyOf(d.source(in.pkgSrc), in.buildVer())
			}
		}
	}
	// a device's own firmware has no name of its own a row is read by: its maker and model name it (firmware.go firmwareIDs)
	if n := (identity{vendor: productid.Norm(s.Vendor), product: productid.Norm(s.Product)}); n.ok() && !ownFirmware(s) {
		in.ids = append(append(append(in.ids, n), cpeAliases[n]...), edgeIDs(s.Vendor, s.Product, in.ver)...)
		if r := recordIdentity(s.Vendor, s.Product); r.ok() {
			in.ids = append(in.ids, r)
		}
		// the loose name of the raw names (which keep the maker's words apart) and of the normalised ones
		in.ids = withFold(withFold(in.ids, s.Vendor, s.Product), n.vendor, n.product)
		for _, a := range aliasesOf(s.Vendor, s.Product) { // the catalogue's NVD names of the product fold too
			if !a.prefix && !a.record {
				in.ids = withFold(in.ids, a.vendor, a.product)
				if len(cpeAliases[n]) == 0 { // another spelling of the catalogue's name: a CVE record is filed under these (feeds MatchName)
					a.record = true
					in.ids = append(in.ids, a)
				}
			}
		}
	}
	if in.hasCPE {
		if v, p, ok := in.cpe.normNames(); ok {
			in.ids = withFold(in.ids, v, p)
		}
	}
	in.program, in.firmwareLine = programLine(s, in), firmwareLine(s, in)
	if s.builtBy() == "agent" && !in.packaged { // the release, without the commit it was built from (buildMark)
		if rel, mark := buildMark(foldCase(in.ver)); mark != "" && !buildDay(mark) { // a day orders two builds: it stays
			in.ver = in.ver[:len(rel)]
		}
	}
	if in.further = furtherNames(s, in.upstreamBuild && s.PkgOrigin != PkgOriginDistribution); in.further != nil { // vendorPackage
		_, reads := parseVersion(in.ver)
		in.further.ver, in.further.reads = in.ver, reads && in.given
		in.reviewed = in.further.Names
	}
	in.ids = slices.DeleteFunc(in.ids, func(i identity) bool { return otherProductsName(s, in, i.vendor, i.product) })
	in.ids = append(in.ids, s.AIProduct.ids()...)
	// after the names: only the Linux kernel's reading is ever one
	in.runningUpstream = s.Source == "agent" && !s.Packaged && s.PkgOrigin == PkgOriginUpstream && slices.Contains(in.ids, linuxKernel)
	in.winOnly = winBuildOnlyOf(s, in)
	return in
}

// otherProductsName says vendor and product, a name of program line s by the words its installer registered, is another product's in the
// reviewed table (content/programs "!"): a desktop app that has the very name of the server it opens ("Acme, Inc." "Acme" beside the lists'
// "acme" "acme"). What a person chose for the line is what they mean; a version they give the line an agent found changes no name.
func otherProductsName(s Software, in swInfo, vendor, product string) bool {
	if s.builtBy() != "agent" || !in.reviewed.HasOthers() || vendor == "" || product == "" {
		return false
	}
	l := productid.ListedNameOf(vendor, product)
	return in.reviewed.Another(&l)
}

// unchosen is the row's reading without the product the AI chose for it: what the line's own names decide.
func (in swInfo) unchosen() swInfo {
	in.ids = slices.DeleteFunc(slices.Clone(in.ids), func(i identity) bool { return i.weak })
	return in
}

// nvdOthersOnly names the products of NVD's list for v (nvdProducts) when it has entries and every one is readable and names
// another product than the software (#904): not its own identity (CPE, name or alias, appliesTo), not the KEV entry's own vendor and
// product (decide's key), not a product of its vendor whose name starts with the software's (NVD's microsoft:edge_chromium for an
// Edge row: maybe the same product under NVD's other name), and, for a Windows row (a Windows CPE, or keyed to CISA's "Microsoft
// Windows"), no Windows row of any release or family (winListedOf) and no component Windows' monthly update services
// (winOSComponents), and no row of the device's own operating system (an Ubuntu release for a kernel row on Ubuntu,
// #909). "" otherwise: no NVD data yet, an entry that may be this software (vendor or product ANY, unreadable), or one that applies. A later Windows build keeps its agent evidence: CVE-2024-43572 lists Windows 11 24H2.
func nvdOthersOnly(in swInfo, v Vuln) string {
	if len(v.Affected) == 0 {
		return ""
	}
	_, win := windowsProduct(in.cpe)
	win = win && in.hasCPE || productid.Norm(v.Vendor) == "microsoft" && productid.Norm(v.Product) == "windows"
	ids := in.ids
	if in.hasCPE {
		cv, okV := in.cpe.Vendor.Literal()
		cp, okP := in.cpe.Product.Literal()
		if okV && okP {
			ids = append(slices.Clip(ids), identity{vendor: productid.Norm(cv), product: productid.Norm(cp)})
		}
	}
	var key []identity
	if n := (identity{vendor: productid.Norm(v.Vendor), product: productid.Norm(v.Product)}); !isMultiProduct(v.Product) && n.ok() {
		key = []identity{n}
	}
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			return ""
		}
		if win {
			if _, ok := winListedOf(c); ok {
				return ""
			}
			if vn, okV := c.Vendor.Literal(); okV && productid.Norm(vn) == "microsoft" {
				if p, okP := c.Product.Literal(); okP && winOSComponents[p] {
					return ""
				}
			}
		}
		own, known := in.owns(c, af)
		byKey, _ := appliesTo(c, CPE{}, false, key)
		if own || byKey || !known {
			return ""
		}
		cv, _ := c.Vendor.Literal()
		cp, _ := c.Product.Literal()
		if slices.ContainsFunc(ids, func(i identity) bool {
			return i.ok() && i.vendor == productid.Norm(cv) && strings.HasPrefix(productid.Norm(cp), i.product)
		}) {
			return ""
		}
		if distroRelease(c) && !in.os.ok() { // a distribution's row on a device whose distribution is not read (Mint, Pop!_OS, "Ubuntu", none) may be its own (#909)
			return ""
		}
		if in.os.ok() && in.os.matches(productid.Norm(cv), productid.Norm(cp)) { // the device's own OS (osRulesOut's identity): CVE-2021-3493 lists Ubuntu releases for a kernel flaw (#909)
			return ""
		}
	}
	return nvdProducts(v.Vendor, v.Affected)
}

// othersNamed names the products the rows of a vendor's "Multiple Products" entry name (nvdProducts) when every row names another
// product than row s's, read from a stated identity: the closing gate's cause others_named, so a finding of the pair that is no longer
// detected is held with the products named and a person decides in one step. Never a proof: NVD's list of products does not state that
// the ones it leaves out are not affected (a product may ship another's code: WebLogic ships Coherence), and the CVE record's own rows
// are not read for such an entry. Only when the row's product has a stated identity whose NVD names are known (its own CPE, or the
// catalogue's CPE names for its vendor and product: cpeAliases), so that "another product" is not a name the box cannot place; only as
// nvdOthersOnly reads the rows (at least one, every one readable and naming neither the row's product by its CPE, names, aliases or
// chosen product, nor a later name of it, nor the device's own operating system); no row lost by the record reader; and no row whose
// name the line's extends (NVD's shorter or family name: "widget" for "widget_server_pro") or that names one of the line's products
// under another vendor (a rename or a merger: "sun:jre" for Oracle's Java). Otherwise "", false: no proof, as before.
func othersNamed(s Software, in swInfo, v Vuln) (string, bool) {
	if !in.hasCPE && len(aliasesOf(s.Vendor, s.Product)) == 0 {
		return "", false
	}
	ids := in.ids
	if in.hasCPE {
		if cv, okV := in.cpe.Vendor.Literal(); okV {
			if cp, okP := in.cpe.Product.Literal(); okP {
				ids = append(slices.Clip(ids), identity{vendor: productid.Norm(cv), product: productid.Norm(cp)})
			}
		}
	}
	for _, af := range v.Affected {
		if af.Lost {
			return "", false
		}
		c, err := af.cpe()
		if err != nil {
			return "", false
		}
		cv, okV := c.Vendor.Literal()
		cp, okP := c.Product.Literal()
		if !okV || !okP {
			return "", false
		}
		cv, cp = productid.Norm(cv), productid.Norm(cp)
		if slices.ContainsFunc(ids, func(i identity) bool {
			return i.ok() && (i.vendor == cv && strings.HasPrefix(i.product, cp) || i.vendor != cv && i.product == cp)
		}) {
			return "", false
		}
	}
	named := nvdOthersOnly(in, v)
	return named, named != ""
}

// othersNamedWhy is the held reason of cause others_named (othersNamed): which products the rows name for the CVE, that the software is
// not one of them, and what a person does about it.
func othersNamedWhy(v Vuln, named, display string) string {
	return fmt.Sprintf("%s lists only %s for %s, not %s. If the vendor's advisory does not name %s either (as a product or as one that ships the affected code), mark it not relevant.",
		v.rangesBy(true), named, v.CVE, display, display)
}

// listsOthersOnly reports whether every NVD entry of v is readable and names another product than the software.
func listsOthersOnly(in swInfo, v Vuln) bool {
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			return false
		}
		if own, known := in.owns(c, af); own || !known {
			return false
		}
	}
	return len(v.Affected) > 0
}

// pinnedInside (#939): decide says Unknown only because NVD pins an edition
// (edition or sw_edition: "community", "enterprise") the row does not state, and for some product of the row's own names NVD lists at
// least two distinct editions and the version is inside a range of every one of them: whatever the edition on the device, the version
// is affected, which is version evidence. It returns the widest range that matched and the editions ("community or enterprise"). A
// lone edition ("continuous", "enterprise", "data_center") proves nothing about the others NVD leaves out because they are not
// affected: lone names it, for the could-not-check sentence. NVD's NA ("-") in an edition is the plain edition (Thunderbird not ESR,
// Jenkins not LTS) and is one of the alternatives like any named one: Thunderbird 115.9.0 inside both "esr before 140.9.0" and "-
// before 149.0" is affected whichever it is, while Jenkins 2.430 inside "- before 2.442" but past "lts before 2.426.3" stays a question
// (#906 holds there: NA never covers an edition the row leaves unstated by itself). Never for a platform pin (language, target_sw,
// target_hw, other: an AnyConnect for Windows only says nothing on macOS; the platform rules read those), never when an edition's
// ranges leave the version out, and never when an entry cannot be read.
func pinnedInside(in swInfo, v Vuln, key []identity) (r VersionRange, editions string, ok bool, lone string) {
	type state struct {
		bad  bool
		sets map[string]bool // edition -> the version is inside one of its ranges
		keys []string
		r    VersionRange
	}
	byProduct := map[string]*state{}
	var order []string
	sib := siblingsOf(&v)
	ar := newAsideReader(in, &v, key, sib)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			return VersionRange{}, "", false, ""
		}
		own, _, known := entryFor(c, af, in, key)
		if !known {
			return VersionRange{}, "", false, ""
		}
		if !own {
			continue
		}
		if ar.asideOf(af) {
			continue // a record row across lines beside a fix of the version's own line: it says nothing of this version
		}
		c, applies := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib)
		if !applies {
			continue // a row about another build than the line's (install attributes)
		}
		vn, _ := c.Vendor.Literal()
		p, _ := c.Product.Literal()
		k := productid.Norm(vn) + ":" + productid.Norm(p)
		st, seen := byProduct[k]
		if !seen {
			st = &state{sets: map[string]bool{}}
			byProduct[k] = st
			order = append(order, k)
		}
		vals, liftable := pinnedValues(c, in)
		if !liftable {
			st.bad = true
			continue
		}
		t, rr := evalAffected(stripPins(c), af.Range, in.ver, in.cpe, in.hasCPE)
		if t == Unknown {
			st.bad = true
			continue
		}
		if len(vals) == 0 {
			continue // a row of every edition: it would have said Yes itself; its No is another branch
		}
		set := strings.Join(vals, " ")
		if _, had := st.sets[set]; !had {
			st.sets[set] = false
			st.keys = append(st.keys, set)
		}
		if t == Yes {
			st.sets[set] = true
			if st.r == (VersionRange{}) || explainsBetter(rr, st.r) {
				st.r = rr
			}
		}
	}
	for _, k := range order {
		st := byProduct[k]
		if st.bad || len(st.sets) == 0 || !endBound(st.r) {
			continue
		}
		all := true
		for _, set := range st.keys {
			all = all && st.sets[set]
		}
		switch {
		case all && len(st.keys) >= 2:
			return st.r, orList(st.keys), true, ""
		case all && lone == "":
			lone = st.keys[0]
		}
	}
	return VersionRange{}, "", false, lone
}

// plainEdition is how a sentence names NVD's NA ("-") in an edition: the plain edition, beside the named ones ("esr or plain").
const plainEdition = "plain"

// pinnedValues are the editions (edition, sw_edition) c pins to a value the row does not state, NA ("-") as plainEdition; liftable is
// false when c pins a platform the row does not state (language, target_sw, target_hw, other), or NA where the row states an edition.
func pinnedValues(c CPE, in swInfo) (vals []string, liftable bool) {
	cfa := c.fields()
	var sfa [11]*Attr
	if in.hasCPE {
		sfa = in.cpe.fields()
	}
	for i := 5; i < len(cfa); i++ {
		a := cfa[i]
		if a.Kind == Any || in.hasCPE && attrMatch(*a, *sfa[i]) {
			continue
		}
		if i != 5 && i != 7 { // 5 edition, 7 sw_edition
			return nil, false
		}
		if a.Kind == NA && (!in.hasCPE || sfa[i].Kind == Any) {
			vals = append(vals, plainEdition)
			continue
		}
		if a.Kind != Value {
			return nil, false
		}
		lit, _ := a.Literal()
		vals = append(vals, clean(lit))
	}
	return vals, true
}

// stripPins is c with every attribute after the version set to ANY.
func stripPins(c CPE) CPE {
	f := c.fields()
	for _, a := range f[5:] {
		*a = Attr{Kind: Any}
	}
	return c
}

// versionDecides says whether a version of the row could decide v (#939): an entry decide reads for it (its own, or
// CISA's key) gives a version (versionEvidence). Otherwise "add the version" would lead nowhere.
func versionDecides(in swInfo, v Vuln, key []identity) bool {
	return slices.ContainsFunc(v.Affected, func(af Affected) bool {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA || !versionEvidence(af) {
			return false
		}
		own, byKey, _ := entryFor(c, af, in, key)
		return own || byKey
	})
}

// statedEvery says decide's "every version" for v is what the rows about the line state, for a line without a version it can read: NVD's
// own row with no range (never set aside by its bounded rows: earlierMarker drops the legacy "and earlier" pair), or a CVE record row
// with no version (CVE JSON 5: defaultStatus affected is every version) while no row about the line (entryFor) states a bound. A record
// row beside NVD's bounded ranges of the same product is no such statement: the version decides the CVE.
func statedEvery(in swInfo, v Vuln, key []identity) bool {
	bound := false
	sib := siblingsOf(&v)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			continue
		}
		if own, byKey, _ := entryFor(c, af, in, key); !own && !byKey {
			continue
		}
		bound = bound || statesBound(c, af)
		if af.AffectedOnly || af.Lost || af.CNARow || af.ADPRow || naVersionApart(c, in.ver, v.Affected) || earlierMarker(c, af, v.Affected) {
			continue
		}
		if t, _ := in.eval(c, af, in.ver, sib); t != No && (af.Range.IsZero() || af.Range.fromZero()) && everyVersion(c) {
			return true // NVD's own word: every version
		}
	}
	return !bound
}

// statesBound says row af (of configuration c) states which versions it is about: a range with an end, a start other than the first
// release, or an exact version.
func statesBound(c CPE, af Affected) bool {
	r := af.Range
	if endBound(r) || r.EndIncl != "" {
		return true
	}
	if s := r.StartIncl + r.StartExcl; s != "" && !isPlaceholder(s) {
		return true
	}
	lit, ok := c.Version.Literal()
	return ok && lit != ""
}

// entryFor says whether NVD entry c (of row af) is about the row for decide: it names the row itself (own: its CPE, name or alias,
// appliesTo) or the KEV entry's own vendor and product (byKey: key, keyIDs; it finds the entry, a No on it alone proves nothing). known
// is appliesTo's for the row. A row of a derived firmware line's model it cannot be read against (swInfo.fwUnread) is neither, and not
// known: no reader, the closing gate's included, draws a verdict or a proof from it. Reachability reads the same.
func entryFor(c CPE, af Affected, in swInfo, key []identity) (own, byKey, known bool) {
	if in.fwUnread(c, af) { // a row of the device's own firmware the line cannot be read against: about the device or not, unknown
		return false, false, false
	}
	own, known = in.ownsNamed(c, af)
	byKey, _ = appliesTo(c, CPE{}, false, key)
	return own, byKey, known
}

// decide evaluates the NVD configurations of v for one software. every is true when an applicable entry names every
// version of the product (no range, version and update ANY, nothing pinned the software contradicts): then the answer
// does not depend on the version, so a software without one is not sent to "add the version".
//
// An entry applies when it names the software's own identity (its CPE, name or alias) or the KEV entry's own vendor
// and product (key: keyIDs, nil for a row only NVD's list ties to the entry, #910). Only the first can prove: a No on an entry found by the KEV key alone is Unknown, and so is any
// answer from an entry that lists releases of a distribution the software itself is (a catalog "Ubuntu Linux 22.04"
// row keyed to the kernel), because a release is not the version of the package the CVE is about.
//
// proof says what a No rests on: proofRange when every applicable entry rules the readable version out, proofNone for a
// "Multiple Products" entry without NVD data or whose NVD list names only other products, and for an entry that lists only
// releases of the device's own distribution and not its release: no finding, and nothing closes, because NVD's list for such an
// entry can lag the vendor's advisory, and a list of the releases a flaw affected says nothing of the releases it leaves out (the
// distribution's own data decides those).
func decide(in swInfo, v Vuln, key []identity) (t Tri, within VersionRange, every bool, proof proofKind) {
	multi := isMultiProduct(v.Product)
	result := No
	applicable, undecidable := false, false
	// decided: a row of the software's own said Yes or No; aside: a row of another release branch did not compare with the version
	// (otherBranch) and was set aside. Rows set aside never decide alone: with no row deciding, the answer stays Unknown.
	decided, aside := false, false
	// worded: a row named by a word was set aside (wordRelease); past: a row of the software's own that the version is after the end of
	// said No. A row set aside for its word is no numbered release, yet it is the record's: only a fix the version is past outweighs it.
	worded, past := false, false
	var yes *VersionRange // the range the version is inside that explains the finding and names its fix (explainsBetter)
	jv, isJ := junosParse(in.ver)
	junosSeen := false // a Junos NVD row decided (junosEval): its exact rows say what a missing update means
	// trainOnly: an exact row of a dotted network OS was ruled out only by its train (dottedListGuess); then only a version after
	// every entry of the OS (beyond, dottedAfter) is a proof, as with Junos (junosListed)
	trainOnly, beyond := false, true
	var jl junosList
	var nos []Affected // the rows of the line's own that said No: a list of exact releases among them proves only as exactListProves says
	noted := false     // a row of the line's own is read in its maker's notation (notation.go)
	sib := siblingsOf(&v)
	ar := newAsideReader(in, &v, key, sib) // record rows across lines beside a fix of the version's own line (asideReader)
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil || c.Part.Kind == NA {
			undecidable = true // cannot tell which product this entry is about
			continue
		}
		own, byKey, known := entryFor(c, af, in, key)
		if !own && !byKey {
			undecidable = undecidable || !known
			continue
		}
		if naVersionApart(c, in.ver, v.Affected) || earlierMarker(c, af, v.Affected) {
			continue // the row is not about this install (NA), or it only repeats a bounded row's "and earlier" (legacy NVD)
		}
		if _, ok := notedScheme(c, af.Range, in.ver); ok && own {
			noted = true // the row's maker's notation reads the version (notation.go): its build is no pre-release
		}
		if af.AffectedOnly || af.Lost { // only "affected" counts from it, and only for a version it states: outside it, it neither applies nor proves
			if t, r := in.eval(c, af, in.ver, sib); t == Yes && own && versionEvidence(af) && !ar.asideOf(af) {
				if yes == nil || explainsBetter(r, *yes) {
					yes = &r
				}
				applicable = true
			}
			continue
		}
		applicable = true
		if isJ && isJunos(c) {
			junosSeen = true
			if row, ok := junosRow(c, af.Range); ok {
				jl.rows = append(jl.rows, row)
			} else if rel, ok := c.Version.Literal(); ok && strings.EqualFold(rel, jv.release()) {
				jl.own = true // a row of the device's release junosRow does not read: never a proof
				jl.ownDash = jl.ownDash || c.Update.Kind == NA
			} else if e, ok := junosEnd(af.Range); ok && c.Version.Kind == Any {
				jl.ends = append(jl.ends, e)
			} else if e, ok := junosRelOf(rel); ok && af.Range.IsZero() && junosRelCmp(jv, e) != 0 {
				jl.rels = append(jl.rels, e) // "12.1r": a row of another release, in a form junosRow does not read
			}
		}
		t, r := in.eval(c, af, in.ver, sib)
		if t != No && (af.Range.IsZero() || af.Range.fromZero()) && everyVersion(c) {
			every = true
		}
		switch {
		case !own && t == No:
			t = Unknown // matched by the KEV key alone: the version may be of something else, so no proof
		case !byKey && distroRelease(c):
			// The software is a distribution ("Ubuntu Linux 22.04", keyed to the kernel) and the entry lists releases
			// of it that shipped an affected package: the release is not the version of that package, so it neither
			// proves nor rules out (a kernel CVE stays a product finding, medium).
			t = Unknown
		case t == Unknown && own && (!isJ || !isJunos(c)) && otherBranch(c, af.Range, in.ver):
			// A row of another release branch the version does not compare with (OpenSSL's "1.1.1" to "1.1.1zk" beside its 3.x
			// ranges, against 3.5.0): it cannot hold the version, whatever its letters mean, so it is set aside and the rows that
			// compare decide.
			aside = true
			continue
		case t == Unknown && own && secondNumbering(af.Range, in.ver):
			// A maker's second numbering: the rows in the version's own decide.
			aside = true
			continue
		case t == Unknown && own && wordRelease(c, af.Range, in.ver):
			// An exact row named by a word, not a number ("preview_release"): it is no numbered release, so it is set aside like a
			// row of another branch, but only a fix the version is past may then decide (past).
			aside, worded = true, true
			continue
		}
		switch t {
		case Yes:
			decided = true
			if yes == nil || explainsBetter(r, *yes) {
				yes = &r
			}
		case Unknown:
			result = Unknown
		case No:
			decided = true
			// a row of other systems by its running-on condition is no list of this build's releases, nor a fix it is past (INV-14vr)
			if _, elsewhere := in.runsElsewhere(af, c, &v); elsewhere {
				break
			}
			if own {
				nos = append(nos, af)
			}
			past = past || own && pastEnd(af.Range, in.ver)
			trainOnly = trainOnly || dottedListGuess(c, af.Range, in.ver)
			beyond = beyond && (!dottedLike(osScheme(c)) || dottedAfter(c, af.Range, in.ver))
		}
	}
	if yes != nil {
		return Yes, *yes, every, proofNone
	}
	if !applicable && in.osVer != "" && osRulesOut(v, in) {
		// the entry names only operating-system releases, and not this device's: no finding, and no proof (the list is of the releases
		// it affected, not a statement about the others)
		return No, VersionRange{}, false, proofNone
	}
	if !applicable && multi {
		// CISA's "Multiple Products" names no product: only NVD's list can tie the entry to this software.
		switch {
		case len(v.Affected) == 0:
			return No, VersionRange{}, false, proofNone // NVD lists no product yet: a vendor-wide guess is noise, and proves nothing
		case undecidable:
			return Unknown, VersionRange{}, every, proofNone // an entry that may be about this software (vendor or product ANY)
		}
		return No, VersionRange{}, false, proofNone // NVD lists other products only: no finding, but no proof (its list can lag the advisory)
	}
	if aside && decided { // beside rows set aside, a row of another build (Foxit's for macOS, on Windows) says nothing of the version
		decided = slices.ContainsFunc(nos, func(af Affected) bool {
			c, err := af.cpe()
			if err != nil {
				return false
			}
			_, mine := in.install.judge(c, af.Range, in.cpe, in.hasCPE, sib)
			return mine
		})
	}
	if !applicable || undecidable && result == No || aside && !decided || worded && !past {
		return Unknown, VersionRange{}, every, proofNone
	}
	if junosSeen && result == No { // NVD's Junos lists have gaps: a missing update is not a proof (#703)
		t, w, proved := junosListed(jv, jl)
		switch {
		case t != No:
			return t, w, every, proofNone
		case proved && exactListProves(in.ver, nos):
			return No, VersionRange{}, every, proofRange
		}
		return No, VersionRange{}, every, proofNone
	}
	if pv, ok := parseVersion(in.ver); result == No && (ok && !isPlaceholder(in.ver) && (pv.q.class >= 0 || clearOfBounds(pv, nos)) || noted) {
		if trainOnly && !beyond { // an enumeration read partly by its trains, which leaves releases out: no finding, no proof
			return No, VersionRange{}, every, proofNone
		}
		if !exactListProves(cmp.Or(in.early, in.ver), nos) { // a list of exact releases that does not say what this release is: no finding, no proof
			return No, VersionRange{}, every, proofNone
		}
		return No, VersionRange{}, every, proofRange // a pre-release ("2.0.0-rc1") near a bound proves nothing (clearOfBounds)
	}
	return result, VersionRange{}, every, proofNone
}

// outsideRows says rows of v name the line, and its version compares with each and is outside it.
func outsideRows(in swInfo, v Vuln) bool {
	sib, rows := siblingsOf(&v), 0
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue
		}
		if own, _ := in.owns(c, af); !own {
			continue
		}
		if t, _ := in.eval(c, af, in.ver, sib); t != No || !versionEvidence(af) {
			return false
		}
		rows++
	}
	return rows > 0
}

// lostRow says a row of v that names the line (its own, or the exploited list's key) is a CVE record row of a product an entry of which
// the record reader could not keep (Affected.Lost): the record's rows are not its whole word on the product, so no reading of them
// (outside every range, past a fix, a complete list, another system) nor a vendor scheme's verdict may prove the line not affected.
// Beside NVD's own rows of the line it takes nothing from them (nvdSpeaks).
func lostRow(in swInfo, v Vuln, key []identity) bool {
	return !nvdSpeaks(in, v, key) && slices.ContainsFunc(v.Affected, func(af Affected) bool {
		if !af.Lost {
			return false
		}
		c, err := af.cpe()
		if err != nil {
			return true
		}
		own, byKey, known := entryFor(c, af, in, key)
		return own || byKey || !known
	})
}

// nvdSpeaks says rows of NVD's own name the line. NVD read the whole record, so its rows stand beside a record the reader kept a part of as
// they do beside one it kept nothing of.
func nvdSpeaks(in swInfo, v Vuln, key []identity) bool {
	origin := v.rangeOrigin()
	return slices.ContainsFunc(v.Affected, func(af Affected) bool {
		c, err := af.cpe()
		if err != nil || !nvdOwnRow(origin, af) {
			return false
		}
		own, _, _ := entryFor(c, af, in, key)
		return own
	})
}

// otherBranch says row c with range r lies inside one release branch that is not version ver's: every bound starts with the same
// numbers (OpenSSL's "1.1.1" to "1.1.1zk", or an exact release), and ver starts with other numbers in the same notation ("3.5.0"). Such
// a row cannot hold ver whatever its letters or pins mean. A range open on one side spans other branches ("before 1.1.1zk"), a version
// of the same numbers is of the branch ("1.1.1w"), and a row in another notation ("2016" against "16.0.1", schemeClash) or of a
// network OS's own scheme is not another branch: none of them is.
func otherBranch(c CPE, r VersionRange, ver string) bool {
	if osScheme(c) != "" || isPlaceholder(ver) { // a placeholder ("0", "0.0.0") is no version, so of no branch
		return false
	}
	if r.IsZero() {
		lit, ok := c.Version.Literal()
		if !ok {
			return false
		}
		r = VersionRange{StartIncl: lit, EndIncl: lit}
	}
	if r.StartIncl+r.StartExcl == "" || r.EndIncl+r.EndExcl == "" || schemeClash(r, ver) {
		return false
	}
	v, ok := dottedTrain(ver)
	if !ok {
		return false
	}
	var branch []uint64
	for _, b := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if b == "" {
			continue
		}
		n, ok := dottedTrain(b)
		if !ok || branch != nil && !slices.Equal(n, branch) {
			return false
		}
		branch = n
	}
	for i := range min(len(v), len(branch)) {
		if v[i] != branch[i] {
			return true
		}
	}
	return false // "2.4" and "2.4.57": the version may be of the branch
}

// recordDecided says the CVE record's rows read beside NVD's (AffectedOnly) are what call the line affected: without them decide does
// not say Yes. The finding then names the record as the origin of the ranges it compared.
func recordDecided(in swInfo, v Vuln) bool { return recordDecidedBy(in, v) != "" }

// recordDecidedBy is recordDecided naming who stated the rows that decided: RangeCNA, or RangeADP when no row of the CNA's, with NVD's,
// calls the line affected and an ADP's row does; "" when the record's rows beside NVD's decide nothing.
func recordDecidedBy(in swInfo, v Vuln) string {
	if !slices.ContainsFunc(v.Affected, func(af Affected) bool { return af.AffectedOnly }) {
		return ""
	}
	nvd := v
	nvd.Affected = slices.DeleteFunc(slices.Clone(v.Affected), func(af Affected) bool { return af.AffectedOnly })
	if t, _, _, _ := decide(in, nvd, keyIDs(v)); t == Yes {
		return ""
	}
	if !slices.ContainsFunc(v.Affected, func(af Affected) bool { return af.ADPRow }) {
		return RangeCNA
	}
	cna := v
	cna.Affected = slices.DeleteFunc(slices.Clone(v.Affected), func(af Affected) bool { return af.ADPRow })
	if t, _, _, _ := decide(in, cna, keyIDs(v)); t == Yes {
		return RangeCNA
	}
	return RangeADP
}

// proofKind is what a No of decide rests on: only proofRange and proofRelease close a finding.
type proofKind uint8

const (
	proofNone    proofKind = iota // no No, or a No that proves nothing about the version
	proofRange                    // the readable version is outside every applicable NVD entry
	proofRelease                  // a Windows build: its month's update carries the fix (winMonthRule), or its release first shipped after the fix (winShipped)
)

// everyVersion reports whether configuration c names the product with nothing else pinned: every version, update,
// edition, language and target.
func everyVersion(c CPE) bool {
	f := c.fields()
	for _, a := range f[3:] { // version and everything after it
		if a.Kind != Any {
			return false
		}
	}
	return true
}

// identity is a normalised vendor and product; prefix (aliases only) matches every product that starts with it.
type identity struct {
	vendor, product string
	prefix          bool
	// record: the name a CVE record writes for a product without a CPE (company words and the vendor's name in front dropped,
	// recordIdentity); it names only a record's range (part ANY), never an NVD CPE.
	record bool
	// weak: a product chosen for the line (Software.AIProduct: the customer's AI's choice, or its package metadata's), not a name the
	// line or the catalogue gives it; it only opens (devMatch.aiGuard) and the closing gate never reads it as the line's product. A
	// metadata product a person confirmed for the line (AIProduct.Confirmed) is not weak.
	weak bool
	// fw: the device's own firmware (firmware.go): any row naming its model, as the maker's spellings, the model's grammar and the row's part
	// allow; vendor and product are empty.
	fw *fwName
	// fold: one of the line's names loosely (withFold): vendor is its productid.MakerKey and product its productid.ProductStem, so a row
	// of the maker under another spelling ("Fortinet Technologies Inc" is fortinet) and of the product without a version note, the
	// maker's name in front or a trailing kind word (NVD writes one product as "integrated_lights-out_4" and
	// "integrated_lights-out_4_firmware") is reached, other than the name it was made of (from, a NormKey), which the name itself, or
	// the line's CPE with its part, already reads. A row only such a name reaches is read as kindfold.go says.
	fold bool
	from string
}

// recordIdentity is a software's own names as a CVE record's product key is written (feeds' RecordProductKey: "Palo Alto Networks",
// "PAN-OS" is paloalto|panos), so a record range of a product the catalogue does not list still reaches it.
func recordIdentity(vendor, product string) identity {
	return identity{vendor: productid.NormVendor(vendor), product: productid.NormProduct(product, vendor), record: true}
}

func (i identity) ok() bool { return i.vendor != "" && i.product != "" }

func (i identity) matches(vendor, product string) bool {
	if i.fold {
		l := productid.ListedNameOf(vendor, product)
		return i.foldMatches(&l)
	}
	if i.vendor != vendor {
		return false
	}
	if i.prefix {
		return strings.HasPrefix(product, i.product)
	}
	return i.product == product
}

// appliesTo says whether configuration c is about this software. known is false
// when c names its vendor or product with ANY, NA or a wildcard and the software
// has no CPE to settle it: such an entry may be about this software.
func appliesTo(c, sw CPE, hasSW bool, ids []identity) (match, known bool) {
	if hasSW && c.SameProduct(sw) {
		return true, true
	}
	cv, cp, ok := c.normNames()
	if !ok {
		return fwApplies(c, ids)
	}
	unsure := false
	for _, i := range ids {
		if i.fw != nil {
			m, k := i.fw.applies(c)
			if m {
				return true, true
			}
			unsure = unsure || !k
			continue
		}
		if i.record && c.Part.Kind != Any || i.fold { // a kind fold names a row only as foldRead allows (swInfo.owns)
			continue
		}
		if i.matches(cv, cp) {
			return true, true
		}
	}
	return false, !unsure
}

// versionKnown reports whether ver is a real, comparable version.
func versionKnown(ver string) bool {
	_, ok := parseVersion(ver)
	return ok && !isPlaceholder(ver)
}

// versionGiven reports whether ver says anything about the version: not empty, not a placeholder ("0", "0.0.0") and
// with at least one digit ("latest", "unknown", "n/a" say nothing). A given version may still be unreadable (Cisco
// "15.2(4)M3"): that is "cannot compare" (a product finding, medium), not "add the version".
func versionGiven(ver string) bool {
	ver = strings.TrimSpace(ver)
	return strings.ContainsAny(ver, "0123456789") && !isPlaceholder(ver) && len(ver) <= maxVersionLen
}

// evalAffected evaluates one configuration CPE (with its NVD range) against the
// software. Everything the software side cannot confirm (an unknown version, a
// pinned update, edition, language or target the software does not carry) can
// only lower Yes to Unknown, never produce No.
func evalAffected(c CPE, r VersionRange, ver string, sw CPE, hasSW bool) (Tri, VersionRange) {
	if t, jr, ok := junosEval(c, r, ver); ok { // "15.1R7.9" is 15.1R7, an X train is a release of its own
		if t = pinnedAttrs(c, sw, hasSW, t); t == No {
			return No, r
		}
		return t, jr
	}
	if t, nr, ok := notedEval(c, r, ver); ok { // a maker's notation (notation.go): "1.14B06" is a build of 1.14, not a beta
		if t = pinnedAttrs(c, sw, hasSW, t); t == No {
			return No, r
		}
		return t, nr
	}
	exact := false
	if r.IsZero() {
		switch c.Version.Kind {
		case Any: // every version
		case Value:
			lit, ok := c.Version.Literal()
			if !ok {
				return Unknown, r
			}
			r = VersionRange{StartIncl: lit, EndIncl: lit}
			exact = true
		default:
			return Unknown, r
		}
	} else if c.Version.Kind != Any {
		return Unknown, r // a range next to a concrete version: contradictory data
	}
	var t Tri
	if et, ok := releaseRule(c, r, exact, ver); ok {
		t = et
	} else if schemeClash(r, ver) {
		t = Unknown // "2016" against "16.0.1", "1607" against "10.0.14393": two ways of writing versions
	} else if c.Update.Kind == Any {
		if !exact {
			ver = javaPlain(r, ver)
		}
		t = r.Contains(ver)
		if t == No && exact {
			t = looseExact(r, ver)
		}
		if s := osScheme(c); (t == Unknown || exact && t == No) && dottedLike(s) { // "up to 15.2(6)e0a" on IOS XE 17.3.1: by its numbers
			t = dottedDecide(t, r, exact, ver, s == schemeASA)
		}
	} else {
		t = evalUpdate(c, r, ver, sw, hasSW)
	}
	if t == Yes && !versionKnown(ver) {
		t = Unknown // "all versions" does not make an unknown version a version match
	}
	if exact && t != Yes && c.Update.Kind == Any && sameVersionText(r.StartIncl, ver) && !netFramework(c) {
		t = Yes // the exact version NVD lists, character for character: Cisco "15.2(4)m3" needs no ordering
	}
	if t = pinnedAttrs(c, sw, hasSW, t); t == No {
		return No, r
	}
	return t, r
}

// releaseRule is the first of the rules that read which release of its product an NVD row names (an Office edition, a SQL Server
// release, a release of .NET Framework) against the software version: No when the row names another release than the version's, or names
// one alone that says nothing of an installation. ok is false when no rule applies. evalAffected reads rows through it, and the closing
// gate applies a row only to the release it names (rowOfAnotherRelease).
func releaseRule(c CPE, r VersionRange, exact bool, ver string) (Tri, bool) {
	if t, ok := officeEdition(c, r, exact, ver); ok {
		return t, true
	}
	if t, ok := frameworkRelease(c, r, exact, ver); ok {
		return t, true
	}
	return sqlServerRelease(c, r, exact, ver)
}

// looseExact softens a No for an exact-version configuration whose update is ANY:
// ANY covers every update, so the software "8.9p1" may be configuration "8.9".
func looseExact(r VersionRange, ver string) Tri {
	pv, ok := parseVersion(ver)
	if !ok || pv.q.class == 0 {
		return No
	}
	if r.Contains(relString(pv)) == Yes {
		return Unknown
	}
	return No
}

// evalUpdate handles a configuration pinned to an update ("8.9:p1", "2.0:beta1").
// The software side must carry the update, either as the CPE update attribute or
// as a qualifier of its version string ("8.9p1", "2.0-beta1"); otherwise Unknown.
func evalUpdate(c CPE, r VersionRange, ver string, sw CPE, hasSW bool) Tri {
	pv, ok := parseVersion(ver)
	if !ok || isPlaceholder(ver) {
		return Unknown
	}
	if r.Contains(relString(pv)) == No {
		return No // the release itself is outside ("2016" against "2000:sr1"): the update does not matter
	}
	if pv.tail != "" {
		return Unknown
	}
	// "1.9.17:-" is the release with no update: "1.9.17p2" is not it. A row whose CPE leaves the update unstated reads it
	// from its version string, as a row without a CPE does (naCovers, #901).
	if c.Update.Kind == NA && (!hasSW || naCovers(c.Update, sw.Update)) {
		if pv.q.class != 0 {
			return No
		}
		return r.Contains(ver)
	}
	if hasSW && sw.Update.Kind == Value && pv.q.class == 0 {
		if !attrMatch(c.Update, sw.Update) {
			return No
		}
		return r.Contains(ver)
	}
	cu, ok := c.Update.Literal()
	if !ok {
		return Unknown
	}
	cq, ctail, ok := parseQual(strings.ToLower(cu))
	if !ok || ctail != "" {
		return Unknown
	}
	if pv.q.class == 0 {
		if cq.class < 0 {
			return No // a plain "7.0.0" is the release, not the pre-release "7.0:rc1"
		}
		return Unknown // a plain "8.9" may be "8.9p1": the patch level is often left out
	}
	if cq != pv.q {
		if cq.class == pv.q.class && cq.sub == pv.q.sub && (cq.num == 0 || pv.q.num == 0) {
			return Unknown // same kind of update, one without a number: "beta" may be "beta1"
		}
		return No // "h1" is not "h2", Junos "r2-s1" is not "r2"
	}
	return r.Contains(relString(pv))
}

// pinnedAttrs checks the attributes the software side rarely carries (edition,
// language, software edition, target software/hardware, other). A pinned value
// the software contradicts gives No; one it does not carry lowers Yes to Unknown.
// NA ("-") is pinned like a value here: it matches the software's NA, and an unstated
// attribute lowers Yes to Unknown, because NVD's "-" often means "the plain edition"
// beside one inventory cannot tell apart (Firefox "-" vs ESR, Jenkins "-" vs LTS;
// #906). Only the Windows release rows (winUnpinned) and the
// update rule (evalUpdate) let NA cover an unstated attribute (naCovers, #901). What the
// box can derive about the build (installOf: Mozilla's edition, the system, the
// architecture) is applied before this, by swInfo.eval (judge).
func pinnedAttrs(c, sw CPE, hasSW bool, t Tri) Tri {
	cfa := c.fields()
	cf := cfa[5:]
	var sf []*Attr
	if hasSW {
		sfa := sw.fields()
		sf = sfa[5:]
	}
	for i, a := range cf {
		if a.Kind == Any {
			continue
		}
		if hasSW {
			if attrMatch(*a, *sf[i]) {
				continue
			}
			if sf[i].Kind == Value {
				return No
			}
		}
		if t == Yes {
			t = Unknown
		}
	}
	return t
}

// clean removes control characters and caps the length: names, versions and
// ranges come from agents and feeds (untrusted) and end up in evidence text.
// softwareName is a row's display name without the version it may already end with: a scan row is named as nmap reads it,
// "OpenSSH 10.2" (otherwise: "runs OpenSSH 10.2 10.2").
func softwareName(display, version string) string {
	d, v := clean(display), clean(version)
	if v != "" && d != v {
		if t, ok := strings.CutSuffix(d, " "+v); ok {
			return strings.TrimSpace(t)
		}
	}
	return d
}

// withVersion is "<software> <version>", the version once.
func withVersion(display, version string) string {
	d := softwareName(display, version)
	if v := clean(version); v != "" {
		d += " " + v
	}
	return d
}

func clean(s string) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if n++; n > 120 {
			sb.WriteString("...")
			break
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// explainsBetter says range a, which the version is inside, explains a finding better than b, which it is inside too: a range with an
// end (a release fixes it, endBound) before one without (a record's "1.25.0 or later" beside its "1.30.0 to 1.30.6"), then the one that
// ends later (widerEnd). Only the reading of the version changes: which release fixes the finding is FixOf's, which checks that a
// candidate fix leaves every range (an open-ended one included).
func explainsBetter(a, b VersionRange) bool {
	if ea, eb := endBound(a), endBound(b); ea != eb {
		return ea
	}
	return widerEnd(a, b)
}

// widerEnd says range a ends later than b; a range with no end is the widest, and a tie keeps b.
func widerEnd(a, b VersionRange) bool {
	end := func(r VersionRange) string { return cmp.Or(r.EndExcl, r.EndIncl) }
	ea, eb := end(a), end(b)
	if ea == "" || eb == "" {
		return ea == "" && eb != ""
	}
	c, ok := compareBound(ea, eb)
	return ok && c > 0
}

// orList joins names for a sentence: "A", "A or B", "A, B or C".
func orList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// speakIndex is a device's rows by the names an entry's data can reach them with (speakRows).
type speakIndex struct {
	byKey map[string][]int // normalised vendor and product of a row's CPE and of each of its exact names (identity, AI's included)
	byPkg map[string][]int // distribution|source package of a row its distribution's data can judge (swInfo.pkgDistro)
	// byProduct: the rows of a catalogue product (productid.ResolveStored), by its key: a vendor's own rows and release-line data name it;
	// byName: those a by-name statement's product names (namedBy), read when an entry first names it; own: the rows by their product
	// name, lower case (a description's statement holds it)
	byProduct, byName, own map[string][]int
	// further: the rows by the index keys of their further names (productid.Names.Keys)
	further map[string][]int
	// always: the rows any entry may reach (a prefix name, a CPE whose vendor or product is a pattern); win: the Windows release
	// rows (an entry naming Windows or a component its monthly update services reaches them); java: the rows read in Java's version
	// scheme (NVD's rows of Oracle's Java SE reach every one)
	always, win, java []int
	products          []*productid.Product // each row's catalogue product, nil for none
}

// named are the rows a by-name statement's product ("hp|integrated lights-out 4") names.
func (x *speakIndex) named(product string, sws []Software) []int {
	rows, ok := x.byName[product]
	if !ok {
		for i, p := range x.products {
			if p != nil && namedBy(product, *p, sws[i]) {
				rows = append(rows, i)
			}
		}
		x.byName[product] = rows
	}
	return rows
}

func (d *devMatch) speakIndex() *speakIndex {
	if d.speak != nil {
		return d.speak
	}
	x := &speakIndex{byKey: map[string][]int{}, byPkg: map[string][]int{}, byProduct: map[string][]int{}, byName: map[string][]int{},
		own: map[string][]int{}, further: map[string][]int{}, products: make([]*productid.Product, len(d.infos))}
	add := func(k string, i int) {
		if l := x.byKey[k]; len(l) == 0 || l[len(l)-1] != i {
			x.byKey[k] = append(l, i)
		}
	}
	for i, in := range d.infos {
		s := d.sws[i]
		if p, ok := productid.ResolveStored(s.Vendor, s.Product, s.Display, s.CPE); ok {
			x.products[i] = &p
			x.byProduct[p.Key] = append(x.byProduct[p.Key], i)
			if p.Scheme == versionscheme.Java.Name {
				x.java = append(x.java, i)
			}
		}
		if own := strings.ToLower(strings.TrimSpace(s.Product)); own != "" {
			x.own[own] = append(x.own[own], i)
		}
		always := false
		if in.hasCPE {
			if v, p, ok := in.cpe.normNames(); ok {
				add(v+"\x00"+p, i)
			} else {
				always = true
			}
		}
		for _, id := range in.ids { // of a row with an AI product, its own names among them (ownRow reads the row by those alone)
			if id.prefix || id.fw != nil { // a device's own firmware is named by its model's grammar, not by one key
				always = true
				continue
			}
			add(id.vendor+"\x00"+id.product, i) // a loose name under its maker key and stem: speakRows looks a row up that way too
		}
		if in.further != nil {
			for _, k := range in.further.Keys() {
				x.further[k] = append(x.further[k], i)
			}
		}
		if always {
			x.always = append(x.always, i)
		}
		if _, ok := winDevice(in); ok || in.winOnly != 0 {
			x.win = append(x.win, i)
		}
		if dd := in.pkgDistro; dd != nil && in.pkgSrc != "" {
			for _, n := range in.pkgNames() {
				k := dd.id + "|" + dd.source(n)
				x.byPkg[k] = append(x.byPkg[k], i)
			}
			for _, k := range streamKeys(in) { // a build of Ubuntu Pro's streams: their rows reach it by their keys
				x.byPkg[dd.id+"|"+k] = append(x.byPkg[dd.id+"|"+k], i)
			}
		}
	}
	d.speak = x
	d.speakAt = make([]uint32, len(d.infos))
	return x
}

// speakRows marks in speakAt (the mark speakGen) the rows whose pair with v can say anything when CISA's key does not reach them: a
// row whose CPE or name an entry row's CPE names (appliesTo needs the same vendor and product) or a range its product's own CNA states
// unaffected names (Vuln.StatedUnaffected), a Windows release row when an entry
// row names Windows or a component its update services (winNamesWindows), a row whose distribution and source package v's
// distribution data names in any release (distroVerdict also reads other releases: distroReleasedAfterFix), and every row with a
// prefix name or a pattern CPE. What reaches a row by other names than the entry's rows marks the rows it reads: a vendor's own rows
// (vendorRowsOf) and release-line data (lineJudge) those of the catalogue product they name, a by-name statement those its product
// names (namedBy), a description's statement those whose product name it holds (describedJudge), and Oracle's Java SE every Java row
// (vendorRowsOf reads its trains for them). It answers true, every row, only for an entry CPE whose vendor or product is not a literal.
// Every other row can produce nothing: matchOne, uncheckedRow, askRow and the distribution's "no fix yet" all need one of these (the
// package's tests read every skipped pair the full way too: main_test.go).
func (d *devMatch) speakRows(v Vuln) bool {
	x := d.speakIndex()
	d.speakGen++
	gen := d.speakGen
	mark := func(rows []int) {
		for _, i := range rows {
			d.speakAt[i] = gen
		}
	}
	loose := func(l *productid.ListedName) {
		mark(x.byKey[l.Maker+"\x00"+l.Stem]) // a line's loose name (identity.fold)
		if len(x.further) == 0 {
			return
		}
		for _, k := range l.Keys() {
			for _, i := range x.further[k] {
				if d.speakAt[i] != gen && d.infos[i].further.reaches(l) {
					d.speakAt[i] = gen
				}
			}
		}
	}
	mark(x.always)
	for _, r := range v.Schemed {
		mark(x.byProduct[r.Product])
	}
	for _, r := range v.Lines {
		mark(x.byProduct[r.Product])
	}
	for _, c := range v.LineCovers {
		mark(x.byProduct[c.Product])
		if c.ByName {
			mark(x.named(c.Product, d.sws))
		}
	}
	if len(v.Described) > 0 {
		for own, rows := range x.own {
			if slices.ContainsFunc(v.Described, func(s Described) bool { return strings.Contains(s.lower, own) }) {
				mark(rows)
			}
		}
	}
	if oracleNamed(v) {
		mark(x.java)
	}
	winNamed := len(x.win) == 0
	for _, af := range v.Affected {
		c, err := af.cpe()
		if err != nil {
			continue // never read: nvdNames and rowEntries skip it too
		}
		cv, cp, ok := c.normNames()
		if !ok {
			return true
		}
		mark(x.byKey[cv+"\x00"+cp])
		if wk := productid.WithoutKind(cp); wk != cp { // the row's product without its kind word
			mark(x.byKey[cv+"\x00"+wk])
		}
		loose(c.listName())
		if !winNamed && winNamesWindows(c) {
			winNamed = true
			mark(x.win)
		}
	}
	for _, af := range v.StatedUnaffected { // the ranges the product's own CNA states unaffected name it too (statedUnaffected)
		c, err := af.cpe()
		if err != nil {
			continue
		}
		cv, cp, ok := c.normNames()
		if !ok {
			return true
		}
		mark(x.byKey[cv+"\x00"+cp])
		if wk := productid.WithoutKind(cp); wk != cp {
			mark(x.byKey[cv+"\x00"+wk])
		}
		loose(c.listName())
	}
	for _, f := range v.Distro {
		mark(x.byPkg[f.Distro+"|"+f.Package])
	}
	if v.Read != nil { // the rows a reading names (withRead takes them for an entry on no list)
		for _, af := range v.Read.Affected {
			c, err := af.cpe()
			if err != nil {
				continue
			}
			cv, cp, ok := c.normNames()
			if !ok {
				return true
			}
			mark(x.byKey[cv+"\x00"+cp])
			if wk := productid.WithoutKind(cp); wk != cp {
				mark(x.byKey[cv+"\x00"+wk])
			}
			loose(c.listName())
		}
	}
	return false
}

// withRead is rows (the rows an entry's NVD list may name) with every row speakRows marked, in row order: every row when all is true.
func (d *devMatch) withRead(rows []int, all bool) []int {
	var out []int
	for i := range d.sws {
		if all || d.speakAt[i] == d.speakGen || slices.Contains(rows, i) {
			out = append(out, i)
		}
	}
	return out
}

// personsModelNote is the sentence that names the person whose model the device's notes read ("" when none): a model nobody states in
// the device's own answers is not proof, and the finding's reader must be able to tell whose word it is.
func personsModelNote(a Asset) string {
	if a.ModelCorrection == "" {
		return ""
	}
	return " " + clipBytes(clean(a.ModelCorrection), 300) + "."
}
