package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The NVD CVE API 2.0 decoder. One decoder reads every NVD answer the box asks for (the exploited-list selector ?hasKev of nvd-kev,
// the date windows and the whole-set walk of nvd-recent, one CVE by id) and writes one catalogue (writeNVDRecords). Nothing of the
// customer is in a request: only a page index, a date window, or the id of a CVE a public list names.
const (
	// NVDPageSize keeps one hasKev answer under MaxBodyBytes: the largest 100 consecutive KEV records measured 1.9 MB on 2026-11-13
	// (one record alone is 1 MB), against 3.1 MB for 200.
	NVDPageSize = 100
	// nvdMaxPages bounds one pull of nvd-kev (1,779 KEV CVEs were 18 pages on 2026-11-13).
	nvdMaxPages = 60
	// nvdIncrementalDays: NVD accepts at most 120 days between lastModStartDate and lastModEndDate; a box whose last good pull of
	// nvd-kev is older starts over with a full pull.
	nvdIncrementalDays = 100
	// nvdMaxRowsPerCVE and the field limits make the parser fail closed on a hostile answer.
	nvdMaxRowsPerCVE = 20_000
	nvdMaxCPE        = 500
	nvdMaxVersion    = 100
	// nvdMaxStatus caps NVD's vulnStatus ("Awaiting Analysis", "Deferred", ...).
	nvdMaxStatus = 40
	// nvdMaxDescription caps the description kept (runes): the catalogue keeps a summary, not a document.
	nvdMaxDescription = 4000
	// nvdMaxPlatforms caps the operating systems kept for one configuration's condition.
	nvdMaxPlatforms = 20
	// nvdMaxHardware caps the hardware kept for one configuration's condition (91 for CVE-2023-36851, the most seen on Juniper's):
	// more is kept as HardwareMany, which may be any device.
	nvdMaxHardware = 128
	// nvdMaxAnswer caps one answer the parser reads (the largest page the box asks for is RecentPageSize records).
	nvdMaxAnswer = 32_000_000
)

// nvdPause is the wait between two requests: without an API key NVD allows 5 requests in a rolling 30 s window and asks clients to
// sleep 6 s between requests (https://nvd.nist.gov/developers/start-here). A var for the tests.
var nvdPause = 6 * time.Second

// AffectedRow is one vulnerable CPE match entry of a CVE: the CPE 2.3 criteria and its version range (empty bounds are absent).
type AffectedRow struct {
	CPE                                    string
	StartIncl, StartExcl, EndIncl, EndExcl string
	// AffectedOnly and VendorList say how far a CVE record row read for matching speaks (Range.AffectedOnly, Range.VendorList); both
	// false for NVD's rows.
	AffectedOnly, VendorList bool
	// ADPRow: a row of another publisher's ADP container, read beside NVD's rows for a product only it names (adpBeside); only ever
	// AffectedOnly.
	ADPRow bool
	// VendorBranch: a range the vendor states for one release line in its own notation (Range.OpensOnly): it only ever says "affected",
	// and only of a version written as plain numbers.
	VendorBranch bool
	// Lost: a CVE record row of a product an entry of which the reader could not keep (Range.Lost): it only ever says "affected".
	Lost bool
	// VendorCNA: the CVE record's assigner is the row's vendor (Range.VendorCNA); false while the assigner is not known.
	VendorCNA bool
	// DefaultUnaffected: a CVE record row of an entry whose defaultStatus is "unaffected" as the row is read (Range.DefaultStatus after
	// trustRow: a third party's is unknown), not lost; false for NVD's rows.
	DefaultUnaffected bool
	// LineFix is the release a CVE record states fixed above the row's end, for the release line the row ends on (Range.LineFix); ""
	// for NVD's rows.
	LineFix string
	// Platforms are the operating systems ("microsoft:windows") of NVD's "running on" condition of the row's configuration, as stored
	// (NVDRecord.Platforms, PlatformsMore last when the condition holds more); nil for none and for the CVE record's rows. Read by the
	// matcher only: never compared (sameSpan). PlatformsRead says the row was read by a reader that keeps the whole condition
	// (Range.PlatformsRead): false for a row written before and for the CVE record's rows.
	Platforms     []string
	PlatformsRead bool
	// Hardware is the hardware ("juniper:srx300") of NVD's "running on" condition of the row's configuration (NVDRecord.Hardware),
	// HardwareMany ("*") for more than the reader keeps; empty for none. HardwareRead says the row was read by a reader that keeps it:
	// false for a row written before (NVD may name hardware it does not show) and for the CVE record's rows. Read by the matcher only.
	Hardware     []string
	HardwareRead bool
}

// HardwareMany stands for more hardware than the reader keeps for one configuration (nvdMaxHardware): any device may be one of it.
const HardwareMany = "*"

// PlatformsMore ends a row's Platforms when NVD's "running on" condition holds more than the operating systems listed
// (NVDRecord.Platforms): the product may then run in an environment the list does not name.
const PlatformsMore = "*"

// sameSpan says two rows name the same CPE and bounds and are read alike (every field but Platforms).
func (r AffectedRow) sameSpan(o AffectedRow) bool {
	return r.CPE == o.CPE && r.StartIncl == o.StartIncl && r.StartExcl == o.StartExcl && r.EndIncl == o.EndIncl && r.EndExcl == o.EndExcl &&
		r.AffectedOnly == o.AffectedOnly && r.VendorList == o.VendorList && r.VendorBranch == o.VendorBranch && r.Lost == o.Lost && r.LineFix == o.LineFix
}

// NVDRecord is one CVE as NVD's record gives it, as the catalogue keeps it.
type NVDRecord struct {
	CVE                     string
	Published, LastModified time.Time
	Status                  string // NVD's vulnStatus ("Analyzed", "Deferred", "Rejected" …)
	Description             string // NVD's English description, capped
	Metrics                 []Metric
	Affected                []AffectedRow // the vulnerable entries of nodes that are not negated
	// Platforms is, per entry of Affected, the operating systems ("microsoft:windows", vendor and product of the CPE) of NVD's "running
	// on" condition of its configuration (an AND of the vulnerable entries with non-vulnerable operating-system entries); nil for an
	// entry without one. PlatformsMore ends the list when the condition holds more than those systems and hardware: an application
	// ("running with" Chrome), a negated node, a name that does not read, or more systems than nvdMaxPlatforms.
	Platforms [][]string
	// Hardware is, per entry of Affected, the hardware ("juniper:srx300") of that condition (non-vulnerable hardware entries of an AND
	// configuration: "Junos OS on SRX300"), [HardwareMany] past nvdMaxHardware; empty for an entry without one.
	Hardware [][]string
	// CWE is the weaknesses NVD lists ("CWE-787"), NVD's own and the ones it carries from the CNA and CISA's ADP, in NVD's order,
	// without repeats; NVD's placeholders ("NVD-CWE-Other", "NVD-CWE-noinfo") are not weaknesses and are left out.
	CWE []string
	// Refs is the references NVD lists, with NVD's tags in the words of the CVE record ("Vendor Advisory" is vendor-advisory:
	// nvdTag), source "nvd". NVD tags the references when it analyses a CVE; before that they carry none.
	Refs []RecordRef
}

// RefsNVD is the source of a reference NVD lists (feeds_cve_ref.source); the CVE record's are OriginCNA and OriginADP.
const RefsNVD = "nvd"

// nvdTagWords are NVD's reference tags whose CVE record word is not the tag itself, lower case with dashes.
var nvdTagWords = map[string]string{"us-government-resource": "government-resource", "press/media-coverage": "media-coverage", "tool-signature": "signature"}

// nvdTag is an NVD reference tag in the CVE record's words: "Vendor Advisory" is vendor-advisory, "US Government Resource" is
// government-resource, so one vocabulary names a reference whichever source tagged it.
func nvdTag(t string) string {
	w := strings.ToLower(strings.Join(strings.Fields(t), "-"))
	if r, ok := nvdTagWords[w]; ok {
		return r
	}
	return w
}

// Tagged says whether NVD gave any of the references a tag: NVD has analysed them.
func (r NVDRecord) Tagged() bool {
	return slices.ContainsFunc(r.Refs, func(x RecordRef) bool { return len(x.Tags) > 0 })
}

// CVSS is the picked score of the record (PickCVSS).
func (r NVDRecord) CVSS() (CVSS, bool) { return PickCVSS(r.Metrics) }

// NVDPage is one parsed answer of the NVD CVE API 2.0.
type NVDPage struct {
	Total, Returned int // totalResults, and the records in this answer
	Records         []NVDRecord
	Stats
}

// NVDPageURL builds one request of the exploited-list selector: base?hasKev&resultsPerPage=N&startIndex=I, plus the lastMod window
// for an incremental pull (from and to non-zero).
func NVDPageURL(base string, start int, from, to time.Time) (string, error) {
	if err := nvdBase(base); err != nil {
		return "", err
	}
	u := strings.TrimSpace(base) + "?hasKev&resultsPerPage=" + strconv.Itoa(NVDPageSize) + "&startIndex=" + strconv.Itoa(start)
	if !from.IsZero() && !to.IsZero() {
		u += "&lastModStartDate=" + from.UTC().Format(tsLayout) + "&lastModEndDate=" + to.UTC().Format(tsLayout)
	}
	return u, nil
}

// RecentPageURL builds one request of a date window: base?pubStartDate=…&pubEndDate=… (byPublished, the fill of the window) or
// lastModStartDate=…&lastModEndDate=… (an update), &resultsPerPage=size&startIndex=start.
func RecentPageURL(base string, byPublished bool, from, to time.Time, start, size int) (string, error) {
	if err := nvdBase(base); err != nil {
		return "", err
	}
	a, b := "lastModStartDate", "lastModEndDate"
	if byPublished {
		a, b = "pubStartDate", "pubEndDate"
	}
	return fmt.Sprintf("%s?%s=%s&%s=%s&resultsPerPage=%d&startIndex=%d", strings.TrimSpace(base), a, from.UTC().Format(tsLayout), b, to.UTC().Format(tsLayout), size, start), nil
}

// WalkPageURL builds one request of the walk over the whole NVD set: base?resultsPerPage=size&startIndex=start.
func WalkPageURL(base string, start, size int) (string, error) {
	if err := nvdBase(base); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s?resultsPerPage=%d&startIndex=%d", strings.TrimSpace(base), size, start), nil
}

// CVEIDURL builds the request of one CVE's record: base?cveId=CVE-…. Only for a CVE a public list names (an exploited-list entry or
// a signal), never for one only the customer's devices make interesting.
func CVEIDURL(base, cve string) (string, error) {
	if err := nvdBase(base); err != nil {
		return "", err
	}
	if !cveRE.MatchString(cve) || len(cve) > 32 {
		return "", fail(ErrBadSample, "%s is not a CVE ID.", quoteVal(cve))
	}
	return strings.TrimSpace(base) + "?cveId=" + cve, nil
}

func nvdBase(base string) error {
	if err := CheckURL(base); err != nil {
		return err
	}
	if strings.ContainsAny(base, "?#") {
		return fail(ErrInvalidURL, "The NVD address must not carry a query string.")
	}
	return nil
}

// nvdAnswer is one NVD answer; each record is decoded on its own (nvdRecordJSON), so one record of the wrong shape is rejected alone
// instead of failing the whole page.
type nvdAnswer struct {
	TotalResults    *int              `json:"totalResults"`
	Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
}

// nvdCVEJSON is the CVE object of an NVD record: the API wraps it in {"cve": …}, the copy on GitHub lists it as it is.
type nvdCVEJSON struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        json.RawMessage `json:"metrics"`    // decoded on its own: metricsOf
	Weaknesses     json.RawMessage `json:"weaknesses"` // decoded on its own: weaknessesOf
	References     json.RawMessage `json:"references"` // decoded on its own: referencesOf
	Configurations []struct {
		Operator string `json:"operator"`
		Nodes    []struct {
			Negate   bool `json:"negate"`
			CPEMatch []struct {
				Vulnerable bool   `json:"vulnerable"`
				Criteria   string `json:"criteria"`
				StartIncl  string `json:"versionStartIncluding"`
				StartExcl  string `json:"versionStartExcluding"`
				EndIncl    string `json:"versionEndIncluding"`
				EndExcl    string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdRecordJSON struct {
	CVE nvdCVEJSON `json:"cve"`
}

// nvdTime reads NVD's timestamps ("2026-08-01T03:16:25.307", UTC, sometimes with a Z).
func nvdTime(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(strings.TrimSpace(s), "Z"))
	return t.UTC(), err == nil
}

// metricsOf decodes a record's `metrics` on its own: a malformed value (a string score, a number for a vector, an array) leaves that
// record without a score; the record, its affected versions and its dates are still accepted.
func metricsOf(raw json.RawMessage) []Metric {
	var m cvssMetrics
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return metricsFrom(m)
}

// weaknessesOf decodes a record's `weaknesses` on its own: a malformed value leaves the record without weaknesses, nothing more.
func weaknessesOf(raw json.RawMessage) []string {
	var ws []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &ws) != nil {
		return nil
	}
	var out []string
	for _, w := range ws {
		for _, d := range w.Description {
			if v := strings.TrimSpace(d.Value); cweRE.MatchString(v) && !slices.Contains(out, v) && len(out) < recordMaxCWE {
				out = append(out, v)
			}
		}
	}
	return out
}

// referencesOf decodes a record's `references` on its own, within the caps of a CVE record's (addRef); a malformed value leaves the
// record without references.
func referencesOf(raw json.RawMessage) []RecordRef {
	var rs []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &rs) != nil {
		return nil
	}
	var out []RecordRef
	for _, r := range rs {
		tags := make([]string, 0, len(r.Tags))
		for _, t := range r.Tags {
			tags = append(tags, nvdTag(t))
		}
		out = addRef(out, r.URL, tags, RefsNVD)
	}
	return out
}

// ParseNVD reads one NVD CVE API 2.0 answer. A record with a bad id, dates or status is rejected and counted, as is one with an
// unusable vulnerable entry (a criteria that is not a CPE 2.3 name, a version too long or not printable): fail closed, a CVE that
// lost an entry is dropped whole, so findings never decide on half a configuration. A damaged answer fails the parse.
func ParseNVD(data []byte) (NVDPage, error) {
	if len(data) > nvdMaxAnswer {
		return NVDPage{}, fail(ErrTooLarge, "The NVD answer is larger than %d MB; Vedette would skip it.", nvdMaxAnswer/1_000_000)
	}
	var a nvdAnswer
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&a); err != nil || a.TotalResults == nil || *a.TotalResults < 0 {
		return NVDPage{}, fail(ErrBadSample, "The NVD answer is not the CVE API 2.0 format.")
	}
	out := NVDPage{Total: *a.TotalResults, Returned: len(a.Vulnerabilities), Records: make([]NVDRecord, 0, len(a.Vulnerabilities))}
	tl := newTally()
	for i, raw := range a.Vulnerabilities {
		var v nvdRecordJSON
		if err := json.Unmarshal(raw, &v); err != nil {
			tl.reject(i+1, "the record is not an NVD CVE record")
			continue
		}
		if rec, ok := parseNVDRecord(&v.CVE, i+1, tl); ok {
			out.Records = append(out.Records, rec)
		}
	}
	out.Stats = tl.stats()
	return out, nil
}

// parseNVDRecord reads one CVE object: the one rule for every record, whether it came in an API answer or from the copy on GitHub
// (the mirror reader). A record with a bad id, dates or status, or an unusable vulnerable entry, is rejected and counted in tl (row is
// its place in the answer); ok is false then.
func parseNVDRecord(v *nvdCVEJSON, row int, tl *tally) (rec NVDRecord, ok bool) {
	id := strings.ToUpper(strings.TrimSpace(v.ID))
	pub, okP := nvdTime(v.Published)
	mod, okM := nvdTime(v.LastModified)
	status := strings.TrimSpace(v.VulnStatus)
	switch {
	case !cveRE.MatchString(id) || len(id) > 32:
		tl.reject(row, "id: %s is not a CVE ID", quoteVal(v.ID))
		return NVDRecord{}, false
	case !okP || !okM || mod.IsZero(): // no last modification: nothing would date the ranges (FixBounds), nor keep an older copy out
		tl.reject(row, "%s: the dates are not NVD timestamps", id)
		return NVDRecord{}, false
	case status == "" || len(status) > nvdMaxStatus || !printableASCII(status):
		tl.reject(row, "%s: vulnStatus %s is not usable", id, quoteVal(status))
		return NVDRecord{}, false
	}
	rec = NVDRecord{CVE: id, Published: pub, LastModified: mod, Status: status, Metrics: metricsOf(v.Metrics), Affected: []AffectedRow{},
		CWE: weaknessesOf(v.Weaknesses), Refs: referencesOf(v.References)}
	for _, d := range v.Descriptions {
		if strings.EqualFold(strings.TrimSpace(d.Lang), "en") {
			rec.Description = cleanDescription(d.Value)
			break
		}
	}
	bad := ""
entries:
	for _, c := range v.Configurations {
		var plats []string // the "running on" operating systems of an AND configuration
		hw := []string{}   // and its hardware
		more := false      // the condition holds more than plats and hw name (PlatformsMore)
		if strings.EqualFold(c.Operator, "AND") {
			for _, n := range c.Nodes {
				var nodeOS, nodeHW bool // the node's entries name systems and hardware: "on Windows or on device H" is no list of systems
				for _, m := range n.CPEMatch {
					if n.Negate {
						more = true // "not running on" (or not with): a condition the list of systems cannot state
						continue
					}
					if m.Vulnerable {
						continue
					}
					p, isOS := platformOf(m.Criteria)
					nodeOS = nodeOS || isOS
					nodeHW = nodeHW || hasPrefixFold(m.Criteria, hardwarePrefix)
					switch {
					case isOS && slices.Contains(plats, p):
					case isOS && len(plats) < nvdMaxPlatforms:
						plats = append(plats, p)
					case isOS:
						more = true
					case !hasPrefixFold(m.Criteria, hardwarePrefix): // an application, or a system or name that does not read
						more = true
					}
					switch h, ok := hardwareOf(m.Criteria); {
					case slices.Equal(hw, []string{HardwareMany}):
					case !ok && hasPrefixFold(m.Criteria, hardwarePrefix):
						hw = []string{HardwareMany} // a hardware name that does not read (any vendor, too long, not plain text) may be any device
					case !ok || slices.Contains(hw, h):
					case len(hw) == nvdMaxHardware || strings.HasSuffix(h, ":*") || strings.HasSuffix(h, ":-"): // any hardware of the vendor
						hw = []string{HardwareMany}
					default:
						hw = append(hw, h)
					}
				}
				more = more || nodeOS && nodeHW
			}
		}
		if more {
			plats = append(plats, PlatformsMore)
		}
		for _, n := range c.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				r := AffectedRow{CPE: m.Criteria, StartIncl: m.StartIncl, StartExcl: m.StartExcl, EndIncl: m.EndIncl, EndExcl: m.EndExcl}
				if bad = badAffected(r); bad != "" || len(rec.Affected) >= nvdMaxRowsPerCVE {
					if bad == "" {
						bad = "more than " + strconv.Itoa(nvdMaxRowsPerCVE) + " entries"
					}
					break entries
				}
				rec.Affected = append(rec.Affected, r)
				rec.Platforms = append(rec.Platforms, plats)
				rec.Hardware = append(rec.Hardware, hw)
			}
		}
	}
	if bad != "" {
		tl.reject(row, "%s: %s", id, bad)
		return NVDRecord{}, false
	}
	tl.Accepted++
	return rec, true
}

// cleanDescription is a description as the catalogue keeps it: valid UTF-8, no control characters but line breaks, trimmed, at most
// nvdMaxDescription runes.
func cleanDescription(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > nvdMaxDescription {
		s = string([]rune(s)[:nvdMaxDescription-1]) + "…"
	}
	return s
}

// platformOf is "vendor:product" of an operating-system CPE ("cpe:2.3:o:microsoft:windows:-:…" gives "microsoft:windows"); false for
// another part or a name that is not plain printable text.
func platformOf(cpe string) (string, bool) { return partOf(cpe, "o") }

// hardwareOf is "vendor:product" of a hardware CPE ("cpe:2.3:h:juniper:srx300:-:…" gives "juniper:srx300"); false for another part or
// a name that is not plain printable text.
func hardwareOf(cpe string) (string, bool) { return partOf(cpe, "h") }

// hardwarePrefix starts the CPE name of a piece of hardware.
const hardwarePrefix = "cpe:2.3:h:"

// hasPrefixFold says s starts with prefix, case aside.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// partOf is "vendor:product" of a CPE of part part; false for another part or a name that is not plain printable text.
func partOf(cpe, part string) (string, bool) {
	rest, ok := strings.CutPrefix(cpe, "cpe:2.3:"+part+":")
	if !ok || len(cpe) > nvdMaxCPE {
		return "", false
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" || parts[0] == "*" || !printableASCII(parts[0]+parts[1]) {
		return "", false
	}
	return parts[0] + ":" + parts[1], true
}

func badAffected(r AffectedRow) string {
	if !strings.HasPrefix(r.CPE, "cpe:2.3:") || len(r.CPE) > nvdMaxCPE || !printableASCII(r.CPE) {
		return "criteria is not a CPE 2.3 name"
	}
	for _, v := range []string{r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl} {
		if len(v) > nvdMaxVersion || !printableASCII(v) {
			return fmt.Sprintf("version %s is not usable", quoteVal(v))
		}
	}
	return ""
}

func printableASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// cpeParts is the part, vendor and product of a CPE 2.3 name, lower case ("cpe:2.3:a:apache:http_server:…" gives "a", "apache",
// "http_server"); empty strings for a name that is not one.
func cpeParts(cpe string) (part, vendor, product string) {
	rest, ok := strings.CutPrefix(cpe, "cpe:2.3:")
	if !ok {
		return "", "", ""
	}
	f := strings.SplitN(rest, ":", 4)
	if len(f) < 3 || len(f[0]) != 1 {
		return "", "", ""
	}
	return strings.ToLower(f[0]), strings.ToLower(f[1]), strings.ToLower(f[2])
}
