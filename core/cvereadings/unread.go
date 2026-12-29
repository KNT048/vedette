package cvereadings

import "encoding/json"

// Record is one line of the list the feed run's pack build hands to its readings step (JSON lines, never published): a CVE record the
// box's reader finds no version in a device can be compared with, as the record writes it. A record NVD's analysts gave versions to is
// listed too, with their answer (NVD): it is never read by the model in a run, and it tells how good the readings made before are.
type Record struct {
	CVE       string `json:"cve"`
	Assigner  string `json:"by"`                  // the CNA's short name
	Published string `json:"published"`           // YYYY-MM-DD
	Exploited bool   `json:"exploited,omitempty"` // on CISA's list of exploited vulnerabilities
	Reason    string `json:"reason"`              // why the reader finds no version (the Reason constants)
	Title     string `json:"title,omitempty"`
	Text      string `json:"text"` // the English description
	// Affected is the record's own entries as it writes them, the CNA's and every publisher's beside it.
	Affected []Stated `json:"affected,omitempty"`
	// References are the https addresses the CNA gives, its advisories first, at most MaxReferences of MaxPage bytes each: a record
	// that names a page in place of its versions is read there.
	References []Reference `json:"references,omitempty"`
	NVD        []NVDRow    `json:"nvd,omitempty"`
}

// MaxReferences bounds the addresses of one record.
const MaxReferences = 20

// Reference is one address a record gives; Advisory: its CNA tagged it as the vendor's advisory.
type Reference struct {
	URL      string `json:"url"`
	Advisory bool   `json:"advisory,omitempty"`
}

// The reasons a record's versions cannot be read.
const (
	ReasonNoProduct = "no_product" // no entry names a product
	ReasonNoVersion = "no_version" // products, and no word on a version
	ReasonWords     = "words"      // something stands in a version's place that does not read as one
	ReasonLeftOut   = "left_out"   // an affected version that reads, of a product or in a form the reader leaves out
)

// Stated is one affected entry as a record writes it.
type Stated struct {
	Vendor     string          `json:"vendor,omitempty"`
	Product    string          `json:"product,omitempty"`
	Package    string          `json:"packageName,omitempty"`
	Collection string          `json:"collectionURL,omitempty"`
	Default    string          `json:"defaultStatus,omitempty"`
	CPEs       []string        `json:"cpes,omitempty"`
	Platforms  []string        `json:"platforms,omitempty"`
	Versions   []StatedVersion `json:"versions,omitempty"`
}

// StatedVersion is one version of an entry as a record writes it.
type StatedVersion struct {
	Version         string `json:"version,omitempty"`
	LessThan        string `json:"lessThan,omitempty"`
	LessThanOrEqual string `json:"lessThanOrEqual,omitempty"`
	Status          string `json:"status,omitempty"`
}

// NVDRow is one vulnerable entry of NVD's analysis: a release (Version) or a range.
type NVDRow struct {
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version,omitempty"`
	StartIncl string `json:"startIncluding,omitempty"`
	StartExcl string `json:"startExcluding,omitempty"`
	EndIncl   string `json:"endIncluding,omitempty"`
	EndExcl   string `json:"endExcluding,omitempty"`
}

// ParseRecord reads one line of the list.
func ParseRecord(line []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(line, &r); err != nil {
		return Record{}, invalid("%v", err)
	}
	if !CVERE.MatchString(r.CVE) || !validDay(r.Published) || r.Reason == "" {
		return Record{}, invalid("record %q", clip(r.CVE))
	}
	return r, nil
}
