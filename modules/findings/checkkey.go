package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"regexp"
	"slices"

	"github.com/knt048/vedette/core/versionscheme"
)

// checkKeyRE is the shape of a stored check key: 64 lower-case hex digits.
var checkKeyRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// checkable says a question is one a check of the CVE's advisories can decide: about one CVE, on a line with a version, where the
// versions the CVE lists are what is unknown (no_range_data, older_line, a not_comparable one that no build attribute decides, or one
// whose edition is known and whose release line the rows do not list: AttrUnlistedLine), and NVD has answered for the CVE (while it
// has not, its data may still come and decide it for free).
func checkable(q Question) bool {
	if q.CVE == "" || q.SoftwareID == "" || q.Detail.Version == "" || q.Detail.NVDPending {
		return false
	}
	if u := q.Detail.Undecided; u != nil && (u.Reason == UndecidedNetworkVersion || u.Reason == UndecidedPackage || u.Reason == UndecidedEveryVersion ||
		u.Reason == UndecidedWindowsPatch || slices.Contains(distroSilentReasons, u.Reason)) {
		// the version the device or a person states decides it (a Windows build's update revision too: the advisory states fixed builds,
		// which a build without its revision is never compared with), or the distribution's word, or (every version listed) whether the
		// product runs there: not the vendor's advisory
		return false
	}
	switch q.Kind {
	case QuestionNoRangeData, QuestionOlderLine:
		return true
	case QuestionNotComparable:
		return q.Detail.Attribute == "" || q.Detail.Attribute == AttrUnlistedLine
	}
	return false
}

// keyQuestions sets the check identity of each checkable question of device a (Question.CheckKey, Detail.Check): the CVE, the line's
// product, its release line, the exact version and the CVE record's stamp (Vuln.Stamp). A new version or a changed record gives a new
// key, so a check made before no longer applies. byCVE is the entries the write compares; whole, the device's whole list
// (Asset.winList), gives the stamp of a question about a CVE of the pass's other write: a pass writes the device in two parts, each
// storing the questions of the whole match, and a question keyed with no stamp would name no record, so the research's reading (keyed
// by the record it read) would never match it and the line would be due on every pass.
func keyQuestions(qs []Question, lines map[string]line, byCVE map[string]Vuln, whole []Vuln) {
	byCVE = withQuestionEntries(qs, byCVE, whole)
	for i := range qs {
		q := &qs[i]
		l, ok := lines[q.SoftwareID]
		if !ok || !checkable(*q) {
			continue
		}
		product := productKey(l.sw)
		if product == "" {
			continue
		}
		build := statedBuild(l.sw) // ESXi 8.0 Update 1 and Update 3 are both version 8.0: the build tells them apart
		id := CheckID{Product: product, Line: releaseLine(product, q.Detail.Version, build), Version: q.Detail.Version, Build: build,
			Evidence: hashHex("v1\x1f" + CheckID{Version: q.Detail.Version, Build: build}.Release() + "\x1f" + byCVE[q.CVE].Stamp),
			Record:   recordHash(byCVE[q.CVE].Stamp)}
		q.Detail.Check, q.CheckKey = &id, checkKey(q.CVE, id)
	}
}

// withQuestionEntries is byCVE with, for each question's CVE it lacks, the first entry of whole of that CVE (as the matcher reads it);
// byCVE itself when it lacks none.
func withQuestionEntries(qs []Question, byCVE map[string]Vuln, whole []Vuln) map[string]Vuln {
	var missing map[string]bool
	for _, q := range qs {
		if _, ok := byCVE[q.CVE]; !ok && q.CVE != "" {
			if missing == nil {
				missing = map[string]bool{}
			}
			missing[q.CVE] = true
		}
	}
	if len(missing) == 0 {
		return byCVE
	}
	out := maps.Clone(byCVE)
	for _, v := range whole {
		if missing[v.CVE] {
			out[v.CVE] = v
			delete(missing, v.CVE)
		}
	}
	return out
}

// checkKey is the identity of one check: sha256 hex of the CVE and its CheckID.
func checkKey(cve string, id CheckID) string {
	return hashHex("pc1\x1f" + cve + "\x1f" + id.Product + "\x1f" + id.Line + "\x1f" + id.Evidence)
}

// releaseLine is the release line of version as the product's scheme names it ("15.1" of Junos "15.1R7.9"), else the version itself.
func releaseLine(product, version, build string) string {
	if sc := productScheme(product); sc != nil {
		if v, ok := sc.Installed(version, build); ok {
			return versionscheme.LineStart(v).Label
		}
	}
	return version
}

// Release is the version with the build the device states, as a person and the AI read it ("8.0 (build 24022510)").
func (id CheckID) Release() string {
	if id.Build == "" {
		return id.Version
	}
	return id.Version + " (build " + id.Build + ")"
}

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
