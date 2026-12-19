package findings

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/store"
)

// What the findings decided for one CVE on each of some devices: the CVE page's "Do you have it?" (feeds KF-CVEPAGE) reads it before it
// offers "Maybe" for a device a vendor or product name alone ties to the CVE, so the page never says "maybe" of a device the match
// decided for this CVE, and never "not affected" of one it did not. Read from what the match wrote (findings, questions) and, for
// "clear", from the matcher run now on the device for this CVE alone (DecidesClear), nothing stored.
const (
	CVEWordFinding  = "finding"  // an open finding of the CVE, or one a person handled as still affected (mitigated, risk accepted)
	CVEWordQuestion = "question" // an unanswered question about the CVE on the device (the version a line waits for included)
	// CVEWordClear: the device has neither, no line of it waits for its version, and the matcher decides this CVE on a line of it with
	// a version, leaving nothing open (DecidesClear): its own lines decided the CVE
	CVEWordClear = "clear"
)

// CVEWordDecideMax is how many devices one read of CVEWords runs the matcher on (decides), in the order of ids: a page view's work stays
// bounded when a vendor's "Multiple Products" entry ties every device it made to the CVE; the rest have no word and stay a maybe.
const CVEWordDecideMax = 50

// CVEWords is the findings' word on cve for each of ids; a device with none (a line waiting for its version, no line with a version
// that decides this CVE, or past CVEWordDecideMax) is absent. decides is DecidesClear of the device as the match reads it, for the
// CVE's entry as the match reads it (cmd reads both); nil decides nothing.
func CVEWords(ctx context.Context, db *store.DB, cve string, ids []string, decides func(ctx context.Context, id string) (bool, error)) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 || !ValidCVE(cve) {
		return out, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	q := db.Reader()
	fs, err := queryFindings(ctx, q, `cve = ?1 AND asset_id IN (SELECT value FROM json_each(?2))`, cve, string(list))
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		if f.State == StateOpen || f.Resolution == ResolutionMitigated || f.Resolution == ResolutionAccepted {
			out[f.AssetID] = CVEWordFinding
		}
	}
	decided := 0
	for _, id := range ids {
		qs, err := questionsOf(ctx, q, id)
		if err != nil {
			return nil, err
		}
		waits := false
		for _, x := range qs {
			if x.Answer != "" {
				continue
			}
			if out[id] == "" && (x.CVE == cve || x.CVE == "" && slices.Contains(x.Detail.CVEList, cve)) {
				out[id] = CVEWordQuestion
			}
			waits = waits || versionWaitingQuestion(x)
		}
		if out[id] != "" || waits || decides == nil || decided >= CVEWordDecideMax {
			continue
		}
		decided++
		ok, err := decides(ctx, id)
		if err != nil {
			return nil, err
		}
		if ok {
			out[id] = CVEWordClear
		}
	}
	return out, nil
}

// DecidesClear says the matcher, run now on device a for entry v alone, compared a line of it that has a version with the ranges the
// entry states for that line's product and proved it outside every one (outNotAffected), or a person answered that the line runs on
// another system than the rows name (outSaid), and leaves nothing open: no finding, no question, no version to add, no product-name
// match. A line the entry only reaches by its vendor (a "Multiple Products" entry and a
// product its rows do not name: FortiClient beside rows of FortiOS) proves nothing, nor does a maker's name alone or a CVE the catalogue
// does not have; and no device is clear for an entry whose evidence aged (evidenceAged: the match no longer opens it, which says nothing
// of the version). A device with no line that has a version is answered before the matcher runs.
func DecidesClear(a Asset, v Vuln, now time.Time) bool {
	if !ValidCVE(v.CVE) || evidenceAged(v, now) {
		return false
	}
	if !slices.ContainsFunc(deviceSoftware(a.atNow(now)), func(s Software) bool { return strings.TrimSpace(s.Version) != "" }) {
		return false // a proof needs a row with a version
	}
	d := newDevMatch(a, []Vuln{v}, now)
	r := d.result(nil, nil)
	if len(r.New) != 0 || len(r.Existing) != 0 || len(r.NeedVersion) != 0 || len(r.Unchecked) != 0 || len(r.Unlisted) != 0 ||
		len(r.NameOnly) != 0 || len(r.Asked) != 0 || len(r.NotComparable) != 0 {
		return false
	}
	return slices.ContainsFunc(d.read(0).outs, func(o rowOut) bool {
		// a proof of the version, or a person's answer that the line runs on another system than the rows name (outSaid)
		return (o.out == outNotAffected || o.out == outSaid) && strings.TrimSpace(d.sws[o.row].Version) != ""
	})
}
