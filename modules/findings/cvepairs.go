package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/knt048/vedette/core/store"
)

// What the findings decided for one CVE on each of some devices: the CVE page's "Do you have it?" (feeds KF-CVEPAGE) reads it before it
// offers "Maybe" for a device a vendor or product name alone ties to the CVE, so the page never says "maybe" of a device whose own lines
// the match read and that the device page shows as checked. Read from what the match wrote (findings, questions, the device's check),
// nothing stored.
const (
	CVEWordFinding  = "finding"  // an open finding of the CVE, or one a person handled as still affected (mitigated, risk accepted)
	CVEWordQuestion = "question" // an unanswered question about the CVE on the device (the version a line waits for included)
	// CVEWordClear: the device's last match read a line with a version (fnd_device_check readable, not failed since), no line waits for
	// its version, and the device has neither: its lines decided the CVE (outside every range, another product) or a person answered
	CVEWordClear = "clear"
)

// CVEWords is the findings' word on cve for each of ids; a device with none (never matched, nothing readable, a line waiting for its
// version, a last match that failed) is absent.
func CVEWords(ctx context.Context, db *store.DB, cve string, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 || !ValidCVE(cve) {
		return out, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	q := db.Reader()
	in := ` IN (SELECT value FROM json_each(?2))`
	fs, err := queryFindings(ctx, q, `cve = ?1 AND asset_id`+in, cve, string(list))
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		if f.State == StateOpen || f.Resolution == ResolutionMitigated || f.Resolution == ResolutionAccepted {
			out[f.AssetID] = CVEWordFinding
		}
	}
	waits := map[string]bool{}
	for _, id := range ids {
		qs, err := questionsOf(ctx, q, id)
		if err != nil {
			return nil, err
		}
		for _, x := range qs {
			if x.Answer != "" {
				continue
			}
			if out[id] == "" && (x.CVE == cve || x.CVE == "" && slices.Contains(x.Detail.CVEList, cve)) {
				out[id] = CVEWordQuestion
			}
			waits[id] = waits[id] || versionWaitingQuestion(x)
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT device_id FROM fnd_device_check WHERE readable = 1 AND (failed_at IS NULL OR failed_at <= checked_at)
		AND device_id`+in, nil, string(list))
	if err != nil {
		return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading when devices were checked: %w", err)
		}
		if out[id] == "" && !waits[id] {
			out[id] = CVEWordClear
		}
	}
	return out, rows.Err()
}
