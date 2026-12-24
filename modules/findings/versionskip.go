package findings

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// ErrNoVersionPrompt answers skipping the prompt of a line that has none.
var ErrNoVersionPrompt = &APIError{"not_applicable", 409, "This line waits for no version and is on no release out of support."}

// versionLine is one line with a prompt: the device and its software line ("" is the device's firmware).
type versionLine struct{ device, software string }

// waitingExploited are the lines with a prompt (a version they wait for, or a program out of support), each with its exploited CVEs: of a
// line that waits for its version the ones its version would decide; of a program out of support every undecided one of the line (they
// keep rows of their own, but a new one brings the prompt back).
func waitingExploited(items []PossibleItem) map[versionLine]map[string]bool {
	out := map[versionLine]map[string]bool{}
	ended := map[versionLine]bool{}
	for _, it := range items {
		if !it.VersionWaiting && it.SupportEnded == nil {
			continue
		}
		k := versionLine{it.Question.AssetID, it.Question.SoftwareID}
		if out[k] == nil {
			out[k] = map[string]bool{}
		}
		ended[k] = ended[k] || it.SupportEnded != nil
	}
	for _, it := range items {
		k := versionLine{it.Question.AssetID, it.Question.SoftwareID}
		if it.Exploited && out[k] != nil && (it.VersionWaiting || ended[k] && it.State != PossibleSettled) {
			out[k][it.CVE] = true
		}
	}
	return out
}

// skippedLines are the lines with a prompt a person skipped, while every exploited CVE of the line was already there at the skip: a new
// one brings the prompt back.
func (s *Service) skippedLines(ctx context.Context, items []PossibleItem) (map[versionLine]bool, error) {
	out := map[versionLine]bool{}
	waiting := waitingExploited(items)
	if len(waiting) == 0 {
		return out, nil
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT device_id, software_id, exploited FROM fnd_version_skip`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the skipped version prompts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k versionLine
		var list string
		var seen []string
		if err := rows.Scan(&k.device, &k.software, &list); err != nil {
			return nil, fmt.Errorf("findings: reading the skipped version prompts: %w", err)
		}
		if err := json.Unmarshal([]byte(list), &seen); err != nil {
			return nil, fmt.Errorf("findings: reading the CVEs of a skipped version prompt: %w", err)
		}
		now, ok := waiting[k]
		if ok && !slices.ContainsFunc(slices.Collect(maps.Keys(now)), func(c string) bool { return !slices.Contains(seen, c) }) {
			out[k] = true
		}
	}
	return out, rows.Err()
}

// withoutDismissed drops what a person said not to ask about: the questions of a skipped version prompt, and the "cannot check"
// and version questions of a device whose marker is hidden (MuteCheck).
func (s *Service) withoutDismissed(ctx context.Context, device string, qs []Question) ([]Question, error) {
	var skips int
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT count(*) FROM fnd_version_skip`).Scan(&skips); err != nil {
		return nil, fmt.Errorf("findings: counting the skipped version prompts: %w", err)
	}
	if skips > 0 {
		items, err := s.possibleItems(ctx, device)
		if err != nil {
			return nil, err
		}
		skipped, err := s.skippedLines(ctx, items)
		if err != nil {
			return nil, err
		}
		qs = slices.DeleteFunc(qs, func(q Question) bool {
			return versionWaitingQuestion(q) && skipped[versionLine{q.AssetID, q.SoftwareID}]
		})
	}
	// a hidden "can't check" device asks nothing: neither "nothing to check" nor the version of a line of it
	marker := func(q Question) bool { return q.Kind == QuestionNothingToCheck || versionWaitingQuestion(q) }
	var devices []string
	for _, q := range qs {
		if marker(q) {
			devices = append(devices, q.AssetID)
		}
	}
	if len(devices) == 0 {
		return qs, nil
	}
	checks, err := s.deviceChecks(ctx, uniqueIDs(devices))
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(qs, func(q Question) bool { return marker(q) && checks[q.AssetID].Muted }), nil
}

// SkipVersion hides (skip) or brings back the prompt of some lines: the version one waits for, or the move of a program out of support.
// Matching is untouched: the lines' CVEs stay undecided. A line with no prompt refuses the whole request.
func (s *Service) SkipVersion(ctx context.Context, actor string, lines []versionLine, skip bool) error {
	if err := ValidUser(actor); err != nil {
		return err
	}
	exploited := make([]string, len(lines)) // the exploited CVEs of each line as they are now: a new one brings the prompt back
	if skip {
		device := lines[0].device
		if slices.ContainsFunc(lines, func(l versionLine) bool { return l.device != device }) {
			device = ""
		}
		items, err := s.possibleItems(ctx, device)
		if err != nil {
			return err
		}
		waiting := waitingExploited(items)
		for i, l := range lines {
			cves, ok := waiting[l]
			if !ok {
				return ErrNoVersionPrompt
			}
			exploited[i] = idList(slices.Sorted(maps.Keys(cves)))
		}
	}
	return s.write(ctx, func(tx *sql.Tx, now time.Time, _ func(string, any)) error {
		for i, l := range lines {
			action := "findings.version_skipped"
			var err error
			if skip {
				_, err = tx.ExecContext(ctx, `INSERT INTO fnd_version_skip (device_id, software_id, exploited, skipped_at) VALUES (?, ?, ?, ?)
					ON CONFLICT (device_id, software_id) DO UPDATE SET exploited = excluded.exploited, skipped_at = excluded.skipped_at`,
					l.device, l.software, exploited[i], store.FormatTS(now))
			} else {
				action = "findings.version_unskipped"
				_, err = tx.ExecContext(ctx, `DELETE FROM fnd_version_skip WHERE device_id = ? AND software_id = ?`, l.device, l.software)
			}
			if err != nil {
				return fmt.Errorf("findings: skipping a prompt: %w", err)
			}
			if err := s.cfg.Audit.Append(ctx, tx, audit.Entry{User: actor, Action: action, Target: l.device, Detail: "the prompt of a software line " + l.software}); err != nil {
				return err
			}
		}
		return nil
	})
}
