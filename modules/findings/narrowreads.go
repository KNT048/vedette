package findings

import (
	"context"
	"encoding/json"
	"fmt"
)

// Ref is a finding as the readers that only need to know which finding it is, on which device, for which CVE and in what state read
// it: no history, no CVSS score.
type Ref struct {
	ID, AssetID, CVE string
	Status           Status
	Basis            Basis
}

func refOf(f Finding) Ref {
	return Ref{ID: f.ID, AssetID: f.AssetID, CVE: f.CVE, Status: LegacyStatus(f), Basis: record(f, nil, "").Basis}
}

// OpenFindingsOfCVE returns the open findings (suspected or confirmed) of one CVE on every device, newest first. It reads the
// CVE's index entries, never the history of findings that are closed.
func (s *Service) OpenFindingsOfCVE(ctx context.Context, cve string) ([]Ref, error) {
	fs, err := queryFindings(ctx, s.cfg.DB.Reader(), `cve = ? AND state = 'open'`, cve)
	if err != nil {
		return nil, err
	}
	out := make([]Ref, len(fs))
	for i, f := range fs {
		out[i] = refOf(f)
	}
	return out, nil
}

// AwaitsMatch says a finding of the CVE may still open by itself on a device it concerns: a device's question about it waits for the first
// record of the CVE (scanDecides), or a new device waits for the older CVEs of its software before its first match (olderwait.go). Asked
// before OpenFindingsOfCVE, a false answer means that read holds what they came to.
func (s *Service) AwaitsMatch(ctx context.Context, cve string) (bool, error) {
	if s.olderWait.any() {
		return true, nil
	}
	var waits bool
	if err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM fnd_question WHERE cve = ? AND json_extract(detail, '$.nvd_pending') = 1)`,
		cve).Scan(&waits); err != nil {
		return false, fmt.Errorf("findings: reading the questions of %s: %w", cve, err)
	}
	return waits, nil
}

// FindingIDsOfCVE returns the ids of the findings of one CVE in every state.
func (s *Service) FindingIDsOfCVE(ctx context.Context, cve string) ([]string, error) {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT id FROM fnd_finding WHERE cve = ?`, cve)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the findings of %s: %w", cve, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("findings: reading the findings of %s: %w", cve, err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CheckRow is one CVE of one device that a safe check could still act on: its finding is open or mitigated, and Suspected says
// whether it is not confirmed yet. When a device holds the CVE on several lines, the newest finding decides.
type CheckRow struct {
	AssetID, CVE string
	Suspected    bool
}

// CheckCounts returns what the scan target list counts: the number of open findings per device (one GROUP BY), and one row per
// (device, CVE) among the findings that are open or mitigated, so the reader never sees a finding that is closed or its history.
func (s *Service) CheckCounts(ctx context.Context) (rows []CheckRow, open map[string]int, err error) {
	q := s.cfg.DB.Reader()
	open = map[string]int{}
	counts, err := q.QueryContext(ctx, `SELECT asset_id, count(*) FROM fnd_finding WHERE state = 'open' GROUP BY asset_id`)
	if err != nil {
		return nil, nil, fmt.Errorf("findings: counting open findings: %w", err)
	}
	defer func() { _ = counts.Close() }()
	for counts.Next() {
		var id string
		var n int
		if err := counts.Scan(&id, &n); err != nil {
			return nil, nil, fmt.Errorf("findings: counting open findings: %w", err)
		}
		open[id] = n
	}
	if err := counts.Err(); err != nil {
		return nil, nil, fmt.Errorf("findings: counting open findings: %w", err)
	}
	live, err := q.QueryContext(ctx, `SELECT asset_id, cve, state = 'open' AND ifnull(verified, '') IN ('', ?) FROM fnd_finding
		WHERE state = 'open' OR (state = 'handled' AND resolution = ?) ORDER BY first_seen DESC, rowid ASC`, string(VerifiedNo), string(ResolutionMitigated))
	if err != nil {
		return nil, nil, fmt.Errorf("findings: reading the findings a check can act on: %w", err)
	}
	defer func() { _ = live.Close() }()
	seen := map[[2]string]bool{}
	for live.Next() {
		var r CheckRow
		if err := live.Scan(&r.AssetID, &r.CVE, &r.Suspected); err != nil {
			return nil, nil, fmt.Errorf("findings: reading the findings a check can act on: %w", err)
		}
		k := [2]string{r.AssetID, r.CVE}
		if seen[k] {
			continue
		}
		seen[k] = true
		rows = append(rows, r)
	}
	return rows, open, live.Err()
}

// OpenCVEs says which CVEs have an open finding (suspected or confirmed) on each of these devices, in one read and without
// building a finding: for a caller that only asks whether a device is affected (the severity of intrusion alerts).
func (s *Service) OpenCVEs(ctx context.Context, assetIDs []string) (map[string][]string, error) {
	ids, err := json.Marshal(nonNilStrings(assetIDs))
	if err != nil {
		return nil, err
	}
	r, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id, cve FROM fnd_finding WHERE state = ? AND asset_id IN (SELECT value FROM json_each(?))`,
		string(StateOpen), string(ids))
	if err != nil {
		return nil, fmt.Errorf("findings: reading the open CVEs of devices: %w", err)
	}
	defer func() { _ = r.Close() }()
	out := map[string][]string{}
	for r.Next() {
		var asset, cve string
		if err := r.Scan(&asset, &cve); err != nil {
			return nil, fmt.Errorf("findings: reading the open CVEs of devices: %w", err)
		}
		out[asset] = append(out[asset], cve)
	}
	return out, r.Err()
}
