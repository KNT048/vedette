package findings

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/knt048/vedette/core/store"
)

// Stored pair states (M-14). The match pass computes, for every (software line, CVE) the catalogue relates on a device, what decided
// it or why it is undecided (pairState, pairStates); the coverage sums them. fnd_verdict keeps each of them, one row per pair: when
// the pass counts a device (upsertSplit, countDone), the device's rows become exactly the pairs it counted, written as a difference
// against the rows it had (nothing is written when nothing changed). A device the pass did not count keeps its rows, as it keeps its
// counts; a device the pass no longer covers (deleted, ignored, merged away) loses them at the end of the pass (pruneVerdicts), and at
// once when the inventory deletes or merges it (lifecycle.go, and the foreign key to inv_asset). The rows are the pass's states as
// they are: nothing derived from them (unproved, the lists) is stored.

// verdictKey is one pair of a device: its stored software line (the empty string for none, storedLine) and the CVE.
type verdictKey struct{ line, cve string }

// verdictsOf is the pairs of state (by lineKey) by verdictKey.
func verdictsOf(state map[string]pairState) map[verdictKey]pairState {
	out := make(map[verdictKey]pairState, len(state))
	for k, st := range state {
		cve, line, _ := strings.Cut(k, "\x1f")
		out[verdictKey{line: line, cve: cve}] = st
	}
	return out
}

// storedVerdicts reads the verdict rows of device assetID.
func storedVerdicts(ctx context.Context, q querier, assetID string) (map[verdictKey]pairState, error) {
	rows, err := q.QueryContext(ctx, `SELECT software_id, cve, decided_by, affected, cause, detail, gate, gate_cause, gate_by, exploited, no_fix, kernel
		FROM fnd_verdict WHERE asset_id = ?`, assetID)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the stored pair states of a device: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[verdictKey]pairState{}
	for rows.Next() {
		var k verdictKey
		var st pairState
		if err := rows.Scan(&k.line, &k.cve, &st.by, &st.affected, &st.cause, &st.detail, &st.gate, &st.gateCause, &st.gateBy, &st.exploited,
			&st.noFix, &st.kernel); err != nil {
			return nil, fmt.Errorf("findings: reading the stored pair states of a device: %w", err)
		}
		out[k] = st
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading the stored pair states of a device: %w", err)
	}
	return out, nil
}

// storeVerdicts makes the verdict rows of device assetID the pairs of state (by lineKey, as the pass counted them): a pair whose row
// is missing or differs is written, a row of a pair no longer related is deleted. The rows are compared before the write, so the
// writer is taken only when something changed, and then only for the changed rows. The caller holds the device's match lock (only
// the pass writes a device's rows, under it).
func (s *Service) storeVerdicts(ctx context.Context, assetID string, state map[string]pairState) error {
	have, err := storedVerdicts(ctx, s.cfg.DB.Reader(), assetID)
	if err != nil {
		return err
	}
	want := verdictsOf(state)
	var put []verdictKey
	for k, st := range want {
		if old, ok := have[k]; !ok || old != st {
			put = append(put, k)
		}
	}
	var gone []verdictKey
	for k := range have {
		if _, ok := want[k]; !ok {
			gone = append(gone, k)
		}
	}
	if len(put) == 0 && len(gone) == 0 {
		return nil
	}
	at := store.FormatTS(s.now())
	ctx, cancel := context.WithTimeout(ctx, eventWriteTimeout)
	defer cancel()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if len(put) > 0 {
			ins, err := tx.PrepareContext(ctx, `INSERT INTO fnd_verdict (asset_id, software_id, cve, decided_by, affected, cause, detail, gate, gate_cause, gate_by,
				exploited, no_fix, kernel, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
				ON CONFLICT (asset_id, software_id, cve) DO UPDATE SET decided_by = excluded.decided_by, affected = excluded.affected,
				cause = excluded.cause, detail = excluded.detail, gate = excluded.gate, gate_cause = excluded.gate_cause, gate_by = excluded.gate_by,
				exploited = excluded.exploited, no_fix = excluded.no_fix, kernel = excluded.kernel, updated_at = excluded.updated_at`)
			if err != nil {
				return fmt.Errorf("findings: storing the pair states of a device: %w", err)
			}
			defer func() { _ = ins.Close() }()
			for _, k := range put {
				st := want[k]
				if _, err := ins.ExecContext(ctx, assetID, k.line, k.cve, st.by, st.affected, st.cause, st.detail, st.gate, st.gateCause, st.gateBy,
					st.exploited, st.noFix, st.kernel, at); err != nil {
					return fmt.Errorf("findings: storing the pair states of a device: %w", err)
				}
			}
		}
		if len(gone) > 0 {
			del, err := tx.PrepareContext(ctx, `DELETE FROM fnd_verdict WHERE asset_id = ? AND software_id = ? AND cve = ?`)
			if err != nil {
				return fmt.Errorf("findings: deleting the pair states of a device: %w", err)
			}
			defer func() { _ = del.Close() }()
			for _, k := range gone {
				if _, err := del.ExecContext(ctx, assetID, k.line, k.cve); err != nil {
					return fmt.Errorf("findings: deleting the pair states of a device: %w", err)
				}
			}
		}
		return nil
	})
}

// pruneVerdicts deletes the verdict rows of every device not in keep (the devices the pass covers: a device deleted, ignored or
// merged away has no pair states to keep), as the pass's counts drop them (covers.pass). The writer is taken only when there are any.
func (s *Service) pruneVerdicts(ctx context.Context, keep map[string]bool) error {
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT DISTINCT asset_id FROM fnd_verdict`)
	if err != nil {
		return fmt.Errorf("findings: reading the devices with stored pair states: %w", err)
	}
	var drop []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("findings: reading the devices with stored pair states: %w", err)
		}
		if !keep[id] {
			drop = append(drop, id)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("findings: reading the devices with stored pair states: %w", err)
	}
	_ = rows.Close()
	if len(drop) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, eventWriteTimeout)
	defer cancel()
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, id := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM fnd_verdict WHERE asset_id = ?`, id); err != nil {
				return fmt.Errorf("findings: deleting the stored pair states of a device the pass no longer covers: %w", err)
			}
		}
		return nil
	})
}
