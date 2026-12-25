package secrets

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/knt048/vedette/core/store/coredb"
)

// Lost lists the purposes of the stored secrets this box's key cannot open (a restore without the decryption key, a key file
// made again), each once, sorted. No plaintext leaves it.
func (s *Store) Lost(ctx context.Context, q coredb.DBTX) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, purpose FROM core_secret LIMIT ?`, maxCheckedRows)
	if err != nil {
		return nil, fmt.Errorf("secrets: list: %w", err)
	}
	type row struct{ id, purpose string }
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.purpose); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("secrets: list: %w", err)
		}
		all = append(all, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("secrets: list: %w", err)
	}
	var lost []string
	for _, r := range all {
		if _, err := s.open(ctx, q, r.id, r.purpose); errors.Is(err, ErrDecrypt) && !slices.Contains(lost, r.purpose) {
			lost = append(lost, r.purpose)
		}
	}
	slices.Sort(lost)
	return lost, nil
}
