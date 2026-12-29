package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/cvereadings"
)

// LoadSample stores CVE records (CVE JSON 5) and a readings file as a pull of each stores them, with no download and no signature:
// the repository's reverse test (cmd/vedette) loads its fixed sample of public records through it. Every record given is kept,
// whatever its age.
func (s *Store) LoadSample(ctx context.Context, records map[string][]byte, readings []byte, now time.Time) error {
	read := make([]CVERecord, 0, len(records))
	keep := recordKeep{have: map[string]bool{}, everyAge: true}
	for cve, data := range records {
		r, err := ParseCVERecord(data, cve)
		if err != nil {
			return fmt.Errorf("feeds: sample record %s: %w", cve, err)
		}
		read, keep.have[cve] = append(read, r), true
	}
	f, left, err := cvereadings.Parse(readings)
	if err != nil {
		return fmt.Errorf("feeds: sample readings: %w", err)
	}
	if left > 0 {
		return fmt.Errorf("feeds: sample readings: %d entries are not readings", left)
	}
	return writeDB(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := writeRecords(ctx, tx, read, keep, now); err != nil {
			return err
		}
		_, err := applyReadings(ctx, tx, f)
		return err
	})
}
