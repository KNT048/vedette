//go:build perf

package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"time"
)

// OldTierFill is what FillOldTierFromFiles read and kept.
type OldTierFill struct {
	Records, RecordsKept int           // the CVE Program's list: records read (the archive's entries the tier asked for) and the tier's size after it
	NVDRecords, NVDKept  int           // NVD's copy: records read and the tier's size after it
	RecordsTook, NVDTook time.Duration // each read
}

// FillOldTierFromFiles fills the old tier of a copy of a box database with the real fill code, from local files instead of the network, for
// a measurement (cmd/vedette TestPerfFillOldTier): the CVE Program's daily file (readArchive, the file the box downloads:
// YYYY-MM-DD_all_CVEs_at_midnight.zip.zip) and NVD's copy (readNVDMirror over CVE-all.json.xz, with its CVE-all.meta file). Deps.Reach must
// be set and ok (a pass counted every device). Either file may be "": that part is left out. It leaves the fill done (Store.OldTierFilled).
func (s *Service) FillOldTierFromFiles(ctx context.Context, archive, mirrorXZ, mirrorMeta string, now time.Time) (OldTierFill, error) {
	var out OldTierFill
	if _, ok, err := s.reach(ctx); err != nil || !ok {
		return out, fmt.Errorf("feeds: the old tier needs a pass that counted every device (Deps.Reach): %v", err)
	}
	if err := s.startOldTier(ctx, now); err != nil {
		return out, err
	}
	if archive != "" {
		src, err := s.st.source(ctx, cveOrgFeedID)
		if err != nil {
			return out, err
		}
		run := &recordRun{src: src, tl: newTally()}
		t0 := time.Now()
		if err := s.readArchive(ctx, run, archive, now.UTC().Truncate(24*time.Hour), now, false, nil); err != nil {
			return out, err
		}
		out.RecordsTook, out.Records = time.Since(t0), run.fromBulk
		if out.RecordsKept, err = s.st.OldTierCount(ctx); err != nil {
			return out, err
		}
	}
	if err := s.oldTierRecordsDone(ctx); err != nil {
		return out, err
	}
	if mirrorXZ != "" {
		b, err := os.ReadFile(mirrorMeta) //nolint:gosec // a measurement's own file
		if err != nil {
			return out, err
		}
		meta, err := parseMirrorMeta(b)
		if err != nil {
			return out, err
		}
		stream, err := openMirror(mirrorXZ, meta, false)
		if err != nil {
			return out, err
		}
		defer func() { _ = stream.Close() }()
		t0 := time.Now()
		_, err = readNVDMirror(&ctxReader{ctx: ctx, r: stream.r}, 0, func(recs []NVDRecord, _ int) error {
			out.NVDRecords += len(recs)
			return writeDB(ctx, s.DB, func(tx *sql.Tx) error {
				ret, err := retentionOf(ctx, tx, now, nil)
				if err != nil {
					return err
				}
				ret.gapsOnly = true
				if ret.old, err = s.oldAdmitOf(ctx, now); err != nil {
					return err
				}
				_, err = writeNVDRecords(ctx, tx, recs, ret, now)
				return err
			})
		})
		if err != nil {
			return out, err
		}
		out.NVDTook = time.Since(t0)
	}
	if err := writeDB(ctx, s.DB, func(tx *sql.Tx) error { return oldTierEnd(ctx, tx, now) }); err != nil {
		return out, err
	}
	var err error
	out.NVDKept, err = s.st.OldTierCount(ctx)
	return out, err
}
