package findings

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/store"
)

// What a new release of the shared feeds would close on this box, counted before it is applied: core holds a release that would
// close an abnormal share at once (core/feedguard), and keeps the applied one. Both counts are an upper bound: a finding another
// source also stands on stays open, and is counted all the same.

// CommunityClosing says, for the research feed of claims, which CVEs with an open finding have a stored shared reading the feed no
// longer carries (closing, sorted: such a finding ends as shared_research_withdrawn), out of how many CVEs with an open finding have a
// shared reading standing now (standing).
func (s *Service) CommunityClosing(ctx context.Context, claims []communityfeed.FeedClaim) (closing []string, standing int, err error) {
	open, err := OpenCVEs(ctx, s.cfg.DB)
	if err != nil {
		return nil, 0, err
	}
	stored, err := s.sharedStored(ctx)
	if err != nil {
		return nil, 0, err
	}
	idx := newCommunityIndex("", claims)
	stand, out := map[string]bool{}, map[string]bool{}
	for _, r := range stored {
		if !r.mark.Withdrawn.IsZero() || !open[r.cve] {
			continue
		}
		stand[r.cve] = true
		if r.out(idx) {
			out[r.cve] = true
		}
	}
	return slices.Sorted(maps.Keys(out)), len(stand), nil
}

// IdentityClosing says, for the identity feed of items, which names ("publisher\x00name") the applied feed gives a product that the new
// one no longer gives (or gives another), on a device with an open finding (closing, sorted: its lines are matched again without that
// product), out of how many names of the applied feed are on such a device (standing). Core hands findings the applied feed again
// after a start before it asks (it keeps the applied feed), so the applied names are known here.
func (s *Service) IdentityClosing(ctx context.Context, items []communityfeed.FeedIdentity) (closing []string, standing int, err error) {
	snap := s.sharedIDs.current()
	if !snap.loaded || len(snap.by) == 0 {
		return nil, 0, nil
	}
	devices, err := openDevices(ctx, s.cfg.DB)
	if err != nil {
		return nil, 0, err
	}
	next := sharedNames(items)
	for k, key := range snap.by {
		onOpen := false
		for _, d := range s.covers.withNames(map[nameKey]bool{k: true}) {
			if devices[d] {
				onOpen = true
				break
			}
		}
		if !onOpen {
			continue
		}
		standing++
		if n, ok := next[k]; !ok || n != key {
			closing = append(closing, k.publisher+"\x00"+k.name)
		}
	}
	slices.Sort(closing)
	return closing, standing, nil
}

// OpenCVEs are the CVEs of the open findings.
func OpenCVEs(ctx context.Context, db *store.DB) (map[string]bool, error) {
	return distinctOpen(ctx, db, `SELECT DISTINCT cve FROM fnd_finding WHERE state = 'open'`)
}

// openDevices are the devices with an open finding.
func openDevices(ctx context.Context, db *store.DB) (map[string]bool, error) {
	return distinctOpen(ctx, db, `SELECT DISTINCT asset_id FROM fnd_finding WHERE state = 'open'`)
}

func distinctOpen(ctx context.Context, db *store.DB, query string) (map[string]bool, error) {
	rows, err := db.Reader().QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the open findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("findings: reading the open findings: %w", err)
		}
		out[v] = true
	}
	return out, rows.Err()
}
