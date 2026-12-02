package main

import (
	"bytes"
	"context"

	"github.com/knt048/vedette/modules/feeds"
)

// fetchCNAs reads the CVE Program's CNA list from the address a box pulls it from (feeds.CNAListURL, capped as the box caps it) and
// reads it as a box does: the domains it gives for each CNA are where a vendor's own word is (evidence.VendorRule).
func fetchCNAs(ctx context.Context) (*feeds.CNAIndex, error) {
	data, err := getFixed(ctx, feeds.CNAListURL, feeds.CNAListMaxBytes, "the CNA list")
	if err != nil {
		return nil, err
	}
	return feeds.ReadCNAIndex(bytes.NewReader(data))
}

// readCNAs reads the CNA list once for the run; nil when there is no reader or the list cannot be read, which the summary says: no
// page then counts as a vendor's own, and a not affected fact needs two boxes.
func (a *aggregator) readCNAs(ctx context.Context, rep *report) *feeds.CNAIndex {
	if a.cnas == nil {
		rep.cnasFailed = "no CNA list is read"
		return nil
	}
	x, err := a.cnas(ctx)
	if err != nil {
		rep.cnasFailed = err.Error()
		return nil
	}
	rep.cnas, rep.cnasDigest = x.Summary()
	return x
}
