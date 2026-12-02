package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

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

// getFixed reads one of the fixed public files a run reads besides the cited pages (the CNA list), at most maxBytes
// and a minute; what names it in an error.
func getFixed(ctx context.Context, address string, maxBytes int64, what string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vedette")
	client := &http.Client{Timeout: time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s could not be reached", what)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", what, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s could not be read whole", what)
	}
	return data, nil
}
