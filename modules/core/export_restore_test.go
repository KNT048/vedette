package core

import "github.com/knt048/vedette/host/api"

// ShareRestoreRunsForTest makes runs the shared run list of the restore reads, as read now (a list a read took from the host
// before a run ended).
func ShareRestoreRunsForTest(h *OSHandlers, runs []api.Run) {
	h.rrMu.Lock()
	defer h.rrMu.Unlock()
	h.rrRuns, h.rrAt = runs, h.now()
}

// RestoreRunsSharedForTest says the restore reads share a run list now.
func RestoreRunsSharedForTest(h *OSHandlers) bool {
	h.rrMu.Lock()
	defer h.rrMu.Unlock()
	return h.rrRuns != nil
}
