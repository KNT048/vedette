package main

import (
	"context"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/core"
)

// statusHandlers answers GET /core/status: the health basics of the box that every role may read (the disk of the data directory, how
// the newest scheduled backup ended, when the last match pass ran). Core owns it so that a viewer sees them while the pages that say
// more (Settings › Data, the logs sources, the findings coverage) are admin-only or belong to a module that may be off. It reads each
// part through its owner: the filesystem, core's run manager and the findings service.
//
// It answers times, a yes/no and byte counts only: no path, id, run id or error text, so a viewer learns nothing an administrator's
// page would hide. A part whose source is missing or cannot be read is null, and the answer never fails as a whole.
type statusHandlers struct{ d deps }

func newStatusHandlers(d deps) *statusHandlers { return &statusHandlers{d: d} }

// The status as the contract (web/src/features/core/contract.ts BoxStatus) shapes it.
type (
	boxDisk struct {
		Free  int64 `json:"free_bytes"`
		Total int64 `json:"total_bytes"`
	}
	boxBackup struct {
		LastAt string `json:"last_at"`
		OK     bool   `json:"ok"`
	}
	boxMatch struct {
		LastAt  *string `json:"last_at"`
		Running bool    `json:"running"`
		Queued  bool    `json:"queued"`
	}
	boxStatus struct {
		Disk   *boxDisk   `json:"disk"`
		Backup *boxBackup `json:"scheduled_backup"`
		Match  *boxMatch  `json:"match"`
	}
)

// CoreGetCoreStatus implements core_get_core_status (viewer).
func (h *statusHandlers) CoreGetCoreStatus(ctx context.Context) (*oas.CoreGetCoreStatusOK, error) {
	out, err := apijson.Into[oas.CoreGetCoreStatusOK](h.status(ctx))
	if err != nil {
		return nil, fmt.Errorf("core: the box status: %w", err)
	}
	return out, nil
}

func (h *statusHandlers) status(ctx context.Context) boxStatus {
	return boxStatus{Disk: h.disk(ctx), Backup: h.backup(ctx), Match: h.match(ctx)}
}

// disk is the filesystem of the data directory, the one the logs module reports (DataDir is the directory of the database file).
func (h *statusHandlers) disk(ctx context.Context) *boxDisk {
	if h.d.DataDir == "" {
		return nil
	}
	free, total, err := store.DiskSpace(h.d.DataDir)
	if err != nil || total <= 0 {
		h.d.Log.WarnContext(ctx, "core: the box status could not read the disk space", "err", err)
		return nil
	}
	return &boxDisk{Free: free, Total: total}
}

// backup is the newest scheduled backup run that ended done or failed, the run the Data page judges the schedule by. A stopped run
// (a person or a restart stopped it) says nothing about whether backups work, so it is passed over. Manual and pre-update backups
// are not runs: the question this answers is whether the scheduled copy works.
func (h *statusHandlers) backup(ctx context.Context) *boxBackup {
	if h.d.Runs == nil {
		return nil
	}
	var newest *boxBackup
	var newestAt time.Time
	for _, st := range []corerun.Status{corerun.Done, corerun.Failed} {
		runs, _, err := h.d.Runs.List(ctx, corerun.Filter{Module: "core", Kind: core.BackupRunKind, Status: st, Limit: 1})
		if err != nil {
			h.d.Log.WarnContext(ctx, "core: the box status could not read the backup runs", "err", err)
			return nil
		}
		if len(runs) == 0 || runs[0].EndedAt == nil {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, *runs[0].EndedAt)
		if err != nil {
			continue
		}
		if newest == nil || at.After(newestAt) {
			newest, newestAt = &boxBackup{LastAt: store.FormatTS(at), OK: st == corerun.Done}, at
		}
	}
	return newest
}

// match is when the last match pass ran (findings' coverage of it); whether one runs now, and whether a person's request waits for
// it to end; null while the findings module is off, or no pass has run and none runs.
func (h *statusHandlers) match(ctx context.Context) *boxMatch {
	if h.d.Findings == nil || h.d.Reg != nil && !h.d.Reg.Enabled("findings") {
		return nil
	}
	c, ok, err := h.d.Findings.Coverage(ctx)
	if err != nil {
		h.d.Log.WarnContext(ctx, "core: the box status could not read the last match pass", "err", err)
		return nil
	}
	running := h.d.Findings.MatchRunning()
	if (!ok || c.At.IsZero()) && !running {
		return nil
	}
	m := &boxMatch{Running: running, Queued: running && h.d.Findings.MatchQueued()}
	if ok && !c.At.IsZero() {
		at := store.FormatTS(c.At)
		m.LastAt = &at
	}
	return m
}
