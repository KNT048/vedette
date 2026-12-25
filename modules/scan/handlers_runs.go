package scan

import (
	"context"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
)

// ScanGetScansTargets implements scan_get_scans_targets (viewer).
func (h *ScanHandlers) ScanGetScansTargets(ctx context.Context) (*oas.ScanGetScansTargetsOK, error) {
	items, err := h.svc.Targets(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.ScanGetScansTargetsOK](struct {
		Items []TargetView `json:"items"`
	}{items})
}

// ScanGetScansRuns implements scan_get_scans_runs (viewer); with asset, only the runs of that device.
func (h *ScanHandlers) ScanGetScansRuns(ctx context.Context, params oas.ScanGetScansRunsParams) (*oas.ScanGetScansRunsOK, error) {
	var items []RunView
	var err error
	if a, ok := params.Asset.Get(); ok {
		items, err = h.svc.RunsOf(ctx, a)
	} else {
		items, err = h.svc.Runs(ctx)
	}
	if err != nil {
		return nil, err
	}
	h.svc.withShownOS(ctx, items)
	return into[oas.ScanGetScansRunsOK](struct {
		Items      []RunView `json:"items"`
		EngineBusy bool      `json:"engine_busy"`
	}{items, h.svc.engineBusy()})
}

// ScanPostScansRuns implements scan_post_scans_runs (operator): Scan now. A consent for devices outside the automatic scope (override)
// is an administrator's (403 forbidden otherwise), as turning a device's network scan on is: an operator's run checks what the scope
// holds.
func (h *ScanHandlers) ScanPostScansRuns(ctx context.Context, req *oas.ScanPostScansRunsReq) (*oas.ScanPostScansRunsCreated, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if p, ok := server.PrincipalFrom(ctx); len(req.Override) > 0 && (!ok || p.Role != routes.Admin) {
		return nil, apierr.Forbidden()
	}
	v, err := h.svc.StartRun(ctx, user, req.Targets, req.Override)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ScanPostScansRunsCreated](v)
}

// ScanPostScansRunsIDStop implements scan_post_scans_runs_id_stop (operator): Stop now.
func (h *ScanHandlers) ScanPostScansRunsIDStop(ctx context.Context, params oas.ScanPostScansRunsIDStopParams) (*oas.ScanPostScansRunsIDStopOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.StopRun(ctx, user, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ScanPostScansRunsIDStopOK](v)
}

// ScanGetScansProbes implements scan_get_scans_probes (viewer).
func (h *ScanHandlers) ScanGetScansProbes(ctx context.Context) (*oas.ScanGetScansProbesOK, error) {
	items, err := h.svc.Probes(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.ScanGetScansProbesOK](struct {
		Items         []ProbeView `json:"items"`
		RetentionDays int         `json:"retention_days"`
	}{items, RetentionDays})
}

// ScanGetScansProbesCsv implements scan_get_scans_probes_csv (viewer).
func (h *ScanHandlers) ScanGetScansProbesCsv(ctx context.Context) (oas.ScanGetScansProbesCsvOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return oas.ScanGetScansProbesCsvOK{}, err
	}
	r, err := h.svc.ProbesCSV(ctx)
	if err != nil {
		return oas.ScanGetScansProbesCsvOK{}, err
	}
	if err := h.svc.auditProbeExport(ctx, user); err != nil { // a download is recorded before the file leaves
		return oas.ScanGetScansProbesCsvOK{}, err
	}
	return oas.ScanGetScansProbesCsvOK{Data: r}, nil
}

// ScanGetScansEvents implements scan_get_scans_events (viewer): the log of automatic rescans (S-SCAN-2).
func (h *ScanHandlers) ScanGetScansEvents(ctx context.Context) (*oas.ScanGetScansEventsOK, error) {
	items, auto, err := h.svc.Events(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.ScanGetScansEventsOK](struct {
		Items      []EventView `json:"items"`
		AutoRescan bool        `json:"auto_rescan"`
	}{items, auto})
}
