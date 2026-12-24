package findings

import (
	"context"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
)

// FindingsPostFindingsRematch implements findings_post_findings_rematch (admin): starts the match pass now.
func (h *FindingHandlers) FindingsPostFindingsRematch(ctx context.Context) (*oas.FindingsPostFindingsRematchOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	r, err := h.svc.RequestRematch(ctx, p.Email)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsRematchOK](map[string]any{"running": !r.WaitingData, "queued": r.Queued, "estimate_seconds": r.EstimateSeconds,
		"waiting_data": r.WaitingData})
}

// FindingsPostFindingsDevicesIDCheckMute implements findings_post_findings_devices_id_check_mute (operator): hides or shows again the
// "can't check yet" marker of a device.
func (h *FindingHandlers) FindingsPostFindingsDevicesIDCheckMute(ctx context.Context, req *oas.FindingsPostFindingsDevicesIDCheckMuteReq, params oas.FindingsPostFindingsDevicesIDCheckMuteParams) (*oas.FindingsPostFindingsDevicesIDCheckMuteOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := h.svc.MuteCheck(ctx, p.Email, params.ID, req.Muted); err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsDevicesIDCheckMuteOK](map[string]any{"muted": req.Muted})
}

// FindingsPostFindingsVersionSkip implements findings_post_findings_version_skip (operator): skips or brings back the prompts of lines.
func (h *FindingHandlers) FindingsPostFindingsVersionSkip(ctx context.Context, req *oas.FindingsPostFindingsVersionSkipReq) (*oas.FindingsPostFindingsVersionSkipOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	lines := make([]versionLine, len(req.Lines))
	for i, l := range req.Lines {
		lines[i] = versionLine{l.Device, l.Software}
	}
	if err := h.svc.SkipVersion(ctx, p.Email, lines, req.Skip); err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsVersionSkipOK](map[string]any{"skipped": req.Skip})
}
