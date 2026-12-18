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
	if err := h.svc.RequestRematch(ctx, p.Email); err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsRematchOK](map[string]any{"running": true})
}
