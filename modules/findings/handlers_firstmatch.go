package findings

import (
	"context"

	"github.com/knt048/vedette/core/api/oas"
)

// FindingsGetFindingsDevicesIDFirstMatch implements findings_get_findings_devices_id_first_match (viewer): where the first-match check
// of each silent line of the device stands (firstmatch.go).
func (h *FindingHandlers) FindingsGetFindingsDevicesIDFirstMatch(ctx context.Context, params oas.FindingsGetFindingsDevicesIDFirstMatchParams) (*oas.FindingsGetFindingsDevicesIDFirstMatchOK, error) {
	checks, err := h.svc.FirstMatchChecks(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsDevicesIDFirstMatchOK](map[string]any{"checks": checks})
}
