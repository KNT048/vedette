package findings

import (
	"context"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	oc "github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/core/server"
)

// FindingsGetFindingsPossible implements findings_get_findings_possible: the possible CVEs, with the counts of the device or of all.
func (h *FindingHandlers) FindingsGetFindingsPossible(ctx context.Context, p oas.FindingsGetFindingsPossibleParams) (*oas.FindingsGetFindingsPossibleOK, error) {
	f := PossibleFilter{Device: p.Device.Or(""), Q: p.Q.Or("")}
	if st, ok := p.State.Get(); ok {
		f.State = string(st)
	}
	out, stale, err := keptRead[oas.FindingsGetFindingsPossibleOK](ctx, h, keptPossible, possibleArgs{F: f, P: ParsePage(p.Offset.Or(""), p.Limit.Or(""))})
	if stale {
		out.Stale = oas.NewOptBool(true)
	}
	return out, err
}

// FindingsGetFindingsPossibleAudit implements findings_get_findings_possible_audit: the possible CVEs by undecided reason.
func (h *FindingHandlers) FindingsGetFindingsPossibleAudit(ctx context.Context) (*oas.FindingsGetFindingsPossibleAuditOK, error) {
	groups, err := h.svc.PossibleAudit(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsPossibleAuditOK](map[string]any{"groups": groups})
}

// FindingsGetFindingsCoverage implements findings_get_findings_coverage (admin): the decision coverage of the last match pass, at null
// when no pass was counted yet.
func (h *FindingHandlers) FindingsGetFindingsCoverage(ctx context.Context) (*oas.FindingsGetFindingsCoverageOK, error) {
	c, ok, err := h.svc.Coverage(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	var at *time.Time
	if ok {
		at = &c.At
	}
	return Into[oas.FindingsGetFindingsCoverageOK](struct {
		Coverage
		At *time.Time `json:"at"`
	}{c, at})
}

// possibleCheckState is contract.ts PossibleCheckState.
type possibleCheckState struct {
	Ready       bool          `json:"ready"`
	Reason      *string       `json:"reason"`
	Run         *CheckRun     `json:"run"`
	LastFailure *CheckFailure `json:"last_failure"`
	PausedUntil *string       `json:"paused_until"`
}

// FindingsGetFindingsPossibleCheck implements findings_get_findings_possible_check: whether a check can run and how the last stands.
func (h *FindingHandlers) FindingsGetFindingsPossibleCheck(ctx context.Context) (*oas.FindingsGetFindingsPossibleCheckOK, error) {
	st := h.svc.CheckState(ctx)
	out := possibleCheckState{Ready: st.Ready == nil, Run: st.Run, LastFailure: st.LastFailure, PausedUntil: st.PausedUntil}
	if st.Ready != nil {
		msg := st.Ready.Error()
		out.Reason = &msg
	}
	return Into[oas.FindingsGetFindingsPossibleCheckOK](out)
}

// FindingsPostFindingsPossibleCheck implements findings_post_findings_possible_check (operator): starts a check in the background.
func (h *FindingHandlers) FindingsPostFindingsPossibleCheck(ctx context.Context, req *oas.FindingsPostFindingsPossibleCheckReq) (*oas.FindingsPostFindingsPossibleCheckOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	run, err := h.svc.StartPossibleCheck(ctx, req.Device.Or(""), p.Email)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsPossibleCheckOK](run)
}

// FindingsPostFindingsPossibleIDConfirm implements findings_post_findings_possible_id_confirm: a person confirms one AI proposal.
func (h *FindingHandlers) FindingsPostFindingsPossibleIDConfirm(ctx context.Context, params oas.FindingsPostFindingsPossibleIDConfirmParams) (*oas.FindingsPostFindingsPossibleIDConfirmOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	var id string
	o, err := h.svc.settled(ctx, p.Email, nil, []string{params.ID}, nil, func(ctx context.Context) error {
		var err error
		id, err = h.svc.ConfirmProposal(ctx, params.ID, p.Email, p.Role == routes.Admin)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsPossibleIDConfirmOK](findingOutcome{nilID(id), o})
}

// FindingsPostFindingsPossibleChecksKeyReject implements findings_post_findings_possible_checks_key_reject: a person rejects a proposal.
func (h *FindingHandlers) FindingsPostFindingsPossibleChecksKeyReject(ctx context.Context, params oas.FindingsPostFindingsPossibleChecksKeyRejectParams) (*oas.FindingsPostFindingsPossibleChecksKeyRejectOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	o, err := h.svc.settled(ctx, p.Email, nil, nil, nil, func(ctx context.Context) error { return h.svc.RejectProposal(ctx, params.Key, p.Email) })
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsPossibleChecksKeyRejectOK](okOutcome{true, o})
}

// FindingsPostFindingsIDIdentityReject implements findings_post_findings_id_identity_reject: a person's "Not this product" on a finding
// the AI's identification of its software opened.
func (h *FindingHandlers) FindingsPostFindingsIDIdentityReject(ctx context.Context, params oas.FindingsPostFindingsIDIdentityRejectParams) (*oas.FindingsPostFindingsIDIdentityRejectOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	o, err := h.svc.settled(ctx, p.Email, []string{params.ID}, nil, nil, func(ctx context.Context) error { return h.svc.RejectIdentity(ctx, params.ID, p.Email) })
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDIdentityRejectOK](okOutcome{true, o})
}

// FindingsPostFindingsIDIdentityConfirm implements findings_post_findings_id_identity_confirm: a person's "Confirm product" on a
// finding its package metadata opened.
func (h *FindingHandlers) FindingsPostFindingsIDIdentityConfirm(ctx context.Context, params oas.FindingsPostFindingsIDIdentityConfirmParams) (*oas.FindingsPostFindingsIDIdentityConfirmOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	o, err := h.svc.settled(ctx, p.Email, []string{params.ID}, nil, nil, func(ctx context.Context) error { return h.svc.ConfirmIdentity(ctx, params.ID, p.Email) })
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDIdentityConfirmOK](okOutcome{true, o})
}

// FindingsPostFindingsIDIdentityUnconfirm implements findings_post_findings_id_identity_unconfirm: Undo of Confirm product.
func (h *FindingHandlers) FindingsPostFindingsIDIdentityUnconfirm(ctx context.Context, params oas.FindingsPostFindingsIDIdentityUnconfirmParams) (*oas.FindingsPostFindingsIDIdentityUnconfirmOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	o, err := h.svc.settled(ctx, p.Email, []string{params.ID}, nil, nil, func(ctx context.Context) error { return h.svc.UnconfirmIdentity(ctx, params.ID, p.Email) })
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDIdentityUnconfirmOK](okOutcome{true, o})
}

// FindingsGetFindingsReview implements findings_get_findings_review: the AI's "not affected" answers waiting for a person.
func (h *FindingHandlers) FindingsGetFindingsReview(ctx context.Context, p oas.FindingsGetFindingsReviewParams) (*oas.FindingsGetFindingsReviewOK, error) {
	f := ReviewFilter{Device: p.Device.Or(""), Software: p.Software.Or(""), Q: p.Q.Or("")}
	if v, ok := p.Confidence.Get(); ok {
		f.Confidence = string(v)
	}
	if v, ok := p.Evidence.Get(); ok {
		f.Quote = string(v)
	}
	out, stale, err := keptRead[oas.FindingsGetFindingsReviewOK](ctx, h, keptReview, reviewArgs{F: f, P: ParsePage(p.Offset.Or(""), p.Limit.Or(""))})
	if stale {
		out.Stale = oas.NewOptBool(true)
	}
	return out, err
}

// FindingsPostFindingsReviewConfirm implements findings_post_findings_review_confirm (operator; an admin for the affected ones): confirm
// AI answers at once, not affected of an exploited CVE only when the request names it.
func (h *FindingHandlers) FindingsPostFindingsReviewConfirm(ctx context.Context, req *oas.FindingsPostFindingsReviewConfirmReq) (*oas.FindingsPostFindingsReviewConfirmOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	var out ReviewConfirmed
	o, err := h.svc.settled(ctx, p.Email, nil, req.Ids, nil, func(ctx context.Context) error {
		var err error
		out, err = h.svc.ConfirmReview(ctx, req.Ids, req.IncludeExploited, p.Email, p.Role == routes.Admin)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsReviewConfirmOK](struct {
		ReviewConfirmed
		Outcome *oc.Outcome `json:"outcome,omitempty"`
	}{out, o})
}
