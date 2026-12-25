package findings

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
)

// A person handles a public target's findings from Findings as a device's: the whole request goes to External exposure (PublicSource),
// which keeps them; one target is one device, so one request never names a public target and a device together.

// ErrPublicOnly is a request that a public target's finding cannot take: exposure keeps no confirmation, no checked ports and no
// review day for it.
var ErrPublicOnly = &APIError{"public_finding", 400, "This finding is on a public target of External exposure: it can be closed or reopened here, nothing more."}

// ErrPublicGone is a reopening of a public finding a scan no longer found: the next scan that finds it opens it again.
var ErrPublicGone = &APIError{"no_longer_found", 409, "A scan no longer found this: the next scan that finds it opens it again."}

// ErrPublicTooMany is a handling of public findings that rest on more issues than External exposure takes at once.
var ErrPublicTooMany = &APIError{"too_many_issues", 400,
	fmt.Sprintf("These findings rest on more than %d scan results of External exposure: close fewer at a time.", PublicMaxIssues)}

// ErrPublicOff is a handling of a public finding while External exposure's issues are not read (the module is off).
var ErrPublicOff = &APIError{"not_found", 404, "No such finding: External exposure is off."}

// pub gives ctx one new read of the public issues for a request that answers outside the kept lists.
func (h *FindingHandlers) pub(ctx context.Context) context.Context {
	return withPublic(ctx, h.kept.publicSource())
}

// publicUntil checks the last day of a public finding's accepted risk by exposure's rule, the stricter of the two: from tomorrow to
// MaxAcceptDays ahead (findings' own also allows today).
func publicUntil(until, now time.Time) error {
	if err := validUntil(until, now); err != nil {
		return err
	}
	if !until.After(dayOf(now)) || until.After(dayOf(now).AddDate(0, 0, MaxAcceptDays)) {
		return fmt.Errorf("findings: accepting a public finding's risk until %s: %w", until.Format(time.DateOnly), ErrBadUntil)
	}
	return nil
}

// handlePublic handles public findings ids (all of one target): each open one's issues are handled by exposure with the person's
// resolution and note, which closes the other findings those issues name too. Handled counts the findings asked for that are closed
// after it (read again), skipped the others.
func (h *FindingHandlers) handlePublic(ctx context.Context, ids []string, req *oas.FindingsPostFindingsHandleReq, by string) (*oas.FindingsPostFindingsHandleOK, error) {
	src := h.kept.publicSource()
	if src == nil {
		return nil, ToAPIError(ErrPublicOff)
	}
	if req.Review.Set || req.Ports != nil { // no review reminder and no watched ports: exposure keeps neither
		return nil, ToAPIError(ErrPublicOnly)
	}
	res := Resolution(req.Resolution)
	if !res.Valid() {
		return nil, ToAPIError(ErrBadAction)
	}
	note, err := personNote(req.Note, res == ResolutionFalsePositive || res == ResolutionNotRelevant || res == ResolutionAccepted || res == ResolutionMitigated)
	if errors.Is(err, ErrNoteRequired) && res == ResolutionMitigated {
		err = ErrMeasureRequired // a mitigation is its measure: what blocks the attack
	}
	if err != nil {
		return nil, ToAPIError(err)
	}
	until := req.Until.Or(time.Time{})
	switch {
	case res == ResolutionAccepted:
		if err := publicUntil(until, h.svc.now()); err != nil {
			return nil, ToAPIError(err)
		}
	case !until.IsZero():
		return nil, ToAPIError(ErrBadUntil)
	}
	ps, err := h.svc.public(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	var open []*publicUnit
	var issues []string
	for _, id := range ids {
		if u := ps.byID[id]; u != nil && u.f.State == StateOpen {
			open = append(open, u)
			issues = append(issues, u.issues...)
		}
	}
	out := &oas.FindingsPostFindingsHandleOK{Skipped: len(ids) - len(open)}
	if req.ExcludeExploited.Or(false) { // every public finding is exploited: a bulk offer that leaves those out handles none
		out.Exploited, out.Skipped = len(open), len(ids)
		return out, nil
	}
	if len(open) == 0 {
		return out, nil
	}
	slices.Sort(issues)
	if issues = slices.Compact(issues); len(issues) > PublicMaxIssues {
		return nil, ToAPIError(ErrPublicTooMany)
	}
	if _, err := src.Handle(ctx, issues, res, note, until, by); err != nil {
		return nil, ToAPIError(err)
	}
	h.PublicChanged(ctx, true) // a person's own change: their next request computes its answer
	after, err := h.svc.public(h.pub(ctx))
	if err != nil {
		return nil, ToAPIError(err)
	}
	for _, u := range open {
		if a := after.byID[u.f.ID]; a == nil || a.f.State != StateOpen {
			out.Handled++
		}
	}
	out.Skipped = len(ids) - out.Handled
	return out, nil
}

// reopenPublic opens a handled public finding again: exposure reopens the issues behind it (exposure keeps no note of a reopening).
// The answer is the finding's view read after it.
func (h *FindingHandlers) reopenPublic(ctx context.Context, id, by string) (View, error) {
	src := h.kept.publicSource()
	if src == nil {
		return View{}, ErrPublicOff
	}
	ps, err := h.svc.public(h.pub(ctx))
	if err != nil {
		return View{}, err
	}
	u := ps.byID[id]
	if u == nil {
		return View{}, ErrNotFound
	}
	switch {
	case u.f.State == StateOpen:
		return View{}, fmt.Errorf("findings: reopening %s: %w", id, ErrAlreadyOpen)
	case u.gone:
		return View{}, fmt.Errorf("findings: reopening %s: %w", id, ErrPublicGone)
	}
	if len(u.issues) > PublicMaxIssues {
		return View{}, ErrPublicTooMany
	}
	if _, err := src.Reopen(ctx, u.issues, by); err != nil {
		return View{}, err
	}
	h.PublicChanged(ctx, true)
	return h.svc.View(h.pub(ctx), id)
}

// publicIDs says how ids name findings: none public (false, nil), all public and of one target (true, nil), or a mix or several
// targets (ErrManyDevices: one target is one device).
func publicIDs(ids []string) (bool, error) {
	n := 0
	device := ""
	for _, id := range ids {
		if !isPublic(id) {
			continue
		}
		n++
		d := publicDeviceOf(id)
		if device != "" && d != device {
			return false, ErrManyDevices
		}
		device = d
	}
	switch {
	case n == 0:
		return false, nil
	case n < len(ids):
		return false, ErrManyDevices
	}
	return true, nil
}

// publicDeviceOf is the device (ext:<target id>) of a public finding's id (ext:<target id>:<place>:<CVE>).
func publicDeviceOf(id string) string {
	target, _, _ := strings.Cut(strings.TrimPrefix(id, PublicDevicePrefix), ":")
	return PublicDevicePrefix + target
}

// FindingsGetFindingsPublicReview implements findings_get_findings_public_review: Needs review's public group, read now.
func (h *FindingHandlers) FindingsGetFindingsPublicReview(ctx context.Context) (*oas.FindingsGetFindingsPublicReviewOK, error) {
	out, err := h.svc.PublicReview(h.pub(ctx))
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsPublicReviewOK](out)
}

// refusePublic refuses a request on a public finding that only a LAN finding takes.
func refusePublic(id string) error {
	if isPublic(id) {
		return apierr.New(ErrPublicOnly.HTTP, ErrPublicOnly.Code, ErrPublicOnly.Message)
	}
	return nil
}
