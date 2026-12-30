package findings

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	oc "github.com/knt048/vedette/core/outcome"
	"github.com/knt048/vedette/core/server"
)

// The handlers of the findings model (contract.ts, "The findings model"): the lists grouped on the server, the view of one finding,
// handling, the queue's answers and Home's overview. Each answer goes through Into, so a drift from the contract fails loudly.

// FindingsGetFindingsDevices implements findings_get_findings_devices (By device, and the Ignored devices tab).
func (h *FindingHandlers) FindingsGetFindingsDevices(ctx context.Context, p oas.FindingsGetFindingsDevicesParams) (*oas.FindingsGetFindingsDevicesOK, error) {
	layers, err := parseLayers(p.Status.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	devices, err := parseDevices(p.Devices.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	severity, err := parseSeverity(p.Severity.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	f := ListFilter{Layers: layers, Severity: severity, Device: p.Device.Or(""), Devices: devices, Ignored: string(p.Ignored.Or("")) == "true", Q: p.Q.Or(""), CVE: p.Cve.Or("")}
	out, stale, err := keptRead[oas.FindingsGetFindingsDevicesOK](ctx, h, keptDevices, listArgs{F: f, P: ParsePage(p.Offset.Or(""), p.Limit.Or(""))})
	if stale {
		out.Stale = oas.NewOptBool(true)
	}
	return out, err
}

// parseDevices reads the devices filter of By device: comma-separated device ids, at most PageMax (more: bad_filter); nil when absent.
func parseDevices(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	ids := strings.Split(v, ",")
	if len(ids) > PageMax || slices.Contains(ids, "") {
		return nil, ErrBadFilter
	}
	return ids, nil
}

// FindingsGetFindingsFixes implements findings_get_findings_fixes (By fix).
func (h *FindingHandlers) FindingsGetFindingsFixes(ctx context.Context, p oas.FindingsGetFindingsFixesParams) (*oas.FindingsGetFindingsFixesOK, error) {
	layers, err := parseLayers(p.Status.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	severity, err := parseSeverity(p.Severity.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	out, stale, err := keptRead[oas.FindingsGetFindingsFixesOK](ctx, h, keptFixes, listArgs{F: ListFilter{Layers: layers, Severity: severity, Q: p.Q.Or("")}, P: ParsePage(p.Offset.Or(""), p.Limit.Or(""))})
	if stale {
		out.Stale = oas.NewOptBool(true)
	}
	return out, err
}

// FindingsGetFindingsHandled implements findings_get_findings_handled (Handled).
func (h *FindingHandlers) FindingsGetFindingsHandled(ctx context.Context, p oas.FindingsGetFindingsHandledParams) (*oas.FindingsGetFindingsHandledOK, error) {
	rs, err := parseResolutions(p.Resolution.Or(""))
	if err != nil {
		return nil, ToAPIError(err)
	}
	f := HandledFilter{Q: p.Q.Or(""), Resolutions: rs, Device: p.Device.Or(""), From: p.From.Or(time.Time{}), To: p.To.Or(time.Time{}),
		Corrections: p.Corrections.Or("") == "true"}
	out, err := h.svc.Handled(h.pub(ctx), f, ParsePage(p.Offset.Or(""), p.Limit.Or("")))
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsHandledOK](out)
}

// FindingsGetFindingsOverview implements findings_get_findings_overview (Home and the menu's marks).
func (h *FindingHandlers) FindingsGetFindingsOverview(ctx context.Context) (*oas.FindingsGetFindingsOverviewOK, error) {
	o, err := h.Overview(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsOverviewOK](o)
}

// FindingsGetFindingsIDView implements findings_get_findings_id_view.
func (h *FindingHandlers) FindingsGetFindingsIDView(ctx context.Context, p oas.FindingsGetFindingsIDViewParams) (*oas.FindingsGetFindingsIDViewOK, error) {
	v, err := h.svc.View(h.pub(ctx), p.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsIDViewOK](v.JSON())
}

// cleanNote refuses a note with a NUL or a control character other than a newline or a tab.
func cleanNote(note string) error {
	if strings.ContainsFunc(note, func(r rune) bool { return r == 0 || unicode.IsControl(r) && r != '\n' && r != '\t' }) {
		return apierr.Invalid("The note contains a character that is not allowed.")
	}
	return nil
}

// FindingsPostFindingsHandle implements findings_post_findings_handle (operator): findings of one device, by ids or by one of its fixes.
func (h *FindingHandlers) FindingsPostFindingsHandle(ctx context.Context, req *oas.FindingsPostFindingsHandleReq) (*oas.FindingsPostFindingsHandleOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	device, fix := req.Device.Or(""), req.Fix.Or("")
	ids := req.Ids
	public, err := publicIDs(ids)
	if err != nil {
		return nil, ToAPIError(err)
	}
	if public || isPublic(device) { // a public target's findings: the whole request goes to External exposure
		ctx = h.pub(ctx)
	}
	switch {
	case len(ids) > 0 && (device != "" || fix != "" || req.Software.Or("") != ""):
		return nil, apierr.Invalid("Name the findings by their ids, or by a device and one of its fixes, not both.")
	case len(ids) == 0 && (device == "" || fix == ""):
		return nil, apierr.Invalid("Name the findings by their ids, or by a device and one of its fixes.")
	case len(ids) == 0:
		var err error
		if ids, err = h.svc.FixFindings(ctx, device, req.Software.Or(""), fix); err != nil {
			return nil, ToAPIError(err)
		}
		if len(ids) == 0 {
			return &oas.FindingsPostFindingsHandleOK{}, nil // nothing open under that fix any more: nothing to do
		}
		if len(ids) > MaxBulk {
			return nil, ToAPIError(ErrFixTooBig)
		}
	}
	if public || isPublic(device) {
		return h.handlePublic(ctx, ids, req, p.Email)
	}
	res := Resolution(req.Resolution)
	until, review := req.Until.Or(time.Time{}), req.Review.Or(time.Time{})
	switch {
	case res == ResolutionAccepted && !review.IsZero(), res == ResolutionMitigated && !until.IsZero():
		return nil, ToAPIError(ErrBadUntil)
	case res == ResolutionAccepted:
		if err := validUntil(until, h.svc.now()); err != nil {
			return nil, ToAPIError(err)
		}
	case res == ResolutionMitigated: // the review day goes where Transition reads it; none: MitigationReviewDays ahead
		if !review.IsZero() {
			if err := validReview(review, h.svc.now()); err != nil {
				return nil, ToAPIError(err)
			}
		}
		until = review
	case !until.IsZero() || !review.IsZero():
		return nil, ToAPIError(ErrBadUntil)
	}
	// confirm: the person saw what still shows the version (409 still_reported) and keeps "patched"; exclude_exploited: a bulk offer
	// leaves out what is exploited when it is written
	// ports: on a mitigation, the ones the measure closes as the person chose them ([] for none; absent: every open port of each line)
	r, err := h.svc.handle(ctx, ids, res, req.Note, until, p.Email,
		handleOpts{confirm: req.Confirm.Or(false), notExploited: req.ExcludeExploited.Or(false), ports: req.Ports, portsGiven: req.Ports != nil})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return &oas.FindingsPostFindingsHandleOK{Handled: r.handled, Skipped: r.skipped, Exploited: r.exploited, Ports: r.ports}, nil
}

// FindingsPostFindingsMitigationPorts implements findings_post_findings_mitigation_ports (operator): the open TCP ports of the
// findings' lines, for the Close dialog's Mitigated.
func (h *FindingHandlers) FindingsPostFindingsMitigationPorts(ctx context.Context, req *oas.FindingsPostFindingsMitigationPortsReq) (*oas.FindingsPostFindingsMitigationPortsOK, error) {
	if _, ok := server.PrincipalFrom(ctx); !ok {
		return nil, apierr.Unauthenticated()
	}
	public, err := publicIDs(req.Ids)
	if err != nil {
		return nil, ToAPIError(err)
	}
	if public { // a public target has no ports Vedette checks
		return nil, refusePublic(req.Ids[0])
	}
	c, err := h.svc.MitigationPorts(ctx, req.Ids)
	if err != nil {
		return nil, ToAPIError(err)
	}
	out := &oas.FindingsPostFindingsMitigationPortsOK{Read: c.Read, Remark: c.Remark, Ports: make([]oas.FindingsPostFindingsMitigationPortsOKPortsItem, 0, len(c.Ports))}
	for _, lp := range c.Ports {
		out.Ports = append(out.Ports, oas.FindingsPostFindingsMitigationPortsOKPortsItem{Port: lp.Port, Software: clipBytes(lp.Software, 200), Findings: lp.Findings,
			SeenAt: lp.SeenAt.UTC(), Marked: lp.Marked})
	}
	return out, nil
}

// FindingsPostFindingsIDReopen implements findings_post_findings_id_reopen (operator).
func (h *FindingHandlers) FindingsPostFindingsIDReopen(ctx context.Context, req *oas.FindingsPostFindingsIDReopenReq, params oas.FindingsPostFindingsIDReopenParams) (*oas.FindingsPostFindingsIDReopenOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	if isPublic(params.ID) { // exposure keeps no note of a reopening: the note is not kept
		v, err := h.reopenPublic(ctx, params.ID, p.Email)
		if err != nil {
			return nil, ToAPIError(err)
		}
		return Into[oas.FindingsPostFindingsIDReopenOK](v.JSON())
	}
	if _, err := h.svc.Reopen(ctx, params.ID, req.Note, p.Email); err != nil {
		return nil, ToAPIError(err)
	}
	v, err := h.svc.View(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDReopenOK](v.JSON())
}

// FindingsPostFindingsIDVerify implements findings_post_findings_id_verify (admin): Confirm vulnerability on a person's word.
func (h *FindingHandlers) FindingsPostFindingsIDVerify(ctx context.Context, req *oas.FindingsPostFindingsIDVerifyReq, params oas.FindingsPostFindingsIDVerifyParams) (*oas.FindingsPostFindingsIDVerifyOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	if err := refusePublic(params.ID); err != nil {
		return nil, err
	}
	if _, err := h.svc.Verify(ctx, params.ID, req.Note, p.Email); err != nil {
		return nil, ToAPIError(err)
	}
	v, err := h.svc.View(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDVerifyOK](v.JSON())
}

// FindingsPostFindingsIDUnverify implements findings_post_findings_id_unverify (admin): Undo of a person's Confirm vulnerability. A
// finding a scan or the device itself confirmed is refused (409 not_confirmed_by_person).
func (h *FindingHandlers) FindingsPostFindingsIDUnverify(ctx context.Context, params oas.FindingsPostFindingsIDUnverifyParams) (*oas.FindingsPostFindingsIDUnverifyOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := refusePublic(params.ID); err != nil {
		return nil, err
	}
	if _, err := h.svc.Unverify(ctx, params.ID, p.Email); err != nil {
		return nil, ToAPIError(err)
	}
	v, err := h.svc.View(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsIDUnverifyOK](v.JSON())
}

// FindingsPostFindingsQuestionsIDAnswer implements findings_post_findings_questions_id_answer: not affected (operator) closes the
// question; affected records a finding confirmed by the person and needs an admin, as Confirm vulnerability does.
func (h *FindingHandlers) FindingsPostFindingsQuestionsIDAnswer(ctx context.Context, req *oas.FindingsPostFindingsQuestionsIDAnswerReq, params oas.FindingsPostFindingsQuestionsIDAnswerParams) (*oas.FindingsPostFindingsQuestionsIDAnswerOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	answer := string(req.Answer)
	if answer == AnswerAffected && p.Role != routes.Admin {
		return nil, apierr.Forbidden()
	}
	var id string
	o, err := h.svc.settled(ctx, p.Email, nil, []string{params.ID}, nil, func(ctx context.Context) error {
		var err error
		id, err = h.svc.AnswerQuestion(ctx, params.ID, answer, req.Note, p.Email)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsQuestionsIDAnswerOK](findingOutcome{nilID(id), o})
}

// FindingsGetFindingsAnswered implements findings_get_findings_answered: the questions answered "not affected", each can be asked again.
func (h *FindingHandlers) FindingsGetFindingsAnswered(ctx context.Context, p oas.FindingsGetFindingsAnsweredParams) (*oas.FindingsGetFindingsAnsweredOK, error) {
	out, err := h.svc.Answered(ctx, p.Device.Or(""), ParsePage(p.Offset.Or(""), p.Limit.Or("")))
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsGetFindingsAnsweredOK](out)
}

// FindingsPostFindingsQuestionsAcceptRisk implements findings_post_findings_questions_accept_risk (admin, as answering "affected"): the risk of a device, or of
// one software line of it, is accepted until a day: its open questions are answered "affected" and their findings, with the open
// ones, are accepted until the day, in one transaction.
func (h *FindingHandlers) FindingsPostFindingsQuestionsAcceptRisk(ctx context.Context, req *oas.FindingsPostFindingsQuestionsAcceptRiskReq) (*oas.FindingsPostFindingsQuestionsAcceptRiskOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if p.Role != routes.Admin { // it records "affected" on the person's word, which one question at a time needs an admin for
		return nil, apierr.Forbidden()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	var out AcceptResult
	o, err := h.svc.settled(ctx, p.Email, nil, nil, []string{req.Device}, func(ctx context.Context) error {
		var err error
		out, err = h.svc.AcceptRiskQuestions(ctx, req.Device, req.Software.Or(""), req.Questions, req.Note, req.Until, p.Email)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsQuestionsAcceptRiskOK](struct {
		Questions int         `json:"questions"`
		Findings  int         `json:"findings"`
		Outcome   *oc.Outcome `json:"outcome,omitempty"`
	}{out.Questions, out.Findings, o})
}

// FindingsPostFindingsQuestionsMitigate implements findings_post_findings_questions_mitigate (admin, as answering "affected"): a device,
// one software line of it or one question is marked mitigated with the measure that blocks the attack: its open questions are answered
// "affected" and their findings, with the open ones of a device or line, are handled as mitigated with a review day, in one transaction.
// They stay detected and checked (M-3): a mitigation is not a close.
func (h *FindingHandlers) FindingsPostFindingsQuestionsMitigate(ctx context.Context, req *oas.FindingsPostFindingsQuestionsMitigateReq) (*oas.FindingsPostFindingsQuestionsMitigateOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if p.Role != routes.Admin { // it records "affected" on the person's word, which one question at a time needs an admin for
		return nil, apierr.Forbidden()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	var out AcceptResult
	o, err := h.svc.settled(ctx, p.Email, nil, nil, []string{req.Device}, func(ctx context.Context) error {
		var err error
		out, err = h.svc.MitigateQuestions(ctx, req.Device, req.Software.Or(""), req.Questions, req.Note, req.Review.Or(time.Time{}), p.Email)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsQuestionsMitigateOK](struct {
		Questions int         `json:"questions"`
		Findings  int         `json:"findings"`
		Review    string      `json:"review"`
		Outcome   *oc.Outcome `json:"outcome,omitempty"`
	}{out.Questions, out.Findings, out.Review.Format(time.DateOnly), o})
}

// FindingsPostFindingsQuestionsIDUnanswer implements findings_post_findings_questions_id_unanswer (operator): a "not affected" answer is
// taken back and the question is asked again.
func (h *FindingHandlers) FindingsPostFindingsQuestionsIDUnanswer(ctx context.Context, params oas.FindingsPostFindingsQuestionsIDUnanswerParams) (*oas.FindingsPostFindingsQuestionsIDUnanswerOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	o, err := h.svc.settled(ctx, p.Email, nil, []string{params.ID}, nil, func(ctx context.Context) error { return h.svc.UnanswerQuestion(ctx, params.ID, p.Email) })
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsQuestionsIDUnanswerOK](struct {
		ID      string      `json:"id"`
		Outcome *oc.Outcome `json:"outcome,omitempty"`
	}{params.ID, o})
}

// FindingsPostFindingsQuestionsIgnore implements findings_post_findings_questions_ignore (operator): every open question of a device,
// or of one software line of it, is answered "not affected" in one transaction with one audit row.
func (h *FindingHandlers) FindingsPostFindingsQuestionsIgnore(ctx context.Context, req *oas.FindingsPostFindingsQuestionsIgnoreReq) (*oas.FindingsPostFindingsQuestionsIgnoreOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := cleanNote(req.Note); err != nil {
		return nil, err
	}
	var n int
	o, err := h.svc.settled(ctx, p.Email, nil, nil, []string{req.Device}, func(ctx context.Context) error {
		var err error
		n, err = h.svc.IgnoreQuestions(ctx, req.Device, req.Software.Or(""), req.Questions, req.Note, p.Email)
		return err
	})
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.FindingsPostFindingsQuestionsIgnoreOK](struct {
		Answered int         `json:"answered"`
		Outcome  *oc.Outcome `json:"outcome,omitempty"`
	}{n, o})
}

// FindingsGetFindingsOutcome implements findings_get_findings_outcome (viewer): what came of a person's write for one device, read
// later (a pending outcome's follow).
func (h *FindingHandlers) FindingsGetFindingsOutcome(ctx context.Context, params oas.FindingsGetFindingsOutcomeParams) (*oas.Outcome, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	var after int64
	if v, ok := params.After.Get(); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, apierr.New(400, "bad_request", "after is the follow.after number of the write's outcome.")
		}
		after = n
	}
	o, err := h.svc.OutcomeSince(ctx, params.Device, params.Since, after, params.Others.Or("") == oas.FindingsGetFindingsOutcomeOthersTrue, p.Email)
	if errors.Is(err, ErrUnknownAsset) {
		return nil, apierr.NotFound()
	}
	if err != nil {
		return nil, ToAPIError(err)
	}
	return Into[oas.Outcome](o)
}
