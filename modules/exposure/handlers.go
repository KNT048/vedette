package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/server"
)

// ExposureHandlers implements the exposure operations (modules/exposure/CONTRACT.md). Embed it in the
// composite handler. Roles are enforced by the server pipeline before a handler runs, never here.
//
//nolint:revive // the name is distinct on purpose: it is embedded in cmd/vedette next to inventory.Handlers
type ExposureHandlers struct {
	svc *Service
}

// NewExposureHandlers returns the handlers of svc.
func NewExposureHandlers(svc *Service) *ExposureHandlers { return &ExposureHandlers{svc: svc} }

// into turns a value of this package into the generated response type of an operation. The generated
// decoder rejects anything that does not fit the OpenAPI schema, so a drift between this code and the
// contract fails loudly instead of sending a wrong body.
func into[T any, P interface {
	*T
	json.Unmarshaler
}](v any) (*T, error) {
	out, err := apijson.Into[T](v)
	if err != nil {
		return nil, fmt.Errorf("exposure: %w", err)
	}
	return out, nil
}

// actor is the signed-in user the audit trail names.
func actor(ctx context.Context) (string, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return "", apierr.Unauthenticated()
	}
	return p.Email, nil
}

// ExposurePostExposureBoxIPVerify implements exposure_post_exposure_box_ip_verify: "Detect now" (admin).
func (h *ExposureHandlers) ExposurePostExposureBoxIPVerify(ctx context.Context) (*oas.ExposurePostExposureBoxIPVerifyOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.svc.attempt(ctx); err != nil {
		return nil, ToAPIError(err)
	}
	r, err := h.svc.Detect(ctx, user, true)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureBoxIPVerifyOK](r)
}

// ExposurePutExposureBoxIPSettings implements exposure_put_exposure_box_ip_settings: auto-detect on or off
// and its interval (admin).
func (h *ExposureHandlers) ExposurePutExposureBoxIPSettings(ctx context.Context, req *oas.ExposurePutExposureBoxIPSettingsReq) (*oas.ExposurePutExposureBoxIPSettingsOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	b, err := h.svc.SaveSettings(ctx, user, req.Auto, req.IntervalMin)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePutExposureBoxIPSettingsOK](b)
}

// ExposureDeleteExposureBoxIPIgnoredIP implements exposure_delete_exposure_box_ip_ignored_ip: Restore (admin). It only
// lets detection add the IP again.
func (h *ExposureHandlers) ExposureDeleteExposureBoxIPIgnoredIP(ctx context.Context, params oas.ExposureDeleteExposureBoxIPIgnoredIPParams) error {
	user, err := actor(ctx)
	if err != nil {
		return err
	}
	return ToAPIError(h.svc.Restore(ctx, user, params.IP))
}

// ExposureGetExposureGreenbone implements exposure_get_exposure_greenbone: the optional deep scan's state and this box's preflight.
func (h *ExposureHandlers) ExposureGetExposureGreenbone(ctx context.Context) (*oas.ExposureGetExposureGreenboneOK, error) {
	v, err := h.svc.GreenboneSetting(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.ExposureGetExposureGreenboneOK](v)
}

// ExposurePutExposureGreenbone implements exposure_put_exposure_greenbone: turn Greenbone on or off (admin).
func (h *ExposureHandlers) ExposurePutExposureGreenbone(ctx context.Context, req *oas.ExposurePutExposureGreenboneReq) (*oas.ExposurePutExposureGreenboneOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.SetGreenbone(ctx, user, req.Enabled)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePutExposureGreenboneOK](v)
}

// ---- the target tree: the rows of a node ----

// items is the {items} answer of a list.
type items[T any] struct {
	Items []T `json:"items"`
}

// ExposureGetExposureTreeIDScans implements exposure_get_exposure_tree_id_scans (viewer): the runs of the node, newest first.
func (h *ExposureHandlers) ExposureGetExposureTreeIDScans(ctx context.Context, params oas.ExposureGetExposureTreeIDScansParams) (*oas.ExposureGetExposureTreeIDScansOK, error) {
	v, err := h.svc.Scans(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDScansOK](items[ScanView]{v})
}

// ExposureGetExposureScansRunIDReport implements exposure_get_exposure_scans_run_id_report (viewer): the report kept with a scan.
func (h *ExposureHandlers) ExposureGetExposureScansRunIDReport(ctx context.Context, params oas.ExposureGetExposureScansRunIDReportParams) (*oas.ExposureGetExposureScansRunIDReportOK, error) {
	v, err := h.svc.ReportOf(ctx, params.RunID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureScansRunIDReportOK](v)
}

// ExposureGetExposureTreeIDHosts implements exposure_get_exposure_tree_id_hosts (viewer): the names found under the node.
func (h *ExposureHandlers) ExposureGetExposureTreeIDHosts(ctx context.Context, params oas.ExposureGetExposureTreeIDHostsParams) (*oas.ExposureGetExposureTreeIDHostsOK, error) {
	v, err := h.svc.Hosts(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDHostsOK](items[HostView]{v})
}

// ExposureGetExposureTreeIDAddresses implements exposure_get_exposure_tree_id_addresses (viewer): the addresses of the node and its names.
func (h *ExposureHandlers) ExposureGetExposureTreeIDAddresses(ctx context.Context, params oas.ExposureGetExposureTreeIDAddressesParams) (*oas.ExposureGetExposureTreeIDAddressesOK, error) {
	v, err := h.svc.Addresses(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDAddressesOK](items[AddressView]{v})
}

// ExposureGetExposureTreeIDServices implements exposure_get_exposure_tree_id_services (viewer): the services, open and closed.
func (h *ExposureHandlers) ExposureGetExposureTreeIDServices(ctx context.Context, params oas.ExposureGetExposureTreeIDServicesParams) (*oas.ExposureGetExposureTreeIDServicesOK, error) {
	v, err := h.svc.Services(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDServicesOK](items[ServiceView]{v})
}

// ExposureGetExposureTreeIDIssues implements exposure_get_exposure_tree_id_issues (viewer): the issues of every engine.
func (h *ExposureHandlers) ExposureGetExposureTreeIDIssues(ctx context.Context, params oas.ExposureGetExposureTreeIDIssuesParams) (*oas.ExposureGetExposureTreeIDIssuesOK, error) {
	v, err := h.svc.Issues(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDIssuesOK](items[IssueView]{v})
}

// ExposureGetExposureIssuesExploited implements exposure_get_exposure_issues_exploited (viewer): the open issues that name a CVE an
// exploited list names now, for Home and the band of Findings.
func (h *ExposureHandlers) ExposureGetExposureIssuesExploited(ctx context.Context) (*oas.ExposureGetExposureIssuesExploitedOK, error) {
	v, err := h.svc.ExploitedIssues(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureIssuesExploitedOK](v)
}

// ExposurePostExposureTreeIDScan implements exposure_post_exposure_tree_id_scan (operator): Scan now queues a run of the node; 202 with
// the scan. The refusals are the scan gate's (proof, consent, switches).
func (h *ExposureHandlers) ExposurePostExposureTreeIDScan(ctx context.Context, req oas.OptExposurePostExposureTreeIDScanReq, params oas.ExposurePostExposureTreeIDScanParams) (*oas.ExposurePostExposureTreeIDScanAccepted, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	who := Actor{ID: p.ID, Email: p.Email, Admin: p.Role == routes.Admin}
	run, err := h.svc.StartScan(ctx, who, params.ID, req.Value.NoticeVersion.Value)
	if err != nil {
		return nil, ToAPIError(err)
	}
	v, err := h.svc.scanView(ctx, run.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureTreeIDScanAccepted](v)
}

// ExposureGetExposureTree implements exposure_get_exposure_tree (viewer): every target as a node of the tree, with the box-IP settings,
// the Ignored list and the gateway.
func (h *ExposureHandlers) ExposureGetExposureTree(ctx context.Context) (*oas.ExposureGetExposureTreeOK, error) {
	v, err := h.svc.Tree(ctx)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeOK](v)
}

// ExposurePostExposureTree implements exposure_post_exposure_tree (admin): add a domain (under its nearest parent, with its scope) or a
// typed public IP.
func (h *ExposureHandlers) ExposurePostExposureTree(ctx context.Context, req *oas.ExposurePostExposureTreeReq) (*oas.ExposurePostExposureTreeCreated, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.AddNode(ctx, user, NewNode{Kind: Kind(req.Kind.Value), Value: req.Value, Scope: ScopeMode(req.ScopeMode.Value)})
	if err != nil {
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, v.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureTreeCreated](n)
}

// ExposureGetExposureTreeID implements exposure_get_exposure_tree_id (viewer): one node.
func (h *ExposureHandlers) ExposureGetExposureTreeID(ctx context.Context, params oas.ExposureGetExposureTreeIDParams) (*oas.ExposureGetExposureTreeIDOK, error) {
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureGetExposureTreeIDOK](n)
}

// ExposurePatchExposureTreeID implements exposure_patch_exposure_tree_id (admin): the scope, the switch and the chosen names.
func (h *ExposureHandlers) ExposurePatchExposureTreeID(ctx context.Context, req *oas.ExposurePatchExposureTreeIDReq, params oas.ExposurePatchExposureTreeIDParams) (*oas.ExposurePatchExposureTreeIDOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var e NodeEdit
	if req.ScopeMode.Set {
		m := ScopeMode(req.ScopeMode.Value)
		e.Scope = &m
	}
	if req.Enabled.Set {
		on := req.Enabled.Value
		e.Enabled = &on
	}
	if req.Selected != nil {
		sel := req.Selected
		e.Selected = &sel
	}
	if _, err := h.svc.EditNode(ctx, user, params.ID, e); err != nil {
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePatchExposureTreeIDOK](n)
}

// ExposureDeleteExposureTreeID implements exposure_delete_exposure_tree_id (admin): the node goes with its rows, consents and schedule; its
// children move up. ?ignore=true also puts an IP on the Ignored list.
func (h *ExposureHandlers) ExposureDeleteExposureTreeID(ctx context.Context, params oas.ExposureDeleteExposureTreeIDParams) error {
	user, err := actor(ctx)
	if err != nil {
		return err
	}
	ignore := params.Ignore.Set && params.Ignore.Value == oas.ExposureDeleteExposureTreeIDIgnoreTrue
	return ToAPIError(h.svc.Remove(ctx, user, params.ID, ignore))
}

// ExposurePostExposureTreeIDVerify implements exposure_post_exposure_tree_id_verify (operator): check the ownership proof now.
func (h *ExposureHandlers) ExposurePostExposureTreeIDVerify(ctx context.Context, params oas.ExposurePostExposureTreeIDVerifyParams) (*oas.ExposurePostExposureTreeIDVerifyOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	r, err := h.svc.Verify(ctx, user, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureTreeIDVerifyOK](struct {
		Verified bool     `json:"verified"`
		Message  string   `json:"message"`
		Node     NodeView `json:"node"`
	}{r.Verified, r.Message, n})
}

// ExposurePutExposureTreeIDDeepSettings implements exposure_put_exposure_tree_id_deep_settings (admin; two-step sign-in to turn the
// denial-of-service checks on): the node's deep-scan settings, whole.
func (h *ExposureHandlers) ExposurePutExposureTreeIDDeepSettings(ctx context.Context, req *oas.ExposurePutExposureTreeIDDeepSettingsReq, params oas.ExposurePutExposureTreeIDDeepSettingsParams) (*oas.ExposurePutExposureTreeIDDeepSettingsOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	e := DeepSettingsEdit{DoS: req.Dos, Logins: req.Logins, WebActive: req.WebActive, DataChange: req.DataChange, OpenVAS: req.Openvas,
		Speed: string(req.Speed), SkipPorts: req.SkipPorts, SkipPaths: req.SkipPaths, ReportEmail: req.ReportEmail}
	if err := h.svc.PutDeepSettings(ctx, Actor{ID: p.ID, Email: p.Email, Admin: p.Role == routes.Admin}, params.ID, e); err != nil {
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePutExposureTreeIDDeepSettingsOK](n)
}

// autoScanBody is the body of PUT /exposure/tree/{id}/auto-scan as the service reads it (the field names are the contract's).
type autoScanBody struct {
	Enabled        bool          `json:"enabled"`
	PausedUntil    *time.Time    `json:"paused_until"`
	Rule           schedule.Rule `json:"rule"`
	Checks         AutoChecks    `json:"checks"`
	RiskAckVersion string        `json:"risk_ack_version"`
}

// ExposurePutExposureTreeIDAutoScan implements exposure_put_exposure_tree_id_auto_scan (admin): the node's automatic scans, their
// schedule and checks in one write. A rule the schedule refuses is 400 with its field, as PUT /schedules/{owner_key} answers it.
func (h *ExposureHandlers) ExposurePutExposureTreeIDAutoScan(ctx context.Context, req *oas.ExposurePutExposureTreeIDAutoScanReq, params oas.ExposurePutExposureTreeIDAutoScanParams) (*oas.ExposurePutExposureTreeIDAutoScanOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("exposure: reading the automatic scans: %w", err)
	}
	var in autoScanBody
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, apierr.Invalid("The automatic scans could not be read: " + err.Error())
	}
	if err := h.svc.PutAutoScan(ctx, Actor{ID: p.ID, Email: p.Email, Admin: p.Role == routes.Admin}, params.ID, AutoScanEdit(in)); err != nil {
		var re *schedule.RuleError
		if errors.As(err, &re) {
			return nil, apierr.Invalid(re.Message).With("field", re.Field)
		}
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePutExposureTreeIDAutoScanOK](n)
}

// ExposureDeleteExposureTreeIDAutoScan implements exposure_delete_exposure_tree_id_auto_scan (admin): the node's automatic scans go.
func (h *ExposureHandlers) ExposureDeleteExposureTreeIDAutoScan(ctx context.Context, params oas.ExposureDeleteExposureTreeIDAutoScanParams) (*oas.ExposureDeleteExposureTreeIDAutoScanOK, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return nil, apierr.Unauthenticated()
	}
	if err := h.svc.DeleteAutoScan(ctx, Actor{ID: p.ID, Email: p.Email, Admin: p.Role == routes.Admin}, params.ID); err != nil {
		return nil, ToAPIError(err)
	}
	n, err := h.svc.Node(ctx, params.ID)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposureDeleteExposureTreeIDAutoScanOK](n)
}

// ExposurePostExposureIssuesHandle implements exposure_post_exposure_issues_handle (operator): handle open issues with one resolution.
func (h *ExposureHandlers) ExposurePostExposureIssuesHandle(ctx context.Context, req *oas.ExposurePostExposureIssuesHandleReq) (*oas.ExposurePostExposureIssuesHandleOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	until := ""
	if req.AcceptedUntil.Set {
		until = req.AcceptedUntil.Value.Format(time.DateOnly)
	}
	r, err := h.svc.HandleIssues(ctx, user, req.Ids, Resolution(req.Resolution), req.Note, until)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureIssuesHandleOK](r)
}

// ExposurePostExposureIssuesReopen implements exposure_post_exposure_issues_reopen (operator): reopen handled issues.
func (h *ExposureHandlers) ExposurePostExposureIssuesReopen(ctx context.Context, req *oas.ExposurePostExposureIssuesReopenReq) (*oas.ExposurePostExposureIssuesReopenOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	r, err := h.svc.ReopenIssues(ctx, user, req.Ids)
	if err != nil {
		return nil, ToAPIError(err)
	}
	return into[oas.ExposurePostExposureIssuesReopenOK](r)
}
