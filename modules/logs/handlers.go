package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/server"
)

// LogsHandlers implements the operations of the logs module: the sources, the events, the retention, the digest and the SIEM
// forwarding. Embed it in the composite handler.
// Roles are enforced by the server pipeline before a handler runs, never here.
//
//nolint:revive // distinct on purpose: it is embedded in cmd/vedette next to inventory.Handlers
type LogsHandlers struct{ svc *Service }

// NewLogsHandlers returns the handlers of svc.
func NewLogsHandlers(svc *Service) *LogsHandlers { return &LogsHandlers{svc: svc} }

// into turns a value of this package into the generated response type of an operation; the generated decoder rejects
// anything that does not fit the OpenAPI schema, so a drift between this code and the contract fails loudly.
func into[T any, P interface {
	*T
	json.Unmarshaler
}](v any) (*T, error) {
	out, err := apijson.Into[T](v)
	if err != nil {
		return nil, fmt.Errorf("logs: %w", err)
	}
	return out, nil
}

func actor(ctx context.Context) (string, error) {
	p, ok := server.PrincipalFrom(ctx)
	if !ok {
		return "", apierr.Unauthenticated()
	}
	return p.Email, nil
}

// LogsGetLogsSources implements logs_get_logs_sources (viewer).
func (h *LogsHandlers) LogsGetLogsSources(ctx context.Context) (*oas.LogsGetLogsSourcesOK, error) {
	v, err := h.svc.Sources(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsSourcesOK](v)
}

// LogsGetLogsUnknownSenders implements logs_get_logs_unknown_senders (operator).
func (h *LogsHandlers) LogsGetLogsUnknownSenders(ctx context.Context) (*oas.LogsGetLogsUnknownSendersOK, error) {
	v, err := h.svc.UnknownSenders(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsUnknownSendersOK](v)
}

// LogsPostLogsUnknownSendersIgnore implements logs_post_logs_unknown_senders_ignore (admin).
func (h *LogsHandlers) LogsPostLogsUnknownSendersIgnore(ctx context.Context, req *oas.LogsPostLogsUnknownSendersIgnoreReq) (*oas.LogsPostLogsUnknownSendersIgnoreOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.svc.IgnoreSender(ctx, user, req.IP, req.Ignore); err != nil {
		return nil, err
	}
	v, err := h.svc.UnknownSenders(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPostLogsUnknownSendersIgnoreOK](v)
}

// LogsPostLogsSources implements logs_post_logs_sources (admin).
func (h *LogsHandlers) LogsPostLogsSources(ctx context.Context, req *oas.LogsPostLogsSourcesReq) (*oas.LogsPostLogsSourcesCreated, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	s, err := h.svc.AddSource(ctx, user, Input{Kind: string(req.Kind), Name: req.Name, SenderIP: req.SenderIP, Proto: string(req.Proto), Port: req.Port, ClientCertSHA256: req.ClientCertSHA256.Or("")})
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPostLogsSourcesCreated](s)
}

// LogsPutLogsSourcesID implements logs_put_logs_sources_id (admin).
func (h *LogsHandlers) LogsPutLogsSourcesID(ctx context.Context, req *oas.LogsPutLogsSourcesIDReq, params oas.LogsPutLogsSourcesIDParams) (*oas.LogsPutLogsSourcesIDOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	s, err := h.svc.UpdateSource(ctx, user, params.ID, Input{Kind: string(req.Kind), Name: req.Name, SenderIP: req.SenderIP, Proto: string(req.Proto), Port: req.Port, ClientCertSHA256: req.ClientCertSHA256.Or("")})
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPutLogsSourcesIDOK](s)
}

// LogsDeleteLogsSourcesID implements logs_delete_logs_sources_id (admin).
func (h *LogsHandlers) LogsDeleteLogsSourcesID(ctx context.Context, params oas.LogsDeleteLogsSourcesIDParams) error {
	user, err := actor(ctx)
	if err != nil {
		return err
	}
	return h.svc.DeleteSource(ctx, user, params.ID)
}

// LogsGetLogsEvents implements logs_get_logs_events (viewer).
func (h *LogsHandlers) LogsGetLogsEvents(ctx context.Context, params oas.LogsGetLogsEventsParams) (*oas.LogsGetLogsEventsOK, error) {
	v, err := h.svc.Events(ctx, EventQuery{Window: string(params.Window), Source: params.Source.Or(""), Q: params.Q.Or(""), Cursor: params.Cursor.Or("")})
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsEventsOK](v)
}

// LogsGetLogsBadConnections implements logs_get_logs_bad_connections (viewer).
func (h *LogsHandlers) LogsGetLogsBadConnections(ctx context.Context, params oas.LogsGetLogsBadConnectionsParams) (*oas.LogsGetLogsBadConnectionsOK, error) {
	num := func(v oas.OptString) int { n, _ := strconv.Atoi(v.Or("0")); return n } // the contract allows digits only
	v, err := h.svc.IocPairs(ctx, IocPairQuery{Window: string(params.Window), Q: params.Q.Or(""), Sort: string(params.Sort.Or("")), Offset: num(params.Offset), Limit: num(params.Limit)})
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsBadConnectionsOK](v)
}

// LogsPutLogsSourcesIDStorage implements logs_put_logs_sources_id_storage (admin).
func (h *LogsHandlers) LogsPutLogsSourcesIDStorage(ctx context.Context, req *oas.LogsPutLogsSourcesIDStorageReq, params oas.LogsPutLogsSourcesIDStorageParams) (*oas.LogsPutLogsSourcesIDStorageOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in := Policy{SaveLines: req.SaveLines, KeepHours: int(req.KeepHours)}
	if v, ok := req.MaxBytes.Get(); ok {
		n := int64(v)
		in.MaxBytes = &n
	}
	got, err := h.svc.SetPolicy(ctx, user, params.ID, in)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPutLogsSourcesIDStorageOK](got)
}

// LogsPutLogsStorageLimit implements logs_put_logs_storage_limit (admin).
func (h *LogsHandlers) LogsPutLogsStorageLimit(ctx context.Context, req *oas.LogsPutLogsStorageLimitReq) (*oas.LogsPutLogsStorageLimitOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var want *int64
	if v, ok := req.MaxBytes.Get(); ok {
		n := int64(v)
		want = &n
	}
	got, err := h.svc.SetStorageLimit(ctx, user, want)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPutLogsStorageLimitOK](struct {
		MaxBytes *int64 `json:"max_bytes"`
	}{got})
}

// LogsGetLogsDigest implements logs_get_logs_digest (viewer).
func (h *LogsHandlers) LogsGetLogsDigest(ctx context.Context) (*oas.LogsGetLogsDigestOK, error) {
	v, err := h.svc.Digest(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsDigestOK](v)
}

// LogsGetLogsSiem implements logs_get_logs_siem (admin).
func (h *LogsHandlers) LogsGetLogsSiem(ctx context.Context) (*oas.LogsGetLogsSiemOK, error) {
	v, err := h.svc.Siem(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsSiemOK](v)
}

// LogsPutLogsSiem implements logs_put_logs_siem (admin).
func (h *LogsHandlers) LogsPutLogsSiem(ctx context.Context, req *oas.LogsPutLogsSiemReq) (*oas.LogsPutLogsSiemOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	in := SiemInput{Enabled: req.Enabled, Format: string(req.Format), Host: req.Host, Port: req.Port, Proto: string(req.Proto), URL: req.URL, Secret: req.Secret.Or("")}
	for _, e := range req.Events {
		in.Events = append(in.Events, string(e))
	}
	v, err := h.svc.SetSiem(ctx, user, in)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPutLogsSiemOK](v)
}

// LogsPostLogsSiemTest implements logs_post_logs_siem_test (admin).
func (h *LogsHandlers) LogsPostLogsSiemTest(ctx context.Context) (*oas.LogsPostLogsSiemTestOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.TestSiem(ctx, user)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPostLogsSiemTestOK](v)
}

// LogsGetLogsActivity implements logs_get_logs_activity (viewer).
func (h *LogsHandlers) LogsGetLogsActivity(ctx context.Context, params oas.LogsGetLogsActivityParams) (*oas.LogsGetLogsActivityOK, error) {
	num := func(v oas.OptString) int { n, _ := strconv.Atoi(v.Or("0")); return n } // the contract allows digits only
	v, err := h.svc.Activity(ctx, ActivityQuery{Window: string(params.Window), Type: string(params.Type.Or("")), Source: params.Source.Or(""), Story: params.Story.Or(""),
		Q: params.Q.Or(""), Offset: num(params.Offset), Limit: num(params.Limit)})
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsActivityOK](v)
}

// LogsPostLogsActivityIDNotUs implements logs_post_logs_activity_id_not_us (operator).
func (h *LogsHandlers) LogsPostLogsActivityIDNotUs(ctx context.Context, params oas.LogsPostLogsActivityIDNotUsParams) error {
	user, err := actor(ctx)
	if err != nil {
		return err
	}
	return h.svc.NotUs(ctx, user, params.ID)
}

// LogsGetLogsLines implements logs_get_logs_lines (viewer).
func (h *LogsHandlers) LogsGetLogsLines(ctx context.Context, params oas.LogsGetLogsLinesParams) (*oas.LogsGetLogsLinesOK, error) {
	v, err := h.svc.Lines(ctx, params.Refs)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsLinesOK](struct {
		Items []Event `json:"items"`
	}{v})
}

// LogsGetLogsKnown implements logs_get_logs_known (viewer).
func (h *LogsHandlers) LogsGetLogsKnown(ctx context.Context) (*oas.LogsGetLogsKnownOK, error) {
	v, err := h.svc.Known(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsKnownOK](struct {
		Items []KnownItem `json:"items"`
	}{v})
}

// LogsDeleteLogsKnownID implements logs_delete_logs_known_id (operator).
func (h *LogsHandlers) LogsDeleteLogsKnownID(ctx context.Context, params oas.LogsDeleteLogsKnownIDParams) error {
	user, err := actor(ctx)
	if err != nil {
		return err
	}
	return h.svc.ForgetKnown(ctx, user, params.ID)
}

// LogsGetLogsLearned implements logs_get_logs_learned (viewer).
func (h *LogsHandlers) LogsGetLogsLearned(ctx context.Context) (*oas.LogsGetLogsLearnedOK, error) {
	v, err := h.svc.LearnedWaiting(ctx)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsLearnedOK](struct {
		Items []LearnedWaits `json:"items"`
	}{v})
}

// LogsGetLogsSourcesIDLearned implements logs_get_logs_sources_id_learned (viewer).
func (h *LogsHandlers) LogsGetLogsSourcesIDLearned(ctx context.Context, params oas.LogsGetLogsSourcesIDLearnedParams) (*oas.LogsGetLogsSourcesIDLearnedOK, error) {
	v, err := h.svc.Learned(ctx, params.ID)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsGetLogsSourcesIDLearnedOK](v)
}

// LogsPostLogsSourcesIDLearned implements logs_post_logs_sources_id_learned (admin).
func (h *LogsHandlers) LogsPostLogsSourcesIDLearned(ctx context.Context, req *oas.LogsPostLogsSourcesIDLearnedReq, params oas.LogsPostLogsSourcesIDLearnedParams) (*oas.LogsPostLogsSourcesIDLearnedOK, error) {
	user, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.svc.DecideLearned(ctx, user, params.ID, string(req.Do), req.Rules)
	if err != nil {
		return nil, err
	}
	return into[oas.LogsPostLogsSourcesIDLearnedOK](v)
}
