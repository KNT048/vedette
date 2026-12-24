package core

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/server"
)

const (
	healthPageRows    = 50
	healthMaxRows     = 200
	healthExportRows  = 25_000 // more than the episodes the log keeps
	healthExportTitle = "opened,ended,end_reason,level,area,code,title,object,detail,devices"
)

type healthDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type healthProblem struct {
	ID         string         `json:"id"`
	Code       string         `json:"code"`
	Area       string         `json:"area"`
	Level      string         `json:"level"`
	Title      string         `json:"title"`
	Meaning    string         `json:"meaning"`
	Action     string         `json:"action"`
	Object     string         `json:"object"`
	Detail     string         `json:"detail"`
	Link       string         `json:"link"`
	Devices    []healthDevice `json:"devices"`
	Since      time.Time      `json:"since"`
	EndedAt    *time.Time     `json:"ended_at"`
	EndReason  *string        `json:"end_reason"`
	Alert      bool           `json:"alert"`
	IncidentID *string        `json:"incident_id"`
	Sent       *string        `json:"sent"`
}

type healthProblems struct {
	Items     []healthProblem `json:"items"`
	Total     int             `json:"total"`
	Open      healthOpen      `json:"open"`
	CheckedAt *time.Time      `json:"checked_at"`
}

type healthOpen struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type healthLine struct {
	ID      string    `json:"id"`
	Module  string    `json:"module"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
	Error   string    `json:"error"`
	Count   int       `json:"count"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
}

type healthLines struct {
	Items []healthLine `json:"items"`
	Total int          `json:"total"`
}

// notAdmin reports whether the request's user may not see what names people: everyone but an administrator.
func notAdmin(ctx context.Context) bool {
	p, ok := server.PrincipalFrom(ctx)
	return !ok || p.Role != routes.Admin
}

// healthFilter reads the query of the system log. The values of state, level and area were checked against the contract.
func (h *APIHandlers) healthFilter(ctx context.Context, state, level, area, q, from, to string) (health.Filter, error) {
	f := health.Filter{State: state, Level: health.Level(level), Area: health.Area(area), Object: strings.TrimSpace(q), NoAccounts: notAdmin(ctx)}
	if len(f.Object) > auditMaxNeedle {
		return f, apierr.Invalid("The search text is too long (at most 200 characters).")
	}
	if from == "" && to == "" {
		return f, nil
	}
	loc, err := h.orgLocation(ctx)
	if err != nil {
		return f, err
	}
	bound := func(s, code, word string, end bool) (time.Time, error) {
		if s == "" {
			return time.Time{}, nil
		}
		v, ok := parseAuditBound(s, loc, end)
		if !ok {
			return time.Time{}, apierr.New(400, code, "The "+word+" of the range must be a date like 2026-11-09 or a UTC time ending in Z.")
		}
		return time.Parse(tsLayout, v)
	}
	if f.From, err = bound(from, CodeInvalidFrom, "start", false); err != nil {
		return f, err
	}
	f.To, err = bound(to, CodeInvalidTo, "end", true)
	return f, err
}

func pageOf(offset, limit oas.OptString, rows, most int) (skip, n int) {
	n = rows
	if v, err := strconv.Atoi(limit.Or("")); err == nil && v > 0 {
		n = min(v, most)
	}
	if v, err := strconv.Atoi(offset.Or("")); err == nil && v > 0 {
		skip = v
	}
	return skip, n
}

func orNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func problemView(e health.Episode) healthProblem {
	p := healthProblem{ID: e.ID, Code: string(e.Entry.Code), Area: string(e.Entry.Area), Level: string(e.Level), Title: e.Entry.Title,
		Meaning: e.Entry.Meaning, Action: e.Entry.Action, Object: e.Object, Detail: e.Detail, Link: e.Link, Devices: []healthDevice{},
		Since: e.Since, Alert: e.Entry.Alert, IncidentID: orNil(e.IncidentID), EndReason: orNil(string(e.EndReason))}
	for _, d := range e.Devices {
		p.Devices = append(p.Devices, healthDevice(d))
	}
	if !e.Ended.IsZero() {
		p.EndedAt = &e.Ended
		return p
	}
	switch e.SendState {
	case health.SendDelivered, health.SendPending, health.SendFailed, health.SendWithheld:
		p.Sent = orNil(string(e.SendState))
	}
	return p
}

// CoreGetCoreHealthProblems implements GET /core/health/problems (viewer): a page of the system log.
func (h *APIHandlers) CoreGetCoreHealthProblems(ctx context.Context, params oas.CoreGetCoreHealthProblemsParams) (*oas.CoreGetCoreHealthProblemsOK, error) {
	f, err := h.healthFilter(ctx, string(params.State.Or("")), string(params.Level.Or("")), string(params.Area.Or("")), params.Q.Or(""), params.From.Or(""), params.To.Or(""))
	if err != nil {
		return nil, err
	}
	skip, limit := pageOf(params.Offset, params.Limit, healthPageRows, healthMaxRows)
	list, total, err := health.List(ctx, h.db, f, skip, limit)
	if err != nil {
		return nil, fmt.Errorf("core: system log: %w", err)
	}
	open, err := health.OpenCounts(ctx, h.db, f.NoAccounts)
	if err != nil {
		return nil, fmt.Errorf("core: system log: %w", err)
	}
	ran, err := health.ChecksRanAt(ctx, h.db)
	if err != nil {
		return nil, fmt.Errorf("core: system log: %w", err)
	}
	out := healthProblems{Items: make([]healthProblem, len(list)), Total: total,
		Open: healthOpen{Critical: open[health.Critical], High: open[health.High], Medium: open[health.Medium], Low: open[health.Low]}}
	for i, e := range list {
		out.Items[i] = problemView(e)
	}
	if !ran.IsZero() {
		out.CheckedAt = &ran
	}
	return encode[oas.CoreGetCoreHealthProblemsOK](out)
}

// CoreGetCoreHealthProblemsExport implements GET /core/health/problems/export (admin): the matching problems as CSV. The
// download is a row of core_audit, written first.
func (h *APIHandlers) CoreGetCoreHealthProblemsExport(ctx context.Context, params oas.CoreGetCoreHealthProblemsExportParams) (oas.CoreGetCoreHealthProblemsExportOK, error) {
	none := oas.CoreGetCoreHealthProblemsExportOK{}
	c, err := h.caller(ctx)
	if err != nil {
		return none, err
	}
	f, err := h.healthFilter(ctx, string(params.State.Or("")), string(params.Level.Or("")), string(params.Area.Or("")), params.Q.Or(""), params.From.Or(""), params.To.Or(""))
	if err != nil {
		return none, err
	}
	err = h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		return h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "health.export", Target: "system log", Detail: "csv"})
	})
	if err != nil {
		return none, err
	}
	list, _, err := health.List(ctx, h.db, f, 0, healthExportRows)
	if err != nil {
		return none, fmt.Errorf("core: system log: %w", err)
	}
	buf := bytes.NewBufferString(auditExportBOM + healthExportTitle + "\r\n")
	for _, e := range list {
		ended := ""
		if !e.Ended.IsZero() {
			ended = e.Ended.Format(tsLayout)
		}
		names := make([]string, len(e.Devices))
		for i, d := range e.Devices {
			names[i] = d.Name
		}
		cells := []string{e.Opened.Format(tsLayout), ended, string(e.EndReason), string(e.Level), string(e.Entry.Area), string(e.Entry.Code),
			e.Entry.Title, e.Object, e.Detail, strings.Join(names, "; ")}
		for i := range cells {
			cells[i] = csvCell(cells[i])
		}
		buf.WriteString(strings.Join(cells, ",") + "\r\n")
	}
	if x, ok := server.ExchangeFrom(ctx); ok {
		x.W.Header().Set("Content-Disposition", `attachment; filename="vedette-system-log.csv"`)
		x.W.Header().Set("Cache-Control", "no-store")
		x.SetContentType("text/csv; charset=utf-8")
	}
	return oas.CoreGetCoreHealthProblemsExportOK{Data: buf}, nil
}

// CoreGetCoreHealthLines implements GET /core/health/lines (admin): the folded technical warnings and errors.
func (h *APIHandlers) CoreGetCoreHealthLines(ctx context.Context, params oas.CoreGetCoreHealthLinesParams) (*oas.CoreGetCoreHealthLinesOK, error) {
	f := health.LineFilter{Module: params.Module.Or(""), Level: string(params.Level.Or("")), Text: strings.TrimSpace(params.Q.Or(""))}
	if len(f.Text) > auditMaxNeedle || len(f.Module) > auditMaxNeedle {
		return nil, apierr.Invalid("The search text is too long (at most 200 characters).")
	}
	skip, limit := pageOf(params.Offset, params.Limit, healthPageRows, healthMaxRows)
	list, total, err := health.Lines(ctx, h.db, f, skip, limit)
	if err != nil {
		return nil, fmt.Errorf("core: technical lines: %w", err)
	}
	out := healthLines{Items: make([]healthLine, len(list)), Total: total}
	for i, l := range list {
		out.Items[i] = healthLine{ID: l.ID, Module: l.Module, Level: l.Level, Message: l.Message, Error: l.Error, Count: l.Count, FirstAt: l.FirstAt, LastAt: l.LastAt}
	}
	return encode[oas.CoreGetCoreHealthLinesOK](out)
}
