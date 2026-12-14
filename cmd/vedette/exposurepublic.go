package main

import (
	"context"
	"errors"
	"time"

	"github.com/knt048/vedette/core/apierr"

	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
)

// publicIssues is findings' PublicSource: External exposure's issues of the public targets, read at every computation of the lists and
// Home, and a person's handling of them handed back (findings imports no exposure). The exposure module off reads nothing.
type publicIssues struct{ d deps }

func (p publicIssues) on() bool { return p.d.Reg == nil || p.d.Reg.Enabled(exposure.ModuleID) }

func (p publicIssues) Issues(ctx context.Context) ([]findings.PublicIssue, error) {
	if !p.on() {
		return nil, nil
	}
	rows, err := exposureService(p.d).PublicIssues(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]findings.PublicIssue, 0, len(rows))
	for _, r := range rows {
		x := findings.PublicIssue{ID: r.ID, ServiceID: r.ServiceID, Host: r.Host, Port: r.Port, Engine: string(r.Engine), CVEs: r.CVEs, Title: r.Title,
			Target: findings.PublicTarget{ID: r.Target.ID, Value: r.Target.Value, Kind: r.Target.Kind, Parent: r.Target.Parent, ParentValue: r.Target.ParentValue},
			Basis:  r.Basis, Backport: r.Backport, QoD: r.QoD, Strong: r.Strong, CPE: r.CPE, Product: r.Product, Version: r.Version, FixedIn: r.FixedIn,
			State: r.State, Resolution: findings.Resolution(r.Resolution), ResolvedBy: r.ResolvedBy, ResolvedAt: r.ResolvedAt, Note: r.Note,
			AcceptedUntil: r.AcceptedUntil, FirstSeen: r.FirstSeen, OpenedAt: r.OpenedAt, LastSeen: r.LastSeen}
		if r.Fix != nil {
			x.Fix = &findings.Fix{Kind: findings.FixKind(r.Fix.Kind), Version: r.Fix.Version, Channel: findings.FixChannel(r.Fix.Channel)}
		}
		out = append(out, x)
	}
	return out, nil
}

func (p publicIssues) Handle(ctx context.Context, ids []string, res findings.Resolution, note string, until time.Time, by string) (int, error) {
	day := ""
	if !until.IsZero() {
		day = until.Format(time.DateOnly)
	}
	r, err := exposureService(p.d).HandleIssues(ctx, by, ids, exposure.Resolution(res), note, day)
	return r.Handled, publicErr(err)
}

func (p publicIssues) Reopen(ctx context.Context, ids []string, by string) (int, error) {
	r, err := exposureService(p.d).ReopenIssues(ctx, by, ids)
	return r.Reopened, publicErr(err)
}

// publicErr is exposure's error as the API answers it: an exposure API error (a note required, a day out of range, too many issues)
// keeps its status, code and message through findings' handlers, which know only their own and core's API errors; any other error
// stays as it is (a 500).
func publicErr(err error) error {
	if ae, ok := errors.AsType[*exposure.APIError](err); ok {
		return apierr.New(ae.HTTP, ae.Code, ae.Message)
	}
	return err
}
