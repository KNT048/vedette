package main

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/findings"
)

// An issue of a public target reaches findings through the port as findings states it, a person's handling from Findings lands in
// exposure's own rows (with exposure's own errors), and the exposure module being off reads nothing.
func TestPublicIssuesPortCarriesExposureToFindings(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	s.setModule("exposure", true)
	ctx := t.Context()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	err := s.d.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exp_target (id, kind, value, origin, method, token, verified_at, created_at)
			VALUES ('xt-1', 'ip', '203.0.113.10', 'box', 'box_egress', '', ?, ?)`, now, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO exp_issue (id, target_id, engine, key, title, severity, cves, detail, state, first_seen, last_seen, last_run_id)
			VALUES ('xi-1', 'xt-1', 'match', 'CVE-2024-4577', 'PHP-CGI', 'critical', '["CVE-2024-4577"]',
			'{"match":{"basis":"version","product":"PHP","version":"8.3.7","fixed_in":"8.3.8","cpe":"a:php:php","fix":{"kind":"update","version":"8.3.8","channel":"public"}}}',
			'open', ?, ?, 'run-1')`, now, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var src findings.PublicSource = publicIssues{d: *s.d}
	got, err := src.Issues(ctx)
	if err != nil || len(got) != 1 {
		t.Fatalf("issues: %+v %v", got, err)
	}
	x := got[0]
	if x.ID != "xi-1" || x.Target.Value != "203.0.113.10" || x.Target.Kind != "ip" || x.Host != "203.0.113.10" || x.Engine != "match" || x.CPE != "a:php:php" ||
		x.Fix == nil || *x.Fix != (findings.Fix{Kind: findings.FixUpdate, Version: "8.3.8", Channel: findings.ChannelPublic}) || !x.Strong || x.State != findings.PublicOpen {
		t.Fatalf("the issue as findings reads it: %+v", x)
	}

	_, err = src.Handle(ctx, []string{"xi-1"}, findings.ResolutionFalsePositive, "", time.Time{}, "ana@acme.example")
	if ae, ok := errors.AsType[*apierr.Error](err); !ok || ae.Status != exposure.ErrNoteRequired.HTTP || ae.Code != exposure.ErrNoteRequired.Code {
		t.Fatalf("exposure's error keeps its status and code as an API error: %v", err)
	}
	until := time.Now().UTC().AddDate(0, 0, 10).Truncate(24 * time.Hour)
	if n, err := src.Handle(ctx, []string{"xi-1", "xi-none"}, findings.ResolutionAccepted, "a partner needs it", until, "ana@acme.example"); err != nil || n != 1 {
		t.Fatalf("handle: %d %v", n, err)
	}
	if got, _ = src.Issues(ctx); got[0].State != findings.PublicHandled || got[0].Resolution != findings.ResolutionAccepted || !got[0].AcceptedUntil.Equal(until) {
		t.Fatalf("handled: %+v", got[0])
	}
	if n, err := src.Reopen(ctx, []string{"xi-1"}, "ana@acme.example"); err != nil || n != 1 {
		t.Fatalf("reopen: %d %v", n, err)
	}

	s.setModule("exposure", false)
	if got, err := src.Issues(ctx); got != nil || err != nil {
		t.Fatalf("module off: %+v %v", got, err)
	}
}
