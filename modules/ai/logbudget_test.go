package ai

import (
	"context"
	"database/sql"
	"testing"
)

// A box without a model starts with 12 million tokens a month; one that had a model before the update keeps its 6 million.

// restarted is the service as the next start of the box builds it.
func (e *engine) restarted() *Service {
	e.t.Helper()
	s, err := New(context.Background(), e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// asBefore makes the database that of a box before the update: no mark that the budget was settled, and no stored setting unless kept.
func (e *engine) asBefore(config string) {
	e.t.Helper()
	ctx := context.Background()
	if err := e.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_setting WHERE key IN ('budget_settled', 'config')`); err != nil || config == "" {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES ('config', ?, '2026-11-01T00:00:00.000Z', 'admin@acme.example')`, config)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestAFreshBoxStartsWithTwelveMillionTokens(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	if got := e.snap.Load().cfg.MonthlyBudget; got != 12_000_000 {
		t.Fatalf("%d", got)
	}
	// a model added later, and a restart, keep it
	e.add("Claude", LocationCloud)
	if s := e.restarted(); s.snap.Load().cfg.MonthlyBudget != 12_000_000 || s.meter.cap != 12_000_000 {
		t.Fatalf("%d", s.snap.Load().cfg.MonthlyBudget)
	}
	if got := e.snap.Load().cfg.researchShare(); got != 25 {
		t.Errorf("research share %d", got)
	}
}

func TestAnUpdatedBoxKeepsItsBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		profile bool
		config  string
		want    int
	}{
		{"a model and nothing stored", true, "", 6_000_000},
		{"no model", false, "", 12_000_000},
		{"a stored budget", true, `{"tier":"med","redact_pii":true,"monthly_budget":150000000,"budget":2000000}`, 2_000_000},
		{"no model, a stored budget", false, `{"tier":"med","redact_pii":true,"monthly_budget":250000}`, 250_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t)
			if tc.profile {
				e.add("Claude", LocationCloud)
			}
			e.asBefore(tc.config)
			first := e.restarted()
			if first.snap.Load().cfg.MonthlyBudget != tc.want || first.meter.cap != tc.want {
				t.Fatalf("at the first start: %d", first.snap.Load().cfg.MonthlyBudget)
			}
			// once: later starts read what is stored, and the rest of the settings stay the defaults
			if s := e.restarted(); s.snap.Load().cfg.MonthlyBudget != tc.want || s.snap.Load().cfg.RunLimit != DefaultRunLimit || !s.snap.Load().cfg.RedactPII {
				t.Fatalf("at the next start: %+v", s.snap.Load().cfg)
			}
		})
	}
}
