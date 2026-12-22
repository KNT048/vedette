//go:build perf

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/ai/provider"
)

// TestPerfAsk asks a list of questions (VEDETTE_ASK_QUESTIONS, one a line) of a real model over a copy of a filled box database, five at a time, and writes
// each answer with its tokens and its time to VEDETTE_ASK_OUT (JSON). Local only: it costs tokens. The key is read from ANTHROPIC_API_KEY, held in
// memory for the calls and stored nowhere but in the temporary copy, sealed.
func TestPerfAsk(t *testing.T) {
	src, list, out, key := os.Getenv("VEDETTE_PERF_DB"), os.Getenv("VEDETTE_ASK_QUESTIONS"), os.Getenv("VEDETTE_ASK_OUT"), os.Getenv("ANTHROPIC_API_KEY")
	if src == "" || list == "" || out == "" || key == "" {
		t.Skip("set VEDETTE_PERF_DB, VEDETTE_ASK_QUESTIONS, VEDETTE_ASK_OUT and ANTHROPIC_API_KEY")
	}
	model := os.Getenv("VEDETTE_LIVE_MODEL")
	if model == "" {
		model = "claude-sonnet-5-5"
	}
	raw, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ask.db")
	copyFile(t, src, path)
	ctx, log := context.Background(), slog.New(slog.DiscardHandler)
	db, err := store.Open(ctx, path, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateAll(ctx, db, wiredModules()); err != nil {
		t.Fatal(err)
	}
	svc := stackOn(t, db, log, nil).d.AI // the binary's own wiring; it closes db
	p, err := svc.AddProfile(ctx, "test", ai.ProfileInput{Name: "Live", Kind: "anthropic", APIStyle: provider.StyleAnthropic, BaseURL: "https://api.anthropic.com", Model: model, APIKey: key,
		Location: ai.LocationCloud, MonthlyBudget: 1_000_000})
	if err != nil {
		t.Fatal(err)
	}
	asg := svc.Assignments()
	asg.InternalOnly = false
	asg.Jobs[string(ai.JobAskMyData)] = ai.SlotView{Primary: &p.ID}
	if _, err := svc.SetAssignments(ctx, "test", asg); err != nil {
		t.Fatal(err)
	}
	type row struct {
		Q      string       `json:"q"`
		Sec    float64      `json:"sec"`
		Err    string       `json:"err,omitempty"`
		Answer ai.AskResult `json:"r"`
	}
	var qs []string
	for _, q := range strings.Split(string(raw), "\n") {
		if q = strings.TrimSpace(q); q != "" {
			qs = append(qs, q)
		}
	}
	rows := make([]row, len(qs))
	slot := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for i, q := range qs {
		wg.Go(func() {
			slot <- struct{}{}
			defer func() { <-slot }()
			t0 := time.Now()
			r, err := svc.Ask(ctx, "test", q, "")
			rows[i] = row{Q: q, Sec: time.Since(t0).Seconds(), Answer: r}
			if err != nil {
				rows[i].Err = err.Error()
			}
		})
	}
	wg.Wait()
	b, err := json.MarshalIndent(rows, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
	in, cached, outTok := 0, 0, 0
	_ = db.Reader().QueryRowContext(ctx, `SELECT coalesce(sum(tokens_in),0), coalesce(sum(tokens_cached),0), coalesce(sum(tokens_out),0) FROM ai_activity WHERE profile_id = ?`, p.ID).Scan(&in, &cached, &outTok)
	t.Logf("%d questions: %d tokens in (%d from the cache), %d out", len(qs), in, cached, outTok)
}
