package jobs_test

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/knt048/vedette/core/jobs"
)

type allOn struct{}

func (allOn) Enabled(string) bool { return true }

func TestRunningReportsTheRunInProgressAndItsLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := jobs.New(slog.New(slog.DiscardHandler), allOn{}, nil)
		done := make(chan struct{})
		for name, limit := range map[string]time.Duration{"own": time.Minute, "default": 0} {
			if err := s.Add(jobs.Job{Module: "core", Name: name, Every: 24 * time.Hour, Limit: limit, Run: func(context.Context) error { <-done; return nil }}); err != nil {
				t.Fatal(err)
			}
		}
		ctx, stop := context.WithCancel(t.Context())
		ran := make(chan struct{})
		started := time.Now()
		go func() { s.Run(ctx); close(ran) }()
		synctest.Wait()
		got := map[string]jobs.Running{}
		for _, r := range s.Running() {
			got[r.Job] = r
		}
		if got["own"].Limit != time.Minute || got["default"].Limit != jobs.DefaultLimit || !got["own"].Since.Equal(started) {
			t.Fatalf("Running = %+v", got)
		}
		close(done)
		synctest.Wait()
		if r := s.Running(); len(r) != 0 {
			t.Fatalf("Running after the runs ended = %+v", r)
		}
		stop()
		<-ran
	})
}
