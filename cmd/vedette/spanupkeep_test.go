package main

import (
	"log/slog"
	"path/filepath"
	"testing"

	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/core"
)

// The job that sets the saved SPAN card up again exists only where there is a host to ask (core INV-25).
func TestSpanUpkeepJobIsScheduledOnlyWithAHost(t *testing.T) {
	t.Parallel()
	s := newStackWith(t, nil)
	has := func(d deps) (found bool) {
		for _, j := range coreJobs(d) {
			if j.Name == "span-upkeep" {
				found = j.Module == "core" && j.Every == core.SpanUpkeepEvery
			}
		}
		return found
	}
	without := *s.d
	without.Network = nil
	if has(without) {
		t.Fatal("core schedules span-upkeep without a network handler")
	}
	noHost, err := core.NewNetworkHandlers(core.NetworkConfig{DB: s.d.DB, Auth: s.d.Auth, Audit: s.d.Audit, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	without.Network = noHost
	if has(without) {
		t.Fatal("core schedules span-upkeep on an install with no host")
	}
	withHost, err := core.NewNetworkHandlers(core.NetworkConfig{DB: s.d.DB, Auth: s.d.Auth, Audit: s.d.Audit, Log: slog.New(slog.DiscardHandler), Host: hostclient.New(filepath.Join(t.TempDir(), "h.sock"))})
	if err != nil {
		t.Fatal(err)
	}
	with := *s.d
	with.Network = withHost
	if !has(with) {
		t.Fatal("core does not schedule span-upkeep on a box with a host")
	}
}
