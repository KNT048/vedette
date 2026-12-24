package mcpserver

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

type onSwitch struct{}

func (onSwitch) Enabled(string) bool { return true }

// A listener that stops by itself is reported as not listening and is opened again.
func TestADeadListenerIsOpenedAgain(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Service{log: slog.New(slog.NewTextHandler(io.Discard, nil)), mods: onSwitch{}, listen: netip.MustParseAddrPort("127.0.0.1:0"), retry: time.Hour}
	s.Follow(ctx, func(func(string, bool)) {})
	defer s.Stop(ctx)
	wait := func(want bool) error {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			listening, err := s.Listening()
			if listening == want {
				return err
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	if err := wait(true); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	_ = ln.Close()
	if err := wait(false); err == nil {
		t.Fatal("the status does not say why it is not listening")
	}
	if p, _, _ := s.HealthChecks()[0].Run(ctx); len(p) != 1 {
		t.Fatalf("check = %v", p)
	}
	s.mu.Lock()
	again := s.again
	s.mu.Unlock()
	again() // what the retry delay would run
	if err := wait(true); err != nil {
		t.Fatal(err)
	}
	if p, _, _ := s.HealthChecks()[0].Run(ctx); len(p) != 0 {
		t.Fatalf("check after the restart = %v", p)
	}
}
