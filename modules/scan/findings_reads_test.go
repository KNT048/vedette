package scan

import (
	"context"
	"sync"
	"testing"
)

// askRecorder records the device filter of every List call it forwards.
type askRecorder struct {
	Findings
	mu   sync.Mutex
	asks []string
}

func (a *askRecorder) List(ctx context.Context, assetID string) ([]FindingRef, error) {
	a.mu.Lock()
	a.asks = append(a.asks, assetID)
	a.mu.Unlock()
	return a.Findings.List(ctx, assetID)
}

// The reads the rescan job and the target list make of the findings module name what they need. Reading every finding of the box,
// with its whole history, to answer a question about one CVE or to count per device grows with all history ever written.
func TestFindingReadsAreNeverTheWholeBox(t *testing.T) {
	t.Parallel()
	r := newRunEnv(t)
	rec := &askRecorder{Findings: r.findings}
	cfg := r.svc.cfg
	cfg.Findings = rec
	svc, err := r.rebuild(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := r.ctx()
	cases := map[string]func() error{
		"checkCounts": func() error { _, _, err := svc.checkCounts(ctx); return err },
		"matchedCVE":  func() error { _, err := svc.matchedCVE(ctx, RunView{}, "CVE-2024-3400"); return err },
		"affected": func() error {
			_, _, _, _, err := svc.affected(ctx, Settings{}, "CVE-2024-3400")
			return err
		},
	}
	for name, run := range cases {
		rec.mu.Lock()
		rec.asks = nil
		rec.mu.Unlock()
		if err := run(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, ask := range rec.asks {
			if ask == "" {
				t.Errorf("%s reads every finding of the box with List(ctx, \"\")", name)
			}
		}
	}
}
