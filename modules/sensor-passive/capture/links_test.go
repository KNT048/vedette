package capture

import (
	"sync"

	"github.com/knt048/vedette/core/linkclass"
)

// fakeLinks is LinkFacts over a table. The zero value knows no lower links: every chain is the card itself.
type fakeLinks struct {
	mu     sync.Mutex
	chains map[string][]string // card -> the links under it
	bridge map[string][]string // card -> uplink ports of the bridges in its chain
	upper  map[string]bool
	ovs    map[string]bool
	err    error
	calls  int
}

func (f *fakeLinks) Chain(name string) (linkclass.Chain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return linkclass.Chain{}, f.err
	}
	c := linkclass.Chain{Self: name, Members: f.chains[name], Uplinks: f.bridge[name], Unlistable: f.ovs[name]}
	if len(f.bridge[name]) > 0 {
		c.Bridges = []string{name}
	}
	return c, nil
}

func (f *fakeLinks) HasUpper(name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	return f.upper[name], nil
}

// set changes what the kernel says, between a beat and an ask.
func (f *fakeLinks) set(fn func(f *fakeLinks)) { f.mu.Lock(); fn(f); f.mu.Unlock() }
