package capture

import (
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
)

// A kernel counter that resets on every read still adds up to a running total.
func TestDropTallyAccumulatesResettingReadings(t *testing.T) {
	t.Parallel()
	var d dropTally
	for i, c := range []struct {
		read uint32
		want uint64
	}{{0, 0}, {3, 3}, {0, 3}, {4, 7}, {1 << 31, 7 + 1<<31}, {1 << 31, 7 + 1<<32}} {
		if got := d.add(c.read); got != c.want {
			t.Fatalf("reading %d: total %d, want %d", i, got, c.want)
		}
	}
}

// kernelSource is a live-like source that reports a kernel drop total once it has no more frames.
type kernelSource struct {
	idleAfter
	drops uint64
}

func (k *kernelSource) KernelDrops() uint64 { return k.drops }

// The total the source reports reaches the counters, survives the end of the session and is carried in the heartbeat.
func TestKernelDropsReachTheHeartbeat(t *testing.T) {
	t.Parallel()
	e := newRunEnv(t, sensorlink.Config{Interface: "eth0", Filters: []sensorlink.Filter{}}, func(c *Config) {
		o := &recSource{frames: lanFrames()}
		c.Open = func(string) (Source, error) {
			return &kernelSource{idleAfter: idleAfter{owner: o, frames: o.frames}, drops: 42}, nil
		}
	})
	e.start(t)
	eventually(t, "kernel_dropped in a heartbeat", func() bool {
		e.link.mu.Lock()
		defer e.link.mu.Unlock()
		return e.link.lastHB != nil && e.link.lastHB.Drops["kernel_dropped"] == 42
	})
}
