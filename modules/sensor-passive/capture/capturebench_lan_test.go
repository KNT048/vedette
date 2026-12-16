package capture

import (
	"testing"
	"time"

	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// BenchmarkCaptureSpanWithLan is the SPAN card with the discovery card read beside it into the same Engine, at the rate the box's
// LAN card was measured at (about 7 frames a second against 20,000 on the SPAN card) and at 1,000 a second: ns per SPAN frame.
func BenchmarkCaptureSpanWithLan(b *testing.B) {
	for _, c := range []struct {
		name string
		per  float64 // LAN frames per SPAN frame
	}{{"lan=7fps", 7.0 / 20000}, {"lan=1000fps", 1000.0 / 20000}} {
		b.Run(c.name, func(b *testing.B) {
			benchCapture(b, func(cfg *Config, n int) {
				fixture := lanFrames()
				lan := make([]Packet, 0, int(float64(n)*c.per)+1)
				for i := range cap(lan) {
					f := fixture[i%len(fixture)]
					lan = append(lan, Packet{At: pktgen.T0.Add(time.Duration(i) * time.Second / 1000), Data: f.Data})
				}
				g := &fakeGroup{}
				cfg.Join = g.join
				cfg.OpenLAN = func(string) (Source, error) { return &idleAfter{owner: &recSource{}, frames: lan}, nil }
			})
		})
	}
}
