package capture

// The capture's hot path measured whole: frames from a source through the reader, the Engine and the flushes of a Runner, until
// a recording of b.N frames ends. Deterministic input (no live card), so two builds compare on one machine with benchstat.

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/knt048/vedette/core/linkclass"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// spanMix is a busy SPAN port: the SPAN fixture (DNS queries and answers, TLS hellos, HTTP requests, flows, the box's own traffic)
// and ARP, played again and again at 20,000 frames a second (100 Mbps at ~600 B a frame), each pass from other client ports so
// that flows keep starting.
func spanMix(n int) []Packet {
	base := pktgen.SpanMetadata()
	base = append(base, pktgen.Frame{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)})
	out := make([]Packet, 0, n)
	for i := 0; len(out) < n; i++ {
		f := base[i%len(base)]
		d := append([]byte(nil), f.Data...)
		if len(d) >= 14+20+4 && d[12] == 0x08 && d[13] == 0x00 && (d[23] == 6 || d[23] == 17) && d[14]&0x0f == 5 {
			pass := uint16(i / len(base)) //nolint:gosec // wraps on purpose
			sp := uint16(d[34])<<8 | uint16(d[35])
			if sp >= 1024 { // a client port: a new one each pass
				sp = 1024 + (sp+pass)%60000
				binary.BigEndian.PutUint16(d[34:36], sp)
			}
		}
		out = append(out, Packet{At: pktgen.T0.Add(time.Duration(len(out)) * 50 * time.Microsecond), Data: d})
	}
	return out
}

// endingSource plays frames and then ends like a recording, closing done.
type endingSource struct {
	frames []Packet
	i      int
	done   chan struct{}
	once   *sync.Once
}

func (s *endingSource) Next(ctx context.Context) (Packet, error) {
	if err := ctx.Err(); err != nil {
		return Packet{}, err
	}
	if s.i < len(s.frames) {
		s.i++
		return s.frames[s.i-1], nil
	}
	s.once.Do(func() { close(s.done) })
	return Packet{}, io.EOF
}

func (s *endingSource) Close() error { return nil }

// benchCapture runs a Runner on the SPAN card until the recording of b.N frames ends. opt adds to its Config.
func benchCapture(b *testing.B, opt func(*Config, int)) {
	b.Helper()
	frames := spanMix(b.N)
	done := make(chan struct{})
	link := newFakeLink()
	served := false
	var mu sync.Mutex
	link.config = func(ctx context.Context, _ string, _ time.Duration) (sensorlink.ConfigReply, error) {
		mu.Lock()
		first := !served
		served = true
		mu.Unlock()
		if first {
			return sensorlink.ConfigReply{ETag: `"1"`, Config: sensorlink.Config{Interface: "eth1", Span: true,
				Extract: sensorlink.Extract{DNS: true, SNI: true, HTTP: true, Flows: true}, Filters: []sensorlink.Filter{}}}, nil
		}
		<-ctx.Done()
		return sensorlink.ConfigReply{}, ctx.Err()
	}
	cfg := Config{Link: link, Version: "1.0.0",
		Interfaces: func(context.Context) ([]Interface, error) {
			return []Interface{{Kind: linkclass.Ethernet, Name: "eth0", MAC: pktgen.Box.String(), Link: true, Addresses: []netip.Prefix{netip.PrefixFrom(pktgen.BoxIP, 24)}},
				{Kind: linkclass.Ethernet, Name: "eth1", MAC: "02:00:00:00:00:02", Link: true}}, nil
		},
		Open: func(string) (Source, error) {
			return &endingSource{frames: frames, done: done, once: &sync.Once{}}, nil
		},
	}
	if opt != nil {
		opt(&cfg, b.N)
	}
	r, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(b.Context())
	ran := make(chan error, 1)
	b.ReportAllocs()
	b.ResetTimer()
	go func() { ran <- r.Run(ctx) }()
	<-done
	b.StopTimer()
	cancel()
	if err := <-ran; err != nil {
		b.Fatal(err)
	}
}

// BenchmarkCaptureSpan is the SPAN card alone: the path every SPAN box runs.
func BenchmarkCaptureSpan(b *testing.B) { benchCapture(b, nil) }
