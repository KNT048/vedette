package capture

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// The header reader's cost per packet, beside capturebench_test.go: the reject path every TCP payload takes (a TLS record, bulk
// data), and a full read of a bound client's request. Run: go test -run '^$' -bench BenchmarkHeaders -benchmem .

func BenchmarkHeadersReject(b *testing.B) {
	e, _ := newEngine(headersCfg())
	tls := append([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01}, make([]byte, 512)...)
	ip := ipv4{src: pktgen.PCIP, dst: pktgen.WebIP, proto: protoTCP}
	f := frame{src: mac(pktgen.PC), dst: mac(pktgen.Router)}
	b.ReportAllocs()
	for b.Loop() {
		e.readHeaders(f, ip, 50000, 443, tls, pktgen.T0)
	}
}

func BenchmarkHeadersParse(b *testing.B) {
	e, _ := newEngine(headersCfg())
	e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
	req := []byte(httpRequest("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Accept: */*", "Accept-Language: en-US", "Connection: keep-alive"))
	ip := ipv4{src: pktgen.PCIP, dst: pktgen.WebIP, proto: protoTCP}
	f := frame{src: mac(pktgen.PC), dst: mac(pktgen.Router)}
	now := pktgen.T0
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(10 * time.Millisecond) // under the budget of 200 a second
		e.readHeaders(f, ip, 50000, 80, req, now)
	}
}

// BenchmarkHeadersHandle is a whole Engine.Handle of an HTTP request frame on a SPAN card, each from a new client port, with the
// reader on and off: the difference is what the reader adds to a frame it reads.
func BenchmarkHeadersHandle(b *testing.B) {
	for _, on := range []bool{false, true} {
		name := "off"
		if on {
			name = "on"
		}
		b.Run(name, func(b *testing.B) {
			cfg := headersCfg()
			cfg.Extract.Headers = on
			e, _ := newEngine(cfg)
			e.Handle(arpAtTime(pktgen.PC, pktgen.PCIP, 0))
			d := pktgen.TCPFrame(pktgen.Router, pktgen.PC, pktgen.PCIP, pktgen.WebIP, 50000, 80, []byte(httpRequest("Microsoft-CryptoAPI/10.0")))
			now := pktgen.T0
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				i++
				binary.BigEndian.PutUint16(d[34:36], uint16(1024+i%60000))
				now = now.Add(5 * time.Millisecond)
				e.Handle(Packet{At: now, Data: d})
				if i%4096 == 0 {
					e.Drain(now, false)
				}
			}
		})
	}
}
