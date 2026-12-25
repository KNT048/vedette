package story

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/logs/signature"
)

// BenchmarkStep steps the rows of a busy office: wrong passwords, sign-ins and changes of a few hundred people.
func BenchmarkStep(b *testing.B) {
	s := &site{w: newBox(), e: New(DefaultSettings("e1"))}
	b.ReportAllocs()
	for i := range b.N {
		a := netip.AddrFrom4([4]byte{192, 168, byte(i >> 8 % 3), byte(i)})
		at := time.Duration(i) * 100 * time.Millisecond
		var r Row
		switch i % 5 {
		case 0, 1:
			r = refused(at, "srv", "server", fmt.Sprintf("u%d", i%200), a.String(), 1)
		case 2, 3:
			r = accepted(at, "fw", "admin", fmt.Sprintf("u%d", i%200), a.String(), 0)
		default:
			r = change(at, "fw", signature.EventSettings, fmt.Sprintf("u%d", i%200), a.String(), "ntp")
		}
		r.ID, r.Seq = int64(i+1), int64(i+1)
		if err := s.e.Step(s.w, r, r.At); err != nil {
			b.Fatal(err)
		}
		if i%500 == 499 {
			s.e.Take()
		}
	}
}

// BenchmarkStepFlood is the worst case: every row a new name from a new address, half of them got in.
func BenchmarkStepFlood(b *testing.B) {
	s := &site{w: newBox(), e: New(DefaultSettings("e1"))}
	b.ReportAllocs()
	for i := range b.N {
		a := netip.AddrFrom4([4]byte{byte(60 + i>>16), byte(i >> 8), byte(i), 1})
		at := time.Duration(i) * 36 * time.Millisecond
		r := refused(at, "fw", "vpn", fmt.Sprintf("u%d", i), a.String(), 1)
		if i%2 == 1 {
			r = accepted(at, "srv", "server", fmt.Sprintf("u%d", i), a.String(), 6)
		}
		r.ID, r.Seq = int64(i+1), int64(i+1)
		if err := s.e.Step(s.w, r, r.At); err != nil {
			b.Fatal(err)
		}
		if i%500 == 499 {
			s.e.Take()
		}
	}
}
