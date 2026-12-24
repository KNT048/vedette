package main

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/knt048/vedette/core/health"
)

func TestCertificateAndContainerChecks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	w := &ownerCertWarner{leaf: &x509.Certificate{Raw: []byte("x"), NotAfter: now.Add(31 * 24 * time.Hour)}}
	r := &selfSignedRenewer{}
	reg := health.NewRegistry()
	watch := &startWatch{now: clock}
	for _, c := range append(certChecks(w, r, clock, nil), containerCheck(map[string]*startWatch{"sensor-passive": watch}, func(string) bool { return true })) {
		if err := reg.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	levels := func(name string) []health.Level {
		t.Helper()
		for _, c := range reg.Checks() {
			if c.Name == name {
				p, known, err := c.Run(t.Context())
				if err != nil || !known {
					t.Fatal(known, err)
				}
				out := []health.Level{}
				for _, x := range p {
					if x.Unknown {
						continue
					}
					out = append(out, x.Level)
				}
				return out
			}
		}
		t.Fatal(name)
		return nil
	}
	for _, name := range []string{"core/cert-owner", "core/cert-renew", "core/containers"} {
		if got := levels(name); len(got) != 0 {
			t.Fatalf("%s on an ordinary day: %v", name, got)
		}
	}
	for _, c := range []struct {
		left time.Duration
		want health.Level
	}{{30, health.Medium}, {14, health.High}, {3, health.Critical}, {-1, health.Critical}} {
		w.leaf.NotAfter = now.Add(c.left * 24 * time.Hour)
		if got := levels("core/cert-owner"); len(got) != 1 || got[0] != c.want {
			t.Fatalf("%d days left: %v", c.left, got)
		}
	}
	r.renewals.note(errors.New("disk full"))
	if got := levels("core/cert-renew"); len(got) != 0 {
		t.Fatal("told after one failure")
	}
	r.renewals.note(errors.New("disk full"))
	if got := levels("core/cert-renew"); len(got) != 1 {
		t.Fatal(got)
	}
	r.renewals.note(nil)
	watch.done(errors.New("no unit"), false)
	if got := levels("core/containers"); len(got) != 0 {
		t.Fatal("a first failed start is retried")
	}
	now = now.Add(startGiveUp)
	if got := levels("core/containers"); len(got) != 1 {
		t.Fatal(got)
	}
}
