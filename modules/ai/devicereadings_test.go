package ai_test

import (
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/ai"
)

// The readings of device texts are kept per text hash, replaced by a newer one, served only for the full hash they were kept under,
// refused when they say cannot tell with values, and forgotten for every text no device keeps.
func TestDeviceReadings_KeptPerTextAndForgotten(t *testing.T) {
	a := newAPI(t)
	ctx := a.ctx()
	h1, h2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	twin := strings.Repeat("a", 32) + strings.Repeat("c", 32) // the same key prefix as h1
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if err := a.svc.KeepDeviceReadings(ctx, []ai.KeptDeviceReading{
		{Hash: h1, Set: "s1", At: at, Maker: "Brother", Model: "DCP-T720DW", Confidence: "high"},
		{Hash: h2, Set: "s2", At: at, CannotTell: true, Confidence: "low"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.svc.KeepDeviceReadings(ctx, []ai.KeptDeviceReading{{Hash: h1, Set: "s3", At: at, Maker: "Brother", Model: "[DCP-T720DW](http://x.example)", Confidence: "medium"}}); err != nil {
		t.Fatal(err)
	}
	got, err := a.svc.DeviceReadings(ctx, []string{h1, h2, twin, "not-a-hash"})
	if err != nil {
		t.Fatal(err)
	}
	if r := got[h1]; len(got) != 2 || r.Set != "s3" || r.Confidence != "medium" || strings.Contains(r.Model, "http") || !r.At.Equal(at) {
		t.Errorf("readings %+v: the newer reading of h1, as plain text, and h2", got)
	}
	if _, ok := got[twin]; ok {
		t.Error("a reading was served for another text that shares its key")
	}
	if err := a.svc.KeepDeviceReadings(ctx, []ai.KeptDeviceReading{{Hash: h2, CannotTell: true, Maker: "Brother", Confidence: "low"}}); err == nil {
		t.Error("cannot tell with a maker was kept")
	}
	if n, err := a.svc.ForgetDeviceReadings(ctx, []string{h1}); err != nil || n != 1 {
		t.Fatalf("forgot %d, %v", n, err)
	}
	if got, _ := a.svc.DeviceReadings(ctx, []string{h1, h2}); len(got) != 1 || got[h1].Maker != "Brother" {
		t.Errorf("after forgetting h2: %+v", got)
	}
}
