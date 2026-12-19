package sensorpassive_test

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/knt048/vedette/modules/sensor-passive/capture"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

// Core takes everything the engine sends (INV-5): every observation the parsers make from the LAN fixture and from the real recording
// of a LAN goes through the link and core's item check (checkItem: field, value, the confidence scale of MaxConfidence) and none is
// rejected, so a parser never emits a kind or a value core drops. Each recording's typed devices are waited for (the Windows
// computers' pc of INV-16 among them), then nothing may have been rejected.
func TestEveryObservationTheEngineSendsIsTakenByCore(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		frames []pktgen.Frame
		kinds  map[string]string // MAC → the type its frames give
	}{
		"LAN fixture": {pktgen.LANDiscovery(), map[string]string{pktgen.PC.String(): "pc", pktgen.Printer.String(): "printer",
			pktgen.Router.String(): "router", pktgen.Switch.String(): "switch"}},
		"real recording": {realRecording(t), map[string]string{"5c:60:ba:00:04:7a": "pc", "40:8d:5c:00:03:5e": "pc", "e0:2e:0b:00:05:8a": "pc",
			"3c:8a:b0:00:08:80": "switch", "4c:d5:77:00:0b:f2": "printer", "d0:ea:11:00:01:86": "router"}},
	} {
		e := newEnv(t, map[string][]pktgen.Frame{"eth0": c.frames}, false)
		e.setInterface("eth0", false)
		stop := e.run()
		for mac, kind := range c.kinds {
			waitFor(t, name+": the type of "+mac, func() bool { d := e.device(mac); return d != nil && d.Kind == kind })
		}
		stop()
		for _, k := range []string{"observation_rejected", "observation_failed", "says_rejected", "upnp_rejected"} {
			if n := e.svc.Drops()[k]; n != 0 {
				t.Errorf("%s: core rejected %d (%s)", name, n, k)
			}
		}
	}
}

// realRecording is the real recording of a LAN (testdata/discovery-real.pcap) as frames from pktgen.T0 on.
func realRecording(t *testing.T) []pktgen.Frame {
	t.Helper()
	src, err := capture.OpenFile("testdata/discovery-real.pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	var out []pktgen.Frame
	var first time.Time
	for {
		p, err := src.Next(context.Background())
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if first.IsZero() {
			first = p.At
		}
		out = append(out, pktgen.Frame{At: pktgen.T0.Add(p.At.Sub(first)), Data: append([]byte(nil), p.Data...)})
	}
}
