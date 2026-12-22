package sensoractive

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// swCalls records every software list a scan records, with its scope.
type swCalls struct {
	calls []swCall
}

type swCall struct {
	scope []string
	items []observe.Software
}

func (r *swCalls) Record(context.Context, []observe.Observation) error { return nil }
func (r *swCalls) ReplaceSoftware(_ context.Context, _ observe.AssetHint, _ observe.Source, scope []string, items []observe.Software) error {
	r.calls = append(r.calls, swCall{scope: scope, items: items})
	return nil
}
func (r *swCalls) ReplaceServices(context.Context, observe.AssetHint, observe.Source, observe.ServiceScope, []observe.Service) error {
	return nil
}
func (r *swCalls) AddServices(context.Context, observe.AssetHint, observe.Source, []observe.Service) error {
	return nil
}
func (r *swCalls) PortReadTimes(context.Context, string, observe.Source) (map[int]time.Time, error) {
	return nil, nil
}

// gentleWindows is what a gentle look with titles reads of a Windows PC: no -sV, so no product names, the ports of nmap's top 100 that
// are open (RPC 135, SMB 445, RDP 3389), and rdp-ntlm-info's answer on 3389.
func gentleWindows(version string, ports ...int) host {
	h := host{addr: netip.MustParseAddr("192.168.10.30"), ntlm: ntlmInfo{version: version, port: 3389}}
	for _, p := range ports {
		h.ports = append(h.ports, portInfo{number: p, proto: "tcp"})
	}
	return h
}

// A gentle look with titles of an unknown device that answers RDP's NTLM negotiation with 135 and 445 open records the Windows build
// line (keyed, build without its revision) and replaces only an earlier NTLM reading: the banners of an earlier full scan stay. The
// device's own answer types it too (a client-only build: pc).
func TestGentleTitlesRecordsTheWindowsBuildLine(t *testing.T) {
	t.Parallel()
	h := gentleWindows("10.0.22631", 135, 445, 3389)
	rec := &swCalls{}
	s := &Service{}
	s.obs, s.sw, s.svc = rec, rec, rec
	if err := s.recordHost(context.Background(), "a-1", h.addr, h, nmapargv.GentleTitles, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Fatalf("%d software lists, want one", len(rec.calls))
	}
	c := rec.calls[0]
	if !slices.Equal(c.scope, []string{observe.InstanceNTLM}) {
		t.Errorf("scope %v, want the NTLM reading alone", c.scope)
	}
	if len(c.items) != 1 || c.items[0].Product != "Windows 11 23H2" || c.items[0].Version != "10.0.22631" || c.items[0].Guess ||
		c.items[0].Instance != observe.InstanceNTLM || !slices.Equal(c.items[0].KevKeys, []string{"microsoft|windows"}) {
		t.Errorf("items %+v, want the keyed Windows 11 23H2 build line", c.items)
	}
	kind := ""
	for _, o := range deviceObservations(h, nmapargv.GentleTitles) {
		if o.Field == observe.Kind {
			kind = o.Value
		}
	}
	if kind != "pc" {
		t.Errorf("kind %q after the gentle look, want pc from the device's own answer", kind)
	}
}

// Without 135 and 445 (and without -sV in a gentle look, no Microsoft product on the port) an RDP answer alone names nothing: FreeRDP
// on Linux answers with a Windows version too. No line, no OS, no list recorded.
func TestGentleTitlesNTLMNeedsCorroboration(t *testing.T) {
	t.Parallel()
	h := gentleWindows("10.0.22631", 3389)
	rec := &swCalls{}
	s := &Service{}
	s.obs, s.sw, s.svc = rec, rec, rec
	if err := s.recordHost(context.Background(), "a-1", h.addr, h, nmapargv.GentleTitles, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 0 {
		t.Errorf("recorded %+v, want nothing", rec.calls)
	}
	for _, o := range deviceObservations(h, nmapargv.GentleTitles) {
		if o.Field == observe.OS || o.Field == observe.Kind {
			t.Errorf("observation %+v from an uncorroborated answer", o)
		}
	}
}

// A full scan replaces the NTLM reading with what it reads now: its scope names the NTLM instance, so a build line from an earlier
// gentle look goes when the full scan reads none and is replaced when it reads one.
func TestFullScanReplacesTheNTLMLine(t *testing.T) {
	t.Parallel()
	for _, kind := range []nmapargv.Kind{nmapargv.Normal, nmapargv.Versions} {
		h := gentleWindows("10.0.26100", 135, 445, 3389)
		rec := &swCalls{}
		s := &Service{}
		s.obs, s.sw, s.svc = rec, rec, rec
		if err := s.recordHost(context.Background(), "a-1", h.addr, h, kind, nil, false); err != nil {
			t.Fatal(err)
		}
		if len(rec.calls) != 1 || !slices.Contains(rec.calls[0].scope, observe.InstanceNTLM) {
			t.Fatalf("%s: lists %+v, want one whose scope has the NTLM reading", kind.Name(), rec.calls)
		}
		i := slices.IndexFunc(rec.calls[0].items, func(s observe.Software) bool { return s.Instance == observe.InstanceNTLM })
		if i < 0 || rec.calls[0].items[i].Product != "Windows (build 26100)" || rec.calls[0].items[i].CPE != "" {
			t.Errorf("%s: items %+v, want the shared build as \"Windows (build 26100)\" without a CPE", kind.Name(), rec.calls[0].items)
		}
	}
}

// The gentle look with titles runs rdp-ntlm-info and no other NTLM script (http-ntlm-info's portrule is every web port); the plain
// gentle shape of a fragile device runs no script at all.
func TestGentleTitlesRunsTheRDPNTLMScriptOnly(t *testing.T) {
	t.Parallel()
	args, err := nmapargv.Build(nmapargv.GentleTitles, 1, []netip.Addr{netip.MustParseAddr("192.168.10.30")})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(args, "--script")
	if i < 0 || args[i+1] != "http-title,ssl-cert,http-hp-ilo-info,vmware-version,rdp-ntlm-info" {
		t.Fatalf("argv %v", args)
	}
	if slices.Contains(args, "-sV") || slices.Contains(args, "-O") {
		t.Errorf("the gentle look gained version or OS detection: %v", args)
	}
}
