package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/exposure"
)

// exposureWebScan over a fake host: what goes to zap.baseline, and how each way a run ends reaches exposure.

type fakeZapHost struct {
	run      api.Run
	err      error
	report   []byte
	got      api.ZapBaselineArgs
	actor    string
	reportID string
	active   []api.ZapActiveArgs // the zap.active calls
	block    bool                // zap.active waits until its context ends
	stops    []string            // the request ids zap.stop named
	reqs     []string            // the request ids of the zap.active calls
	reports  map[string][]byte   // the report of each id (nil: report for every id)
}

func (f *fakeZapHost) ZapActive(ctx context.Context, args api.ZapActiveArgs, req, actor string) (api.Run, error) {
	f.active, f.actor, f.reqs = append(f.active, args), actor, append(f.reqs, req)
	if f.block {
		<-ctx.Done()
		return api.Run{}, ctx.Err()
	}
	return f.run, f.err
}

func (f *fakeZapHost) ZapStop(ctx context.Context, args api.ZapStopArgs, _, _ string) (api.Run, error) {
	if ctx.Err() != nil {
		return api.Run{}, ctx.Err() // a stop sent on the scan's own ended context would never reach the host
	}
	f.stops = append(f.stops, args.RequestID)
	return api.Run{Status: api.StatusSucceeded}, nil
}

func (f *fakeZapHost) ZapBaseline(_ context.Context, args api.ZapBaselineArgs, _, actor string) (api.Run, error) {
	f.got, f.actor = args, actor
	return f.run, f.err
}

func (f *fakeZapHost) DownloadZapReport(_ context.Context, id string) (io.ReadCloser, int64, error) {
	f.reportID = id
	if f.reports != nil {
		b, ok := f.reports[id]
		if !ok {
			return nil, 0, errors.New("no such report")
		}
		return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
	}
	return io.NopCloser(bytes.NewReader(f.report)), int64(len(f.report)), nil
}

func zapRun(t *testing.T, status api.Status, code string, res *api.ZapBaselineResult) api.Run {
	t.Helper()
	r := api.Run{RunID: "rn_0123456789abcdef", Command: api.CmdZapBaseline, Status: status}
	if code != "" {
		r.Error = &api.RunError{Code: code, Message: "host text"}
	}
	if res != nil {
		b, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		r.Result = b
	}
	return r
}

var (
	webIPTarget  = exposure.ScanTarget{ID: "t1", Kind: exposure.KindIP, Value: "93.184.216.34", User: "us_admin"}
	webIPPage    = exposure.WebPage{URL: "https://93.184.216.34:8443/", Host: "93.184.216.34", IP: netip.MustParseAddr("93.184.216.34"), Port: 8443}
	webDomTarget = exposure.ScanTarget{ID: "t2", Kind: exposure.KindDomain, Value: "example.com", User: "us_admin"}
	webDomPage   = exposure.WebPage{URL: "https://www.example.com/", Host: "www.example.com", IP: netip.MustParseAddr("93.184.216.34"), Port: 443}
)

func TestExposureWeb_AReportComesBack(t *testing.T) {
	t.Parallel()
	const rid = "0123456789abcdef0123456789abcdef"
	for _, code := range []int{0, 1, 2} {
		h := &fakeZapHost{run: zapRun(t, api.StatusSucceeded, "", &api.ZapBaselineResult{ReportID: rid, Size: 11, ExitCode: code}), report: []byte(`{"site":[]}`)}
		w := exposureWebScan{host: h}
		got, err := w.Baseline(t.Context(), webDomTarget, webDomPage)
		if err != nil || string(got.Report) != `{"site":[]}` || h.reportID != rid {
			t.Fatalf("exit %d: %q %v (report %s)", code, got.Report, err, h.reportID)
		}
		want := api.ZapBaselineArgs{URL: webDomPage.URL, Host: "www.example.com", IP: "93.184.216.34", Port: 443, Kind: api.ZapKindDomain, Domain: "example.com"}
		if h.got != want || h.actor != "exposure:us_admin" {
			t.Fatalf("args %+v actor %q", h.got, h.actor)
		}
	}
	h := &fakeZapHost{run: zapRun(t, api.StatusSucceeded, "", &api.ZapBaselineResult{ReportID: rid}), report: []byte(`{}`)}
	if _, err := (exposureWebScan{host: h}).Baseline(t.Context(), webIPTarget, webIPPage); err != nil {
		t.Fatal(err)
	}
	if h.got.Kind != api.ZapKindIP || h.got.Domain != "" || h.got.Host != "93.184.216.34" {
		t.Fatalf("an IP page sent %+v", h.got)
	}
}

func TestExposureWeb_TheReportReadIsBounded(t *testing.T) {
	t.Parallel()
	h := &fakeZapHost{run: zapRun(t, api.StatusSucceeded, "", &api.ZapBaselineResult{ReportID: "0123456789abcdef0123456789abcdef"}), report: make([]byte, exposure.MaxWebReport+100)}
	got, err := (exposureWebScan{host: h}).Baseline(t.Context(), webIPTarget, webIPPage)
	if err != nil || len(got.Report) != exposure.MaxWebReport+1 {
		t.Fatalf("%d bytes, %v", len(got.Report), err)
	}
	if _, perr := exposure.ParseZAPReport(got.Report, webIPPage.URL); !errors.Is(perr, exposure.ErrBadReport) {
		t.Fatalf("a report over the limit reads as %v", perr)
	}
}

func TestExposureWeb_HowARunThatDidNotScanReachesThePage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		target exposure.ScanTarget
		page   exposure.WebPage
		run    api.Run
		err    error
		want   string // the reason (a *NotRun: ZAP should have run); "" for a plain error
	}{
		"image missing":     {webIPTarget, webIPPage, zapRun(t, api.StatusRefused, api.CodeZapPulling, nil), nil, webPulling},
		"pull failed":       {webIPTarget, webIPPage, zapRun(t, api.StatusRefused, api.CodeZapPullFailed, nil), nil, webPullFailed},
		"busy":              {webIPTarget, webIPPage, zapRun(t, api.StatusRefused, api.CodeBusy, nil), nil, webBusy},
		"cleaning up":       {webIPTarget, webIPPage, zapRun(t, api.StatusRefused, api.CodeZapCleaningUp, nil), nil, webCleaningUp},
		"no fence":          {webIPTarget, webIPPage, zapRun(t, api.StatusFailed, api.CodeZapFenceFailed, nil), nil, webFence},
		"old host":          {webIPTarget, webIPPage, api.Run{}, &hostclient.Error{Status: 404, Code: api.CodeUnknownCommand}, webOldHost},
		"exit 3":            {webIPTarget, webIPPage, zapRun(t, api.StatusFailed, api.CodeZapFailed, nil), nil, ""},
		"host's time limit": {webIPTarget, webIPPage, zapRun(t, api.StatusFailed, api.CodeZapTimedOut, nil), nil, ""},
		"too large":         {webIPTarget, webIPPage, zapRun(t, api.StatusFailed, api.CodeZapReportTooLarge, nil), nil, ""},
		"host gone":         {webIPTarget, webIPPage, api.Run{}, errors.New("dial unix: no such file"), ""},
	} {
		h := &fakeZapHost{run: tc.run, err: tc.err}
		w := exposureWebScan{host: h}
		_, err := w.Baseline(t.Context(), tc.target, tc.page)
		var un whyNot
		switch {
		case err == nil:
			t.Errorf("%s: no error", name)
		case tc.want == "" && asWhy(err, &un):
			t.Errorf("%s: reason %q, want a failure of this page", name, un.Reason)
		case tc.want != "" && (!asWhy(err, &un) || un.Reason != tc.want || !un.Needed):
			t.Errorf("%s: %v (%+v), want not run %q", name, err, un, tc.want)
		}
		if h.reportID != "" {
			t.Errorf("%s: a report was read", name)
		}
	}
}

func TestExposureWeb_NoHostIsSaidSo(t *testing.T) {
	t.Parallel()
	_, err := exposureWebScan{}.Baseline(t.Context(), webIPTarget, webIPPage)
	var un whyNot
	if !asWhy(err, &un) || !strings.Contains(un.Reason, "appliance install") || un.Needed { // no host helper on this install: nothing ZAP can do here
		t.Fatalf("%v", err)
	}
	// What exposureService wires on an install without a socket.
	if w := exposureWebFor(deps{}); w.host != nil {
		t.Fatal("a host client without a socket")
	}
}

// INV-24 (LEGAL §3) on this side: RecordWebProbe has written the page's row to the scan module's probe log when it returns, so a ZAP
// run exposure starts after it (modules/exposure TestWebPassive… checks that order with its fake log) is always on record first.
func TestExposureWeb_APageIsInTheProbeLogBeforeTheRun(t *testing.T) {
	t.Parallel()
	s := newStack(t)
	var log exposure.WebProbeLog = exposureProbeLog{d: *s.d}
	const rid = "0123456789abcdef0123456789abcdef"
	h := &fakeZapHost{run: zapRun(t, api.StatusSucceeded, "", &api.ZapBaselineResult{ReportID: rid}), report: []byte(`{}`)}
	var seen []string
	host := zapHostFunc{fakeZapHost: h, before: func() {
		rows, err := scanService(*s.d).Probes(t.Context())
		if err != nil {
			t.Error(err)
		}
		for _, r := range rows {
			seen = append(seen, r.Label+" "+r.Template+" "+r.Request)
		}
	}}
	if err := log.RecordWebProbe(t.Context(), exposure.WebProbe{ID: "pb_web1", IP: "93.184.216.34", Port: 8443, URL: webIPPage.URL, Tool: "ZAP baseline passive"}); err != nil {
		t.Fatal(err)
	}
	if _, err := (exposureWebScan{host: host}).Baseline(t.Context(), webIPTarget, webIPPage); err != nil {
		t.Fatal(err)
	}
	want := "93.184.216.34:8443 exposure: ZAP baseline passive planned: passive web scan of https://93.184.216.34:8443/, ZAP pinned to 93.184.216.34:8443 (no other address, no DNS)"
	if len(seen) != 1 || seen[0] != want {
		t.Fatalf("the probe log when zap.baseline was asked: %q", seen)
	}
}

// zapHostFunc runs before ahead of each zap.baseline call of the fake host.
type zapHostFunc struct {
	*fakeZapHost
	before func()
}

func (z zapHostFunc) ZapBaseline(ctx context.Context, args api.ZapBaselineArgs, id, actor string) (api.Run, error) {
	z.before()
	return z.fakeZapHost.ZapBaseline(ctx, args, id, actor)
}

// zap.active gets the page's args and the disruptive rules as the step's mode allows them, for an IP page and a domain's page alike.
// ZAP's cut-short flag comes back to exposure.
func TestExposureWeb_ActiveSendsTheDisruptiveRulesTheModeAllows(t *testing.T) {
	t.Parallel()
	const rid = "0123456789abcdef0123456789abcdef"
	ok := func() *fakeZapHost {
		r := zapRun(t, api.StatusSucceeded, "", nil)
		r.Command = api.CmdZapActive
		r.Result, _ = json.Marshal(api.ZapActiveResult{ReportID: rid, Size: 11, CutShort: true, DisruptiveRules: []int{7, 40018, 40019}, RoughRules: []int{7, 40019},
			Guard: api.ZapGuardArmed, GuardSkipped: []api.ZapGuardSkip{{Path: "/set-up-database.php", Word: "reset"}}})
		return &fakeZapHost{run: r, report: []byte(`{"site":[]}`)}
	}
	deep := modeAllGroups
	ipT, domT := webIPTarget, webDomTarget
	ipT.Mode, domT.Mode = deep, deep
	h := ok()
	w := exposureWebScan{host: h}
	got, err := w.Active(t.Context(), ipT, webIPPage)
	if err != nil || !got.CutShort || h.reportID != rid || !slices.Equal(got.DisruptiveRules, []string{"7", "40018", "40019"}) ||
		!slices.Equal(got.RoughRules, []string{"7", "40019"}) || got.Guard != exposure.GuardArmed ||
		!slices.Equal(got.GuardSkipped, []exposure.WebGuardSkip{{Path: "/set-up-database.php", Word: "reset"}}) {
		t.Fatalf("%+v %v", got, err)
	}
	if len(h.active) != 1 || !h.active[0].Disruptive || h.active[0].URL != webIPPage.URL || h.active[0].Kind != api.ZapKindIP {
		t.Fatalf("own IP: %+v", h.active)
	}
	ipT.Mode.Disruptive = false
	if _, err := w.Active(t.Context(), ipT, webIPPage); err != nil || h.active[1].Disruptive {
		t.Fatalf("own IP without the disruptive checks: %+v %v", h.active, err)
	}
	h2 := ok()
	w.host = h2
	if _, err := w.Active(t.Context(), domT, webDomPage); err != nil || len(h2.active) != 1 || !h2.active[0].Disruptive || h2.active[0].Kind != api.ZapKindDomain {
		t.Fatalf("a domain's page: %+v %v", h2.active, err)
	}
}

// A scan stopped while ZAP runs stops ZAP on the host: exposure's context ends, the adapter sends zap.stop (on a context of its own,
// since the scan's has ended) naming the request of its own zap.active, before it returns.
func TestExposureWeb_AStoppedScanStopsZAPOnTheHost(t *testing.T) {
	t.Parallel()
	h := &fakeZapHost{block: true}
	w := exposureWebScan{host: h}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := w.Active(ctx, webIPTarget, webIPPage)
		done <- err
	}()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || len(h.stops) != 1 || len(h.reqs) != 1 || h.stops[0] != h.reqs[0] || h.stops[0] == "" {
		t.Fatalf("%v, stops %q of runs %q", err, h.stops, h.reqs)
	}
}

// preparingZapHost is a fake host that also answers zap.prepare.
type preparingZapHost struct {
	*fakeZapHost
	prepared int
	status   api.Status
	err      error
}

func (p *preparingZapHost) ZapPrepare(context.Context, string, string) (api.Run, error) {
	p.prepared++
	return api.Run{Command: api.CmdZapPrepare, Status: p.status}, p.err
}

// The ZAP image is fetched ahead of the first scan through zap.prepare; a run that finds it still downloading is "not ready yet"
// (*NotRun, engine_unavailable), which exposure turns into a step skipped with that cause and a run that ends partly done.
func TestExposureWeb_TheImageIsFetchedAheadAndAPendingOneIsSaid(t *testing.T) {
	t.Parallel()
	h := &preparingZapHost{fakeZapHost: &fakeZapHost{}, status: api.StatusSucceeded}
	w := exposureWebScan{host: h}
	if err := w.PrepareImage(t.Context()); err != nil || h.prepared != 1 {
		t.Fatalf("prepare: %v, %d calls", err, h.prepared)
	}
	h.status = api.StatusFailed
	if err := w.PrepareImage(t.Context()); err == nil {
		t.Fatal("a failed zap.prepare was not said")
	}
	h.status, h.err = api.StatusSucceeded, errors.New("the host socket is gone")
	if err := w.PrepareImage(t.Context()); err == nil {
		t.Fatal("an unreachable host was not said")
	}
	if err := (exposureWebScan{}).PrepareImage(t.Context()); err != nil {
		t.Fatalf("no host: %v", err)
	}
	for _, code := range []string{api.CodeZapPulling, api.CodeZapPullFailed} {
		w := exposureWebScan{host: &fakeZapHost{run: zapRun(t, api.StatusRefused, code, nil)}}
		_, err := w.Baseline(t.Context(), webIPTarget, webIPPage)
		var un whyNot
		if !asWhy(err, &un) || un.Cause != corerun.CauseEngineUnavailable || !strings.Contains(un.Reason, "will run in the next scan") {
			t.Fatalf("%s: %v", code, err)
		}
	}
}

// Every word the host gives its link guard maps to exposure's, and core reads the same address words as the host's plan and guard:
// an issue seen at a path with one was not looked at again by a run whose guard ran.
func TestExposureWeb_TheLinkGuardMeansTheSameInCore(t *testing.T) {
	t.Parallel()
	for _, v := range []string{api.ZapGuardArmed, api.ZapGuardFailed, api.ZapGuardError, api.ZapGuardOverflow, api.ZapGuardIncomplete} {
		if g, _ := zapGuardOf(v, nil); g != v {
			t.Errorf("%q maps to %q", v, g)
		}
	}
	if g, _ := zapGuardOf("something new", nil); g != "" {
		t.Errorf("an unknown word maps to %q", g)
	}
	if !slices.Equal(api.ZapGuardURLWords, exposure.GuardURLWords) {
		t.Errorf("host words %q, core words %q", api.ZapGuardURLWords, exposure.GuardURLWords)
	}
}
