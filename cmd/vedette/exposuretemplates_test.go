package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/nucleipack"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan"
	"github.com/knt048/vedette/modules/scan/nucleiout"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
)

// The template scanner of exposure (INV-23) over fakes of the gate, the probe log and the Dispatcher: no process runs
// and no packet leaves. The pack is the committed index core plans with: CVE-2018-13379 and CVE-2019-19781 are read-only GETs it marks
// own_ip; CVE-2001-0537 (Cisco IOS exec/show/config through the URL) and CVE-2010-0738 (a HEAD with an action parameter) are in it
// but not marked.

type templatesFake struct {
	events  []string // in order: log <ids>, run <ids>, done <id=result...>
	logErr  error
	runErr  error
	runErrs map[int]error // by call number, after runErr
	block   int           // this call (1-based) waits for its context to end
	answer  func(r sensoractive.NucleiRequest) nucleiout.Outcome
	reqs    []sensoractive.NucleiRequest
	done    []scan.ExternalProbe // the rows of the last completing write
}

func (f *templatesFake) scanner() exposureTemplateScan {
	return exposureTemplateScan{
		pack: nucleipack.Index,
		probes: func(_ context.Context, ps []scan.ExternalProbe) error {
			if f.logErr != nil {
				return f.logErr
			}
			var b strings.Builder
			for _, p := range ps {
				if p.Result == "" && !strings.HasPrefix(f.last(), "run") {
					fmt.Fprintf(&b, " %s", p.Template)
					if p.IP != ownPublicIP.String() || !strings.HasPrefix(p.Request, "nuclei "+p.Template+" to http://8.8.8.8:18443 ") {
						f.events = append(f.events, "bad row "+p.Request)
					}
				} else {
					fmt.Fprintf(&b, " %s=%s", p.Template, p.Result)
				}
			}
			kind := "log"
			if strings.HasPrefix(f.last(), "run") {
				kind, f.done = "done", ps
			}
			f.events = append(f.events, kind+b.String())
			return nil
		},
		run: func(ctx context.Context, r sensoractive.NucleiRequest) (nucleiout.Outcome, error) {
			f.reqs = append(f.reqs, r)
			f.events = append(f.events, "run "+strings.Join(r.Templates, " "))
			if len(f.reqs) == f.block {
				<-ctx.Done()
				return nucleiout.Outcome{}, ctx.Err()
			}
			if err := f.runErrs[len(f.reqs)]; err != nil {
				return nucleiout.Outcome{}, err
			}
			if f.runErr != nil {
				return nucleiout.Outcome{}, f.runErr
			}
			return f.answer(r), nil
		},
		log: slog.New(slog.DiscardHandler),
	}
}

func (f *templatesFake) last() string {
	if len(f.events) == 0 {
		return ""
	}
	return f.events[len(f.events)-1]
}

// What the Dispatcher says becomes a sentence of the page, each one work that should have run (*NotRun); a worker that refused is
// told apart from an older worker.
func TestExposureTemplatesUnavailableReasons(t *testing.T) {
	t.Parallel()
	for in, want := range map[error]string{
		sensoractive.ErrOwnIPUnsupported:      "older than the rest of Vedette and cannot run them",
		sensoractive.ErrNucleiBusy:            "busy",
		sensoractive.ErrScanWorkerUnavailable: "not available",
		sensoractive.ErrPackMismatch:          "another template pack",
	} {
		f := &templatesFake{runErr: in}
		_, err := f.scanner().ScanTemplates(t.Context(), fullTarget(false), ownPublicIP, []exposure.TemplateJob{fullJobOf("CVE-2018-13379")})
		var un whyNot
		if !asWhy(err, &un) || !strings.Contains(un.Reason, want) || !un.Needed || un.Cause != corerun.CauseEngineUnavailable {
			t.Errorf("%v: %v (%+v)", in, err, un)
		}
		// kf-scan item 5: the worker's refusal completes the logged rows as refused; nothing was sent
		refused := errors.Is(in, sensoractive.ErrWorkerRefused)
		if refused != (f.last() == "done CVE-2018-13379="+scan.ProbeRefused) {
			t.Errorf("%v: rows %q", in, f.events)
		}
	}
}

// kf-scan item 5: the rows of a job that never reached the target say refused: the worker's refusal (an invalid job).
func TestRefusedBeforeSending(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]bool{
		fmt.Errorf("%w (invalid_job)", sensoractive.ErrWorkerRefused): true,
		sensoractive.ErrNucleiBusy:                                    false,
		errors.New("nuclei exited 1"):                                 false,
	} {
		if got := refusedBeforeSending(err); got != want {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
}
