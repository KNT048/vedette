package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/modules/exposure"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
	"github.com/knt048/vedette/modules/sensor-active/nmapargv"
)

// exposureServiceScan is exposure's ServiceScanner over sensor-active's ScanExternal (S-EXP-2, exposure INV-19): nmap in the scan
// container on a public address of the target, port discovery over nmap's 1000 most common TCP ports, then -sV on the open ones
// and the fixed list; the ports it probed reach exposure as ServiceScan.Probed. exposureService sets it as cfg.Services; the commitment sentence of
// NoticeVersion 2026-11-14 (K-4) names service identification, and PRIVACY flow 9 and THIRD_PARTY_NOTICES say what is sent.
// A target whose testing terms are accepted (ScanTarget.Mode.Full) gets the deep scan instead: every TCP
// port with nmap's reviewed default, safe and vuln scripts (nmapargv.ExternalFull); its step is bounded by
// exposure.FullServicesTimeout. When the run allows the disruptive checks, the dos and brute scripts run as the scan's last step
// (ScanDisruptive, nmapargv.ExternalDisruptive) on the open ports the scan found, bounded by exposure.DisruptiveTimeout.
//
// Ownership is checked once, when the scan starts; this adapter sends the shape the run's ScanTarget.Mode asks for, for any public
// address it is given. Each nmap run waits its turn in sensor-active's nmap queue (a person's scan in the person slot, at once beside
// background work) with no deadline of its own: the step's bound (exposure.StepBound) goes to sensor-active, which counts it from when
// nmap is granted to the run, and the step's note shows the run's place in line while it waits (exposure.EngineWait). Every reason the
// step did not run that the page may show is an *exposure.NotNeeded (nothing for it to do: the module off, the run allows no
// disruptive check, every port skipped) or an *exposure.NotRun (it should have run: the scan worker away or older than Vedette, no
// time left, 4 hours in the queue); a stop by the caller's context stays a context error, and the step's bound ending the run is
// sensoractive.ErrBoundEnded, a context.DeadlineExceeded, so exposure says "did not finish within ..." or drops the run.
type exposureServiceScan struct {
	on func() bool // sensor-active is switched on
	// scan is sensor-active's ScanExternalWithin: kind on ip, bounded by bound from when nmap is granted to it.
	scan func(ctx context.Context, ip netip.Addr, kind nmapargv.Kind, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error)
	// scanOn runs one of a deep scan's two runs (ScanExternalWithin, ScanExternalOnWithin): kind nmapargv.ExternalFullPorts without
	// ports, or nmapargv.ExternalFull on the open ports. nil: the deep scan runs in one run (ScanOpenPorts says
	// exposure.ErrPortsFirstUnsupported).
	scanOn func(ctx context.Context, ip netip.Addr, kind nmapargv.Kind, ports []int, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error)
	// scanDisruptive is sensor-active's ScanExternalOnWithin with nmapargv.ExternalDisruptive: the disruptive scripts on the open
	// ports. nil: refused.
	scanDisruptive func(ctx context.Context, ip netip.Addr, ports []int, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error)
}

// The reasons exposure shows after "Service identification (nmap -sV) did not run: ".
const (
	servicesOff     = "the Active discovery module is off, so the scan container does not run nmap. An admin can turn it on in Settings, Modules."
	servicesWaited  = "the scan container's nmap did not get to it in 4 hours of other scans. Scan again later."
	servicesNoTime  = "too little of the %d minutes of this step was left to run nmap. Scan again later."
	servicesNoWork  = "the scan container is not available (it has not reported, or it has no nmap). Settings, Sensors says why."
	servicesOld     = "the scan container refused the job; it may be older than the rest of Vedette. Update the box, then scan again."
	servicesStopped = "the scan was stopped: the Active discovery module was turned off."
	// servicesJobStopped: the nmap job alone was stopped (on the runs page, or the device or the scan settings changed).
	servicesJobStopped = "the scanner's job was stopped before it finished. Scan again."
	// A worker too old for the deep shapes.
	servicesOldFull = "the scan container does not run the deep scan of every TCP port: it is older than the rest of Vedette, or its nmap is not the version whose scripts were reviewed. Update the box, then scan again."
	// servicesOldSettings: the worker does not run a target's deep-scan settings yet; the wider line is never sent instead.
	servicesOldSettings = "the scan container does not apply this target's deep-scan settings (groups turned off, ports to skip, gentle speed): it is older than the rest of Vedette, so nothing was sent. Update the box, then scan again."
	// servicesNoDisruptive: the run allows none of the disruptive groups.
	servicesNoDisruptive = "this scan does not run the disruptive checks."
	// servicesNoPorts: every port the step was given is one the target's settings skip.
	servicesNoPorts = "every open port is one this target's settings skip, so nothing was sent."
)

// nmapGroups are exposure's disruptive groups in g as nmapargv names them.
func nmapGroups(dos, logins, change bool) nmapargv.Groups {
	var out nmapargv.Groups
	if dos {
		out |= nmapargv.GroupDoS
	}
	if logins {
		out |= nmapargv.GroupLogins
	}
	if change {
		out |= nmapargv.GroupChange
	}
	return out
}

// modeGroups are the disruptive groups a scan mode allows (none without the disruptive checks).
func modeGroups(m exposure.ScanMode) nmapargv.Groups {
	if !m.Disruptive {
		return 0
	}
	return nmapGroups(m.DoS, m.Logins, m.Change)
}

// fullSettings are the deep-scan settings of t's nmap runs of kind: the full sweep runs the script groups of the run's settings
// (ScanTarget.Groups: a person's scan the deep-scan settings, an automatic scan its own checks), the default scan only skips ports.
func fullSettings(t exposure.ScanTarget, kind nmapargv.Kind) sensoractive.DeepSettings {
	set := sensoractive.DeepSettings{Groups: nmapargv.AllGroups, SkipPorts: t.SkipPorts}
	if kind.IsFull() {
		set.Groups = nmapGroups(t.Groups&exposure.GroupDoS != 0, t.Groups&exposure.GroupLogins != 0, t.Groups&exposure.GroupChange != 0)
		set.Gentle = t.Gentle
	}
	return set
}

func (a exposureServiceScan) ScanServices(ctx context.Context, t exposure.ScanTarget, ip netip.Addr) (exposure.ServiceScan, error) {
	kind := nmapargv.External
	if t.Mode.Full { // the deep scan in one run: never the disruptive scripts, which are its last step (ScanDisruptive)
		kind = nmapargv.ExternalFull
	}
	got, err := a.run(ctx, t, ip, kind, nil)
	if err != nil {
		return exposure.ServiceScan{}, err
	}
	return serviceScanOf(got, ip), nil
}

// ScanOpenPorts implements exposure.PortsFirstScanner: the deep scan's port scan of every TCP port of ip (nmapargv.ExternalFullPorts),
// as the one full run does. A scan container whose worker does not run the two runs gets nothing and exposure
// gets exposure.ErrPortsFirstUnsupported (it then runs the one full run on every port).
func (a exposureServiceScan) ScanOpenPorts(ctx context.Context, t exposure.ScanTarget, ip netip.Addr) (exposure.OpenPorts, error) {
	if !t.Mode.Full || a.scanOn == nil {
		return exposure.OpenPorts{}, exposure.ErrPortsFirstUnsupported
	}
	got, err := a.run(ctx, t, ip, nmapargv.ExternalFullPorts, nil)
	switch {
	case errors.Is(err, sensoractive.ErrFullPortsUnsupported):
		return exposure.OpenPorts{}, exposure.ErrPortsFirstUnsupported
	case err != nil:
		return exposure.OpenPorts{}, err
	}
	out := exposure.OpenPorts{Ports: got.Ports, Refused: got.Refused, Open: make([]int, 0, len(got.Services))}
	for _, s := range got.Services {
		out.Open = append(out.Open, s.Port)
	}
	return out, nil
}

// ScanOpenServices implements exposure.PortsFirstScanner: -sV and the reviewed scripts on ports, the open ports of ip the port scan
// found (nmapargv.ExternalFull with a port list),.
func (a exposureServiceScan) ScanOpenServices(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ports []int) (exposure.ServiceScan, error) {
	if !t.Mode.Full || len(ports) == 0 {
		return exposure.ServiceScan{}, errors.New("exposure services: the run on open ports is a deep scan's, on at least one port")
	}
	got, err := a.run(ctx, t, ip, nmapargv.ExternalFull, ports)
	switch {
	case errors.Is(err, sensoractive.ErrFullPortsUnsupported): // the worker changed since the port scan (an update)
		return exposure.ServiceScan{}, &exposure.NotRun{Reason: servicesOld}
	case err != nil:
		return exposure.ServiceScan{}, err
	}
	return serviceScanOf(got, ip), nil
}

// run is one nmap run of kind on ip for exposure (ports: the open ports of the deep scan's run on them, nil otherwise): the module
// switch, the step's bound (exposure.StepBound, else the step's default), and the errors exposure shows. A worker that does not run
// the deep scan's two runs gives sensoractive.ErrFullPortsUnsupported as it is.
func (a exposureServiceScan) run(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, kind nmapargv.Kind, ports []int) (sensoractive.External, error) {
	if a.on != nil && !a.on() {
		return sensoractive.External{}, &exposure.NotNeeded{Reason: servicesOff}
	}
	bound := exposure.ServicesTimeout
	if kind.IsFull() {
		bound = exposure.FullServicesTimeout
	}
	if b, ok := exposure.StepBound(ctx); ok {
		bound = b
	}
	ctx = withEngineWait(ctx, nil) // no deadline here: sensor-active counts the bound from when nmap is granted to the run
	split := kind == nmapargv.ExternalFullPorts || len(ports) > 0
	var got sensoractive.External
	var err error
	switch {
	case split:
		if a.scanOn == nil {
			return sensoractive.External{}, sensoractive.ErrFullPortsUnsupported
		}
		got, err = a.scanOn(ctx, ip, kind, ports, fullSettings(t, kind), bound)
	default:
		got, err = a.scan(ctx, ip, kind, fullSettings(t, kind), bound)
	}
	switch {
	case err == nil:
	case errors.Is(err, sensoractive.ErrFullPortsUnsupported): // nothing was sent: the caller runs the one full run instead
		return sensoractive.External{}, err
	case ctx.Err() != nil: // the run's stop
		return sensoractive.External{}, ctx.Err()
	case errors.Is(err, sensoractive.ErrBoundEnded): // the step's bound, counted from the grant: a context.DeadlineExceeded
		return sensoractive.External{}, err
	default:
		return sensoractive.External{}, servicesErr(err, bound, a.off())
	}
	return got, nil
}

// ScanDisruptive runs the disruptive scripts on ports, the open ports of ip the scan found: the deep scan's last step, for the
// groups the run allows (a scan a person started, with the target's deep-scan settings).
func (a exposureServiceScan) ScanDisruptive(ctx context.Context, t exposure.ScanTarget, ip netip.Addr, ports []int) (exposure.ServiceScan, error) {
	if a.on != nil && !a.on() {
		return exposure.ServiceScan{}, &exposure.NotNeeded{Reason: servicesOff}
	}
	groups := modeGroups(t.Mode) // the scripts of the groups the run allows
	if groups == 0 {
		return exposure.ServiceScan{}, &exposure.NotNeeded{Reason: servicesNoDisruptive}
	}
	if a.scanDisruptive == nil {
		return exposure.ServiceScan{}, &exposure.NotRun{Reason: servicesNoWork}
	}
	bound := exposure.DisruptiveTimeout
	if b, ok := exposure.StepBound(ctx); ok {
		bound = b
	}
	ports = slices.DeleteFunc(slices.Clone(ports), t.Skips) // never a port the target's settings skip
	if len(ports) == 0 {
		return exposure.ServiceScan{}, &exposure.NotNeeded{Reason: servicesNoPorts}
	}
	set := sensoractive.DeepSettings{Groups: groups, SkipPorts: t.SkipPorts, Gentle: t.Gentle}
	ctx = withEngineWait(ctx, nil) // no deadline here: sensor-active counts the bound from when nmap is granted to the run
	got, err := a.scanDisruptive(ctx, ip, ports, set, bound)
	switch {
	case err == nil:
		return serviceScanOf(got, ip), nil
	case ctx.Err() != nil:
		return exposure.ServiceScan{}, ctx.Err()
	case errors.Is(err, sensoractive.ErrBoundEnded):
		return exposure.ServiceScan{}, err
	}
	return exposure.ServiceScan{}, servicesErr(err, bound, a.off())
}

// off says sensor-active is switched off now: a job it stopped then is not needed any more.
func (a exposureServiceScan) off() bool { return a.on != nil && !a.on() }

// servicesErr is the error exposure gets for an nmap run that did not give a result. The module turned off while it ran (off) is not
// needed any more; every other reason is work that should have run (the step and the run say so, never done): the job stopped on
// its own, the worker away or older than Vedette, no time left, 4 hours in nmap's queue.
func servicesErr(err error, bound time.Duration, off bool) error {
	switch {
	case errors.Is(err, sensoractive.ErrStopped) && off:
		return &exposure.NotNeeded{Reason: servicesStopped}
	case errors.Is(err, sensoractive.ErrStopped):
		return &exposure.NotRun{Reason: servicesJobStopped, Cause: corerun.CauseEngineUnavailable}
	case errors.Is(err, sensoractive.ErrNoTime):
		return &exposure.NotRun{Reason: fmt.Sprintf(servicesNoTime, int(bound/time.Minute)), Cause: corerun.CauseNoTime}
	case errors.Is(err, sensoractive.ErrWaitedTooLong):
		return &exposure.NotRun{Reason: servicesWaited, Cause: corerun.CauseWaitedTooLong}
	case errors.Is(err, sensoractive.ErrFullUnsupported):
		return &exposure.NotRun{Reason: servicesOldFull}
	case errors.Is(err, sensoractive.ErrNarrowUnsupported):
		return &exposure.NotRun{Reason: servicesOldSettings}
	case errors.Is(err, sensoractive.ErrUnavailable):
		return &exposure.NotRun{Reason: servicesNoWork}
	case errors.Is(err, sensoractive.ErrWorkerRefused):
		return &exposure.NotRun{Reason: servicesOld}
	case errors.Is(err, sensoractive.ErrHostTimedOut): // Its own line, never "did not run" nor "0 services"
		return exposure.ErrServicesTimedOut
	case errors.Is(err, sensoractive.ErrAnswersEverywhere): // A router or SYN proxy answering for every port
		return exposure.ErrAnswersEverywhere
	}
	return err // logged by exposure, shown as a failure without its text (a failed ModeNow too: fail closed)
}

// serviceScanOf is what exposure is told of an nmap run of ip.
func serviceScanOf(got sensoractive.External, ip netip.Addr) exposure.ServiceScan {
	out := exposure.ServiceScan{Services: make([]exposure.ServiceRow, 0, len(got.Services)), Ports: got.Ports, Probed: got.Probed, DiscoveryCut: got.DiscoveryCut,
		AnswersEverywhere: got.AnswersEverywhere, Unfinished: got.Unfinished, Refused: got.Refused}
	for _, s := range got.Services {
		out.Services = append(out.Services, exposure.ServiceRow{IP: ip.String(), Port: s.Port, Name: s.Name, Product: s.Product, Version: s.Version, CPE: s.CPE, Extra: s.Extra, Method: s.Method, Conf: s.Conf})
	}
	for _, s := range got.Scripts { // Only a deep scan has any; exposure sanitizes them before they are stored
		row := exposure.ScriptRow{IP: ip.String(), Port: s.Port, ID: s.ID, Output: s.Output}
		for _, f := range s.Findings {
			row.Findings = append(row.Findings, exposure.ScriptFinding{State: f.State, Title: f.Title, CVEs: f.CVEs})
		}
		out.Scripts = append(out.Scripts, row)
	}
	return out
}

// exposureServicesFor builds the scanner for exposureService.
func exposureServicesFor(d deps) exposureServiceScan {
	return exposureServiceScan{
		on: func() bool { return d.Reg == nil || d.Reg.Enabled("sensor-active") },
		scan: func(ctx context.Context, ip netip.Addr, kind nmapargv.Kind, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error) {
			svc, err := sensorActiveService(ctx, d) // built once per database; it keeps ctx's values, never its end
			if err != nil {
				return sensoractive.External{}, err
			}
			return svc.ScanExternalWithin(ctx, ip, kind, set, bound)
		},
		scanOn: func(ctx context.Context, ip netip.Addr, kind nmapargv.Kind, ports []int, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error) {
			svc, err := sensorActiveService(ctx, d)
			if err != nil {
				return sensoractive.External{}, err
			}
			if kind == nmapargv.ExternalFullPorts {
				return svc.ScanExternalWithin(ctx, ip, kind, set, bound)
			}
			return svc.ScanExternalOnWithin(ctx, ip, kind, ports, set, bound)
		},
		scanDisruptive: func(ctx context.Context, ip netip.Addr, ports []int, set sensoractive.DeepSettings, bound time.Duration) (sensoractive.External, error) {
			svc, err := sensorActiveService(ctx, d)
			if err != nil {
				return sensoractive.External{}, err
			}
			return svc.ScanExternalOnWithin(ctx, ip, nmapargv.ExternalDisruptive, ports, set, bound)
		},
	}
}

// withEngineWait is ctx for an engine call of exposure's step: while the job waits in its engine's queue the step's note shows the
// job's place in line, cleared once the engine is granted to it (exposure.EngineWait); granted, when set, is told then too.
func withEngineWait(ctx context.Context, granted func()) context.Context {
	queued, started := exposure.EngineWait(ctx)
	return sensoractive.WithGrantNote(sensoractive.WithQueueNote(ctx, queued), func() {
		started()
		if granted != nil {
			granted()
		}
	})
}
