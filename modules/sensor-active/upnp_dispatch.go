package sensoractive

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/knt048/vedette/core/localnet"
	"github.com/knt048/vedette/core/sensorlink"
)

// UPnP description reads as a job kind of their own (sensor-protocol.md 6.4, INV-47). The Service is the only caller: it has checked
// every target's policy, written the probe rows and holds the global rate before it calls RunUPnP. The worker sends the GETs; what
// comes back is checked here against the job (an answer for a target it did not name, nmap or SNMP output on it: refused), and every
// field again by the Service before it is kept (SYS-6).

// ErrUPnPUnavailable says nothing was sent: the worker cannot take a upnp job now (no heartbeat, or a worker that does not say upnp).
var ErrUPnPUnavailable = errors.New("sensoractive: upnp_unavailable")

// UPnPReader is how the Service sends UPnP description reads; *Dispatcher implements it, tests put a fake in Config.UPnP.
type UPnPReader interface {
	// UPnPReady says a upnp job can be sent now.
	UPnPReady() bool
	// RunUPnP sends the job and returns one answer per target the worker got to, each checked against the job.
	RunUPnP(ctx context.Context, job sensorlink.UPnPJob) ([]sensorlink.UPnPAnswer, error)
}

var _ UPnPReader = (*Dispatcher)(nil)

// UPnPReady implements UPnPReader: the worker reported within 90 seconds, said upnp, and no upnp job of before still runs past its
// limit.
func (d *Dispatcher) UPnPReady() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.expireLocked(now)
	return d.haveBeat && d.fresh(now) && d.upnp && d.upnpSlot.overrun == ""
}

// RunUPnP implements UPnPReader.
func (d *Dispatcher) RunUPnP(ctx context.Context, job sensorlink.UPnPJob) ([]sensorlink.UPnPAnswer, error) {
	if err := checkUPnPJob(&job); err != nil {
		return nil, fmt.Errorf("sensoractive: %w", err)
	}
	if !d.UPnPReady() {
		return nil, ErrUPnPUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	spec := job
	spec.Targets = slices.Clone(job.Targets)
	j := &djob{spec: sensorlink.Job{ID: randomHex(), Kind: sensorlink.KindUPnP, UPnP: &spec}}
	if err := d.await(ctx, d.upnpSlot, j); err != nil {
		if errors.Is(err, ErrWorkerUnavailable) {
			return nil, fmt.Errorf("%w: %w", ErrUPnPUnavailable, err)
		}
		return nil, err
	}
	if j.err != nil {
		return nil, j.err
	}
	res := j.res
	switch {
	case res.Status == "refused":
		d.log.ErrorContext(ctx, "sensor_active_worker_refused_job", "reason", res.Reason) // core and worker disagree on the grammar
		return nil, fmt.Errorf("%w (%s)", ErrWorkerRefused, res.Reason)
	case res.XML() != nil || res.XMLB64 != "" || res.JSONL() != nil || res.JSONLB64 != "" || len(res.HostErrors) > 0 || len(res.SNMP) > 0:
		return nil, fmt.Errorf("%w: nmap, nuclei or snmp output on a upnp job", ErrResultRejected)
	case res.Status != "done":
		return nil, fmt.Errorf("sensoractive: the worker reported %s (%s)", res.Status, res.Reason)
	}
	// an answer for a target the job did not name is dropped, never the job's own answers (its GETs were sent)
	out := slices.DeleteFunc(slices.Clone(res.UPnP), func(a sensorlink.UPnPAnswer) bool {
		named := slices.ContainsFunc(job.Targets, func(t sensorlink.UPnPTarget) bool { return t.IP == a.Target })
		if !named {
			d.log.WarnContext(ctx, "sensor_active_upnp_answer_dropped", "reason", "a target the job did not name")
		}
		return !named
	})
	return out, nil
}

// checkUPnPJob is the grammar of the wire (sensorlink.CheckUPnPJob) and every target a local address (core/localnet, as nmap's).
func checkUPnPJob(j *sensorlink.UPnPJob) error {
	if err := sensorlink.CheckUPnPJob(j); err != nil {
		return err
	}
	for _, t := range j.Targets {
		if a, err := netip.ParseAddr(t.IP); err != nil || !localnet.Addr(a) {
			return fmt.Errorf("upnp target %q is not a local address", t.IP)
		}
	}
	return nil
}
