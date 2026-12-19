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

// The printer reads as a job kind of their own (sensor-protocol.md 6.5, INV-48). The Service is the only caller: it has checked every
// target's policy, written the probe rows and holds the global rate before it calls RunIPP. The worker sends the requests; what comes
// back is checked here against the job (an answer for a target it did not name, another kind's output on it: refused), and every value
// again (sensorlink.CleanIPPAnswer) before the Service reads it.

// ErrIPPUnavailable says nothing was sent: the worker cannot take an ipp job now (no heartbeat, or a worker that does not say ipp).
var ErrIPPUnavailable = errors.New("sensoractive: ipp_unavailable")

// IPPReader is how the Service sends printer reads; *Dispatcher implements it, tests put a fake in Config.IPP.
type IPPReader interface {
	// IPPReady says an ipp job can be sent now.
	IPPReady() bool
	// RunIPP sends the job and returns one answer per target the worker got to, each checked against the job.
	RunIPP(ctx context.Context, job sensorlink.IPPJob) ([]sensorlink.IPPAnswer, error)
}

var _ IPPReader = (*Dispatcher)(nil)

// IPPReady implements IPPReader: the worker reported within 90 seconds, said ipp, and no ipp job of before still runs past its limit.
func (d *Dispatcher) IPPReady() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.expireLocked(now)
	return d.haveBeat && d.fresh(now) && d.ipp && d.ippSlot.overrun == ""
}

// RunIPP implements IPPReader. Every error before the worker took the job wraps ErrIPPUnavailable: nothing was sent. Any other error
// comes after the hand-over, when the requests may have gone out.
func (d *Dispatcher) RunIPP(ctx context.Context, job sensorlink.IPPJob) ([]sensorlink.IPPAnswer, error) {
	if err := checkIPPJob(&job); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIPPUnavailable, err)
	}
	if !d.IPPReady() {
		return nil, ErrIPPUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIPPUnavailable, err)
	}
	spec := job
	spec.Targets = slices.Clone(job.Targets)
	j := &djob{spec: sensorlink.Job{ID: randomHex(), Kind: sensorlink.KindIPP, IPP: &spec}}
	err := d.await(ctx, d.ippSlot, j)
	if err == nil {
		err = j.err
	}
	if err != nil {
		d.mu.Lock()
		taken := !j.deliveredAt.IsZero()
		d.mu.Unlock()
		if !taken || errors.Is(err, ErrWorkerUnavailable) {
			return nil, fmt.Errorf("%w: %w", ErrIPPUnavailable, err)
		}
		return nil, err
	}
	res := j.res
	switch {
	case res.Status == "refused":
		d.log.ErrorContext(ctx, "sensor_active_worker_refused_job", "reason", res.Reason)
		return nil, fmt.Errorf("%w (%s)", ErrWorkerRefused, res.Reason)
	case res.XML() != nil || res.XMLB64 != "" || res.JSONL() != nil || res.JSONLB64 != "" || len(res.HostErrors) > 0 || len(res.SNMP) > 0 || len(res.UPnP) > 0:
		return nil, fmt.Errorf("%w: nmap, nuclei, snmp or upnp output on an ipp job", ErrResultRejected)
	case res.Status != "done":
		return nil, fmt.Errorf("sensoractive: the worker reported %s (%s)", res.Status, res.Reason)
	}
	var out []sensorlink.IPPAnswer
	for _, a := range res.IPP {
		if !slices.ContainsFunc(job.Targets, func(t sensorlink.IPPTarget) bool { return t.IP == a.Target }) {
			d.log.WarnContext(ctx, "sensor_active_ipp_answer_dropped", "reason", "a target the job did not name")
			continue
		}
		out = append(out, sensorlink.CleanIPPAnswer(a))
	}
	return out, nil
}

// checkIPPJob is the grammar of the wire (sensorlink.CheckIPPJob) and every target a local address.
func checkIPPJob(j *sensorlink.IPPJob) error {
	if err := sensorlink.CheckIPPJob(j); err != nil {
		return err
	}
	for _, t := range j.Targets {
		if a, err := netip.ParseAddr(t.IP); err != nil || !localnet.Addr(a) {
			return fmt.Errorf("ipp target %q is not a local address", t.IP)
		}
	}
	return nil
}
