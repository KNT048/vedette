package core

import (
	"context"
	"errors"
	"time"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/client"
)

const (
	// OSCheckEvery is how often the box looks for operating system updates by itself. Without it the page could say "up to
	// date" from a check somebody pressed months ago.
	OSCheckEvery = 24 * time.Hour
	// OSCheckTickEvery is how often the job looks whether a check is due, so that one a busy host turned away is soon tried
	// again.
	OSCheckTickEvery = 5 * time.Minute
	// osCheckAfterStart is left to the host to start the modules' containers before the box asks it for anything else.
	osCheckAfterStart = 10 * time.Minute
	// osBusyTries in a row with a busy host, then the box leaves it alone for osBusyPause.
	osBusyTries = 6
	osBusyPause = time.Hour
)

// errOSCheckBusy is a host that runs something else: not a check that failed.
var errOSCheckBusy = errors.New("core: the host is busy")

// OSCheckTick runs os.check when the last one is older than OSCheckEvery, update checks are on and the host takes it. A check
// that fails waits OSCheckEvery; a busy host is asked again at the next tick. The job runs one tick at a time.
func (h *OSHandlers) OSCheckTick(ctx context.Context) error {
	if h.host == nil {
		return nil
	}
	now := h.now()
	if now.Sub(h.upd.started) < osCheckAfterStart || now.Before(h.osNext) {
		return nil
	}
	on, err := h.updateCheckOn(ctx)
	if err != nil || !on || h.busy(ctx) {
		return err
	}
	st, err := h.hostState(ctx)
	switch {
	case isNoCheck(err):
	case err != nil:
		return err
	case now.Sub(st.LastCheck) < OSCheckEvery-time.Hour:
		return nil
	}
	err = h.ownOSCheck(ctx)
	if errors.Is(err, errOSCheckBusy) {
		if h.osBusy++; h.osBusy >= osBusyTries {
			h.osBusy, h.osNext = 0, now.Add(osBusyPause)
		}
		return nil
	}
	h.osBusy = 0
	if err != nil {
		h.osNext = now.Add(OSCheckEvery)
	}
	h.invalidateState()
	return err
}

// ownOSCheck is the box's own os.check. It is audited like a check from the page, as the system, once the host took it: a
// host that is busy did nothing and leaves no line.
func (h *OSHandlers) ownOSCheck(ctx context.Context) error {
	leave, ok := h.gate.Enter()
	if !ok { // a purge is running
		return errOSCheckBusy
	}
	defer leave()
	id, err := newRequestID()
	if err != nil {
		return err
	}
	run, err := h.host.OSCheck(ctx, id, actorLabel(systemCaller.Email, systemCaller.ID))
	var refused *client.Error
	if errors.As(err, &refused) && (refused.Code == api.CodeBusy || refused.Code == api.CodeRateLimited) {
		return errOSCheckBusy
	}
	if rerr := h.record(ctx, systemCaller, false, "os.check", "operating system", ""); rerr != nil {
		return rerr
	}
	if err != nil {
		err = hostErr(ctx, h.log, err)
	} else {
		_, err = waitRun(ctx, h.log, h.host, run, 6*time.Minute)
	}
	if err != nil {
		if rerr := h.record(store.Detach(ctx), systemCaller, false, "os.check_failed", "operating system", errorCode(err)); rerr != nil {
			h.log.ErrorContext(ctx, "core: could not audit a failed host call", "action", "os.check", "error", rerr)
		}
	}
	return err
}
