package core

import (
	"context"
	"time"
)

// OSCheckEvery is how often the box looks for operating system updates by itself. Without it the page could say "up to date"
// from a check somebody pressed months ago.
const OSCheckEvery = 24 * time.Hour

// OSCheckTick runs os.check when the last one is older than OSCheckEvery, update checks are on and nothing else holds the
// host. It is audited like a check from the page, as the system.
func (h *OSHandlers) OSCheckTick(ctx context.Context) error {
	if h.host == nil {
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
	case h.now().Sub(st.LastCheck) < OSCheckEvery-time.Hour:
		return nil
	}
	err = h.act(ctx, systemCaller, false, "os.check", "operating system", "", func(id, actor string) error {
		run, err := h.host.OSCheck(ctx, id, actor)
		if err != nil {
			return hostErr(ctx, h.log, err)
		}
		_, err = waitRun(ctx, h.log, h.host, run, 6*time.Minute)
		return err
	})
	h.invalidateState()
	return err
}
