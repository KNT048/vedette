package main

import (
	"errors"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/modules/exposure"
)

// whyNot is an engine call's reason it did not run, as exposure gets it: an *exposure.NotNeeded (Needed false, the cause
// not_needed) or an *exposure.NotRun (Needed true, with its cause).
type whyNot struct {
	Reason string
	Cause  corerun.Cause
	Needed bool
}

// asWhy reads err into w; false when err is neither.
func asWhy(err error, w *whyNot) bool {
	var nr *exposure.NotRun
	if errors.As(err, &nr) {
		*w = whyNot{Reason: nr.Reason, Cause: nr.Cause, Needed: true}
		if w.Cause == "" {
			w.Cause = corerun.CauseEngineUnavailable
		}
		return true
	}
	var nn *exposure.NotNeeded
	if errors.As(err, &nn) {
		*w = whyNot{Reason: nn.Reason, Cause: corerun.CauseNotNeeded}
		return true
	}
	return false
}
