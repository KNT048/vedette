package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/knt048/vedette/core/health"
)

// The box's own certificates and module containers as checks of the system log.

// renewWatch counts the renewals of a certificate that failed in a row.
type renewWatch struct{ failed atomic.Int32 }

func (w *renewWatch) note(err error) {
	if err == nil {
		w.failed.Store(0)
		return
	}
	w.failed.Add(1)
}

// failedRenewals is how many renewals in a row fail before it is told.
const failedRenewals = 2

// sensorRenewals is the daily renewal of the sensor certificates (coreJobs): one box, one watch.
var sensorRenewals renewWatch

// certChecks reports a certificate the owner gave that is about to expire (w is nil when there is none) and a certificate the box
// makes itself that could not be renewed (r is nil when the box serves no TLS of its own).
func certChecks(w *ownerCertWarner, r *selfSignedRenewer, now func() time.Time) []health.Check {
	check := func(name string, code health.Code, run func(context.Context) ([]health.Problem, bool, error)) health.Check {
		return health.Check{Name: "core/" + name, Area: health.AreaUpdates, Module: "core", Codes: []health.Code{code}, Run: run}
	}
	out := []health.Check{check("cert-renew", "cert.renew_failed", func(context.Context) ([]health.Problem, bool, error) {
		var problems []health.Problem
		if r != nil && r.renewals.failed.Load() >= failedRenewals {
			problems = append(problems, health.Problem{Code: "cert.renew_failed", ObjectID: "box", Object: "The box's certificate", Link: "/settings/system"})
		}
		if sensorRenewals.failed.Load() >= failedRenewals {
			problems = append(problems, health.Problem{Code: "cert.renew_failed", ObjectID: "sensor", Object: "The sensor certificates", Link: "/devices/setup"})
		}
		return problems, true, nil
	})}
	if w == nil {
		return out
	}
	sum := sha256.Sum256(w.leaf.Raw)
	id := hex.EncodeToString(sum[:8]) // a new certificate is a new problem
	owner := check("cert-owner", "cert.owner_expiring", func(context.Context) ([]health.Problem, bool, error) {
		left := w.leaf.NotAfter.Sub(now())
		level := health.Medium
		switch {
		case left > 30*24*time.Hour:
			return nil, true, nil
		case left <= 3*24*time.Hour:
			level = health.Critical
		case left <= 14*24*time.Hour:
			level = health.High
		}
		detail := fmt.Sprintf("It expires on %s. An expired certificate also stops Vedette from starting again.", w.leaf.NotAfter.UTC().Format(time.DateOnly))
		return []health.Problem{{Code: "cert.owner_expiring", ObjectID: id, Object: "Your certificate", Level: level, Detail: detail, Link: "/settings/network?tab=box-address"}}, true, nil
	})
	owner.Ended = func(context.Context, health.Code, string) (health.EndReason, error) { return health.EndReplaced, nil }
	return append(out, owner)
}

// Stuck says the container could not be started for longer than any start or host operation takes.
func (w *startWatch) Stuck() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.busyOnly {
		return w.failed
	}
	return !w.retryingSince.IsZero() && w.clock().Sub(w.retryingSince) >= startGiveUp
}

// containerCheck reports a module whose container will not start: watches are by module id.
func containerCheck(watches map[string]*startWatch) health.Check {
	return health.Check{Name: "core/containers", Area: health.AreaBox, Module: "core", Needs: []health.Need{health.NeedHost}, Codes: []health.Code{"module.start_failed"},
		Run: func(context.Context) ([]health.Problem, bool, error) {
			var out []health.Problem
			for _, m := range moduleContainers {
				if watches[m.module].Stuck() {
					out = append(out, health.Problem{Code: "module.start_failed", ObjectID: m.module, Object: m.module, Link: "/settings/modules"})
				}
			}
			return out, true, nil
		}}
}
