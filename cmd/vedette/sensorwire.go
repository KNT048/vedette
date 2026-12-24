package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/auth"
	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/pki"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/core"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
	sensorpassive "github.com/knt048/vedette/modules/sensor-passive"
)

// sensorBackend is the one sensorlink.Backend of core: the passive half (Config, Observations, PassiveHeartbeat) from
// sensor-passive and the active half (Jobs, JobRunning, JobResult, ActiveHeartbeat) from the Dispatcher. Both are embedded, so every
// method of either is promoted as it is: the Server finds sensorlink.ResultRejector (the Dispatcher's JobResultRejected) by type
// assertion on this value, and a wrapper that restated the seven methods would hide it. A method added to both types at once makes
// the name ambiguous and the compile fails, instead of one half winning quietly.
type sensorBackend struct {
	*sensorpassive.Service
	*sensoractive.Dispatcher
}

var (
	_ sensorlink.Backend          = sensorBackend{}
	_ sensorlink.ResultRejector   = sensorBackend{}
	_ sensorlink.ProgressReceiver = sensorBackend{}
	_ sensorlink.MetadataReceiver = sensorBackend{}
)

// sensorModule is the module a role talks to: the switch behind module_off.
func sensorModule(r sensorlink.Role) string {
	if r == sensorlink.Active {
		return "sensor-active"
	}
	return "sensor-passive"
}

// sensorLink is core's second listener, for the two sensor containers: mutual TLS, TLS 1.3, its own CA.
type sensorLink struct {
	srv *http.Server
	ln  net.Listener
}

// openSensorLink opens the PKI once, issues the server leaf and the two bundles into creds, and only then listens on addr:
// a sensor that finds its bundle never meets a closed port, and a core that cannot write the bundles does not listen at all. It sets
// d.Authority and d.SensorCreds, which the daily renew job (coreJobs) reads, so call it before the jobs are added.
func openSensorLink(ctx context.Context, d *deps, addr, creds string) (*sensorLink, error) {
	if d.SensorPassive == nil || d.SensorDispatcher == nil {
		return nil, errors.New("sensor link: the sensor services are not built")
	}
	auth, err := pki.Open(ctx, pki.Options{DB: d.DB, Secrets: d.Secrets, Audit: d.Audit, Now: d.Clock, Log: d.Log})
	if err != nil {
		return nil, fmt.Errorf("sensor link: %w", err)
	}
	if err := auth.Start(ctx, creds); err != nil {
		d.Log.ErrorContext(ctx, "sensor link: the credentials folder could not be written; check the volume and its owner", "dir", creds, "error", err)
		return nil, fmt.Errorf("sensor link: credentials for the sensors: %w", err)
	}
	d.Authority, d.SensorCreds = auth, creds
	o := sensorlink.Options{Identity: auth, Backend: sensorBackend{d.SensorPassive, d.SensorDispatcher}, Now: d.Clock, Log: d.Log}
	if d.Reg != nil {
		o.ModuleOn = func(r sensorlink.Role) bool { return d.Reg.Enabled(sensorModule(r)) }
	}
	srv, err := sensorlink.NewServer(o)
	if err != nil {
		return nil, fmt.Errorf("sensor link: %w", err)
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("sensor link: listen: %w", err)
	}
	hs := srv.HTTPServer(addr)
	hs.Handler = limitWrites(hs.Handler, store.RequestWriteWait)
	return &sensorLink{srv: hs, ln: ln}, nil
}

// limitWrites gives every request the database writer wait limit d: past it a write answers store.ErrBusy, which the
// sensor backends answer with 503 store_busy, instead of holding the sensor's request for its whole deadline. It sits here
// because core/sensorlink imports nothing of core.
func limitWrites(next http.Handler, d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(store.LimitWriteWait(r.Context(), d)))
	})
}

// Addr is the address the listener is bound to.
func (l *sensorLink) Addr() string { return l.ln.Addr().String() }

// serve serves until Close. The server takes its certificate from the Authority at every handshake (GetCertificate), so the daily
// renewal needs no restart.
func (l *sensorLink) serve() error {
	return l.srv.ServeTLS(sensorlink.PendingListener(l.ln), "", "")
}

// close cuts the connections at once: a long poll would otherwise hold the shutdown for its whole wait, and a sensor retries by design.
func (l *sensorLink) close() error { return l.srv.Close() }

// renewEvery is how often the certificates are looked at: Renew replaces only what has a third of its life or less left.
const renewEvery = 24 * time.Hour

// coreJobs is the Jobs func of the core entry in wiredModules: the sign-in tables' and the audit log's retention, the software update check and
// automatic mode, and the daily renewal of the sensor certificates, when the link exists.
func coreJobs(d deps) []jobs.Job {
	var js []jobs.Job
	if d.Auth != nil { // the sign-in tables' retention (core CONTRACT INV-30)
		js = append(js, jobs.Job{Module: "core", Name: "auth-prune", Every: auth.PruneEvery, Run: func(ctx context.Context) error {
			_, err := d.Auth.Prune(ctx)
			return err
		}})
	}
	if d.Audit != nil && d.DB != nil { // the audit log's retention: 365 days, at most 200,000 lines (core INV-37)
		js = append(js, jobs.Job{Module: "core", Name: "audit-prune", Every: audit.PruneEvery, Run: func(ctx context.Context) error {
			_, err := d.Audit.Prune(ctx, d.DB)
			return err
		}})
	}
	if d.Runs != nil { // the runs' retention: 400 days after a run ended, log lines 30 days (core/run)
		js = append(js, jobs.Job{Module: "core", Name: "run-prune", Every: corerun.PruneEvery, Run: func(ctx context.Context) error {
			_, _, err := d.Runs.Prune(ctx)
			return err
		}})
	}
	if d.OS != nil { // the periodic software update check and the automatic mode (core INV-34, INV-35)
		js = append(js, jobs.Job{Module: "core", Name: "software-update", Every: core.UpdateTickEvery, Run: d.OS.UpdateTick})
		js = append(js, jobs.Job{Module: "core", Name: "os-check", Every: core.OSCheckTickEvery, Run: d.OS.OSCheckTick})
	}
	if d.Network.HasHost() { // the saved SPAN card is set up again when the host has lost it (core INV-25)
		js = append(js, jobs.Job{Module: "core", Name: "span-upkeep", Every: core.SpanUpkeepEvery, Run: d.Network.SpanTick})
	}
	if d.Authority != nil {
		js = append(js, jobs.Job{Module: "core", Name: "sensor-cert-renew", Every: renewEvery, Run: func(ctx context.Context) error {
			err := d.Authority.Renew(ctx, d.SensorCreds)
			if ctx.Err() == nil {
				sensorRenewals.note(err)
			}
			return err
		}})
	}
	return js
}
