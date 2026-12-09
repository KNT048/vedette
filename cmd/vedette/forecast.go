package main

import (
	"context"

	"github.com/knt048/vedette/core/api/routes"
	"github.com/knt048/vedette/core/apierr"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/scan"
)

// runForecasts wires GET /runs/forecast: for each action that has a "… now" button, the engine that answers what pressing it would do. Each
// calls the module's forecast, which is the module's own start path up to the first write (the same refusals, the same run asked of
// core/run's placement), so a forecast and the press answer with the same sentence and a forecast writes nothing.
func runForecasts(d deps) map[string]core.ForecastSource {
	on := func(id string) bool { return d.Reg == nil || d.Reg.Enabled(id) }
	discovery := func(ctx context.Context, f func(ctx context.Context, svc forecaster) (corerun.Forecast, error)) (corerun.Forecast, error) {
		if !on("sensor-active") {
			return corerun.Forecast{}, core.DiscoveryRefusal(core.ErrDiscoveryModuleOff)
		}
		svc, err := sensorActiveService(ctx, d)
		if err != nil {
			return corerun.Forecast{}, core.DiscoveryRefusal(core.ErrNmapUnavailable)
		}
		out, err := f(ctx, svc)
		if err != nil {
			return corerun.Forecast{}, core.DiscoveryRefusal(discoveryErr(err))
		}
		return out, nil
	}
	return map[string]core.ForecastSource{
		core.ActionDeviceCheck: {Admin: true, Subject: core.SubjectRequired, Forecast: func(ctx context.Context, by, subject string) (corerun.Forecast, error) {
			return discovery(ctx, func(ctx context.Context, svc forecaster) (corerun.Forecast, error) {
				return svc.ForecastCheck(ctx, by, subject)
			})
		}},
		core.ActionLANSweep: {Admin: true, Subject: core.SubjectNone, Forecast: func(ctx context.Context, by, _ string) (corerun.Forecast, error) {
			return discovery(ctx, func(ctx context.Context, svc forecaster) (corerun.Forecast, error) { return svc.ForecastSweep(ctx, by) })
		}},
		core.ActionSNMPRead: {Admin: true, Subject: core.SubjectRequired, Forecast: func(ctx context.Context, by, subject string) (corerun.Forecast, error) {
			if !on("sensor-active") {
				return corerun.Forecast{}, core.DiscoveryRefusal(core.ErrDiscoveryModuleOff)
			}
			svc := snmpService(ctx, d)
			if svc == nil {
				return corerun.Forecast{}, apierr.NotImplemented()
			}
			return svc.ForecastSNMP(ctx, by, subject)
		}},
		core.ActionExternalScan: {Subject: core.SubjectRequired, Forecast: func(ctx context.Context, _, subject string) (corerun.Forecast, error) {
			if !on("exposure") {
				return corerun.Forecast{}, exposure.ToAPIError(exposure.ErrScanOff)
			}
			p, ok := server.PrincipalFrom(ctx)
			if !ok {
				return corerun.Forecast{}, apierr.Unauthenticated()
			}
			f, err := exposureService(d).ForecastScan(ctx, exposure.Actor{ID: p.ID, Email: p.Email, Admin: p.Role == routes.Admin}, subject)
			return f, exposure.ToAPIError(err)
		}},
		core.ActionVulnCheck: {Subject: core.SubjectRequired, Forecast: func(ctx context.Context, by, subject string) (corerun.Forecast, error) {
			if !on("scan") {
				return corerun.Forecast{}, apierr.New(409, "module_off", "The Vulnerability scans module is off, so the box cannot check. An admin can turn it on in Settings, Modules.")
			}
			f, err := scanService(d).ForecastRun(ctx, by, []string{subject})
			return f, scan.ToAPIError(err)
		}},
	}
}

// forecaster is what the forecast of the two LAN actions asks of sensor-active's service.
type forecaster interface {
	ForecastCheck(ctx context.Context, by, target string) (corerun.Forecast, error)
	ForecastSweep(ctx context.Context, by string) (corerun.Forecast, error)
}
