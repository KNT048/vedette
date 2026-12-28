package main

import (
	"context"

	"github.com/knt048/vedette/core/server"
	agentintake "github.com/knt048/vedette/modules/agent-intake"
	"github.com/knt048/vedette/modules/ai"
	authoidc "github.com/knt048/vedette/modules/auth-oidc"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/exposure"
	"github.com/knt048/vedette/modules/feeds"
	"github.com/knt048/vedette/modules/findings"
	"github.com/knt048/vedette/modules/honeypot"
	idsmodule "github.com/knt048/vedette/modules/ids"
	"github.com/knt048/vedette/modules/inventory"
	"github.com/knt048/vedette/modules/logs"
	mcpserver "github.com/knt048/vedette/modules/mcp-server"
	"github.com/knt048/vedette/modules/mitigation"
	"github.com/knt048/vedette/modules/notify"
	"github.com/knt048/vedette/modules/reports"
	"github.com/knt048/vedette/modules/response"
	"github.com/knt048/vedette/modules/scan"
	sensoractive "github.com/knt048/vedette/modules/sensor-active"
	sensorpassive "github.com/knt048/vedette/modules/sensor-passive"
)

// handler is the composite of oas.Handler: server.Fallback answers 501 for every operation and gives
// the default error response (its oas.UnimplementedHandler sits one level deeper), and each module's
// handlers sit beside it and shadow the stubs for the operations they implement. Two modules that
// implement the same operation make the method ambiguous and this file stops compiling. Add a module
// by embedding its handler struct here.
type handler struct {
	server.Fallback
	*core.ModuleHandlers
	*core.ScanningHandlers
	*core.RunHandlers
	*core.ScheduleHandlers
	*core.APIHandlers
	*authoidc.OIDCHandlers
	*core.OSHandlers
	*core.NetworkHandlers
	*core.InternetHandlers
	*inventory.Handlers
	*agentintake.IntakeHandlers
	*agentintake.WazuhHandlers
	*agentintake.AdminHandlers
	*agentintake.InstallHandlers
	*feeds.FeedHandlers
	*findings.FindingHandlers
	*mitigation.ActionHandlers
	*notify.NotifyHandlers
	*response.ResponseHandlers
	*honeypot.HoneypotHandlers
	*sensorpassive.SensorHandlers
	*sensoractive.SNMPHandlers
	*exposure.ExposureHandlers
	*logs.LogsHandlers
	*idsmodule.IDSHandlers
	*detectionHandlers // GET /detection/overview: core's, it reads the detection modules
	*statusHandlers    // GET /core/status: core's, the health basics every role may read
	*scan.ScanHandlers
	*ai.AIHandlers
	*mcpserver.McpHandlers
	*reports.ReportsHandlers
}

// newHandler builds every module's handlers from the shared deps. Adding a module = one field above
// and one line here (issue #33).
// ctx is the caller's: services built here keep its values, never its end.
func newHandler(ctx context.Context, d deps) handler {
	return handler{
		Fallback:         server.Fallback{Log: d.Log},
		ModuleHandlers:   core.NewModuleHandlers(d.DB, d.Reg),
		ScanningHandlers: scanningHandlers(d), // #850: Settings › Scanning; its ports find the module services when asked
		RunHandlers:      core.NewRunHandlers(d.Runs).WithForecasts(runForecasts(d)),
		ScheduleHandlers: core.NewScheduleHandlers(d.Schedules),
		APIHandlers:      d.Core,
		OIDCHandlers:     authoidc.NewHandlers(d.OIDC),
		OSHandlers:       d.OS,
		NetworkHandlers:  d.Network,
		InternetHandlers: d.Internet,
		Handlers:         inventory.NewHandlers(d.Inventory),
		IntakeHandlers:   agentintake.NewIntakeHandlers(d.AgentIntake),
		WazuhHandlers:    agentintake.NewWazuhHandlers(d.AgentIntake),
		AdminHandlers:    agentintake.NewAdminHandlers(d.AgentIntake),
		InstallHandlers:  agentintake.NewInstallHandlers(d.AgentIntake),
		FeedHandlers:     feedsHandlers(d),

		FindingHandlers:   d.FindingHandlers,
		ActionHandlers:    d.MitigationHandlers,
		NotifyHandlers:    notify.NewNotifyHandlers(newNotify(&d)),
		ResponseHandlers:  response.NewResponseHandlers(d.Response),
		SensorHandlers:    sensorpassive.NewSensorHandlers(d.SensorPassive),
		SNMPHandlers:      sensoractive.NewSNMPHandlers(snmpService(ctx, d)),
		HoneypotHandlers:  honeypot.NewHoneypotHandlers(d.Honeypot),
		ExposureHandlers:  exposure.NewExposureHandlers(exposureService(d)),
		LogsHandlers:      logs.NewLogsHandlers(logsService(d)),
		IDSHandlers:       idsmodule.NewIDSHandlers(idsService(d)),
		detectionHandlers: newDetectionHandlers(d),
		statusHandlers:    newStatusHandlers(d),
		ScanHandlers:      scan.NewScanHandlers(scanService(d)),
		AIHandlers:        ai.NewAIHandlers(d.AI),
		McpHandlers:       mcpHandlers(d),
		ReportsHandlers:   reports.NewReportsHandlers(reportsService(d)),
	}
}
