package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	corerun "github.com/knt048/vedette/core/run"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/schedule"
	"github.com/knt048/vedette/core/secrets"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
)

// What core reports to the system log about the box itself. Every read is of the database, the data folder or the copies of
// the host's state that the pages already keep; nothing is started and nothing leaves the box.

// The disk rule (the floor the logs leave free: 10% of the disk, 5 to 20 GB).
const (
	diskFloorShare    = 10
	diskFloorMin      = 5_000_000_000
	diskFloorMax      = 20_000_000_000
	diskCriticalUnder = 1_000_000_000
	diskMargin        = 10 // percent past a line before a level goes down
	// osStale is how old the check for operating system updates may be before it says nothing about what waits.
	osStale = 48 * time.Hour
)

// HealthConfig is what HealthChecks reads. OS and Network are nil (or without a host) on a container-only install.
type HealthConfig struct {
	DB      *store.DB
	Secrets *secrets.Store
	DataDir string
	OS      *OSHandlers
	Network *NetworkHandlers
	// Schedules says whether and how often the scheduled backup runs.
	Schedules interface {
		Get(ctx context.Context, key string) (schedule.View, error)
	}
	// Disk is the free and total bytes of a folder; nil is store.DiskSpace.
	Disk func(dir string) (free, total int64, err error)
}

// HealthChecks returns core's checks for the system log.
func HealthChecks(cfg HealthConfig) []health.Check {
	if cfg.Disk == nil {
		cfg.Disk = store.DiskSpace
	}
	check := func(name string, area health.Area, run func(context.Context) ([]health.Problem, bool, error), codes ...health.Code) health.Check {
		return health.Check{Name: "core/" + name, Area: area, Module: coreModule, Codes: codes, Run: run}
	}
	out := []health.Check{
		check("disk", health.AreaBox, cfg.diskCheck(), "disk.low"),
		check("secrets", health.AreaBox, cfg.checkSecrets, "secret.lost"),
	}
	h := cfg.OS
	if h == nil {
		return out
	}
	host := func(c health.Check) health.Check {
		c.Needs = []health.Need{health.NeedHost}
		return c
	}
	out = append(out,
		host(check("host", health.AreaBox, h.checkHost, "host.unreachable")),
		host(check("update", health.AreaUpdates, h.checkUpdate, "update.failed", "update.not_restored")),
		check("release", health.AreaUpdates, h.checkRelease, "release.withdrawn", "release.advisory"),
		host(check("os", health.AreaUpdates, h.checkOS, "os.security_updates", "os.support_ended", "os.check_stale")),
		host(cfg.backupCheck(check("backup", health.AreaBackup, cfg.checkBackup, "backup.failed", "backup.late"))),
		host(check("restore", health.AreaBackup, h.checkRestore, "restore.incomplete")),
	)
	if n := cfg.Network; n != nil && n.HasHost() {
		out = append(out, host(check("network", health.AreaUpdates, n.checkRevert, "net.revert_failed")))
	}
	return out
}

// diskLevel is how short the free space is; "" when it is not. margin, in percent, widens both lines.
func diskLevel(free, floor, margin int64) health.Level {
	switch {
	case free < floor/4*margin/100 || free < diskCriticalUnder*margin/100:
		return health.Critical
	case free >= floor/2*margin/100:
		return ""
	}
	return health.High
}

// diskCheck reports a disk that is nearly full. To a lower level or to none it goes only diskMargin past the line, so that
// free space that hovers on one does not swing.
func (c HealthConfig) diskCheck() func(context.Context) ([]health.Problem, bool, error) {
	var last health.Level // the engine runs one pass at a time
	return func(context.Context) ([]health.Problem, bool, error) {
		free, total, err := c.Disk(c.DataDir)
		if err != nil || total <= 0 {
			return nil, false, err
		}
		floor := min(max(total/diskFloorShare, diskFloorMin), diskFloorMax)
		level := diskLevel(free, floor, 100)
		if last != "" && (level == "" || level.Rank() < last.Rank()) {
			if wide := diskLevel(free, floor, 100+diskMargin); wide != "" {
				level = wide
				if wide.Rank() > last.Rank() {
					level = last
				}
			}
		}
		last = level
		if level == "" {
			return nil, true, nil
		}
		return []health.Problem{{Code: "disk.low", Object: "Disk", Level: level, Link: "/settings/system",
			Detail: fmt.Sprintf("%.1f GB of %.0f GB are free.", float64(free)/1e9, float64(total)/1e9)}}, true, nil
	}
}

// secretNames are the words for the purposes of stored secrets; a purpose not listed is shown by the part before its dot.
var secretNames = map[string]string{
	"ai_profile.api_key": "AI model key", "notify_channel.secret": "alert channel secret", "logs.siem_key": "SIEM signing key",
}

func (c HealthConfig) checkSecrets(ctx context.Context) ([]health.Problem, bool, error) {
	lost, err := c.Secrets.Lost(ctx, c.DB.Reader())
	if err != nil {
		return nil, false, err
	}
	if len(lost) == 0 {
		return nil, true, nil
	}
	names := make([]string, 0, len(lost))
	for _, p := range lost {
		name, ok := secretNames[p]
		if !ok {
			area, what, _ := strings.Cut(p, ".")
			name = strings.TrimSpace(strings.ReplaceAll(area+" "+what, "_", " "))
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return []health.Problem{{Code: "secret.lost", Object: "Stored keys", Link: "/settings",
		Detail: "These cannot be opened with the box's key: " + strings.Join(names, ", ") + "."}}, true, nil
}

// checkHost asks for the host's version, at most once every stateTTL as the pages do. An update restarts the host, so it is
// left as it is while one runs.
func (h *OSHandlers) checkHost(ctx context.Context) ([]health.Problem, bool, error) {
	if h.host == nil {
		return nil, true, nil
	}
	if h.updateRunning(ctx) {
		return nil, false, nil
	}
	h.upd.contMu.Lock()
	h.refreshHost(ctx)
	err := h.upd.infoEr
	h.upd.contMu.Unlock()
	if err == nil {
		return nil, true, nil
	}
	return []health.Problem{{Code: "host.unreachable", Object: "Host service", Link: "/settings/system"}}, true, nil
}

func (h *OSHandlers) checkUpdate(ctx context.Context) ([]health.Problem, bool, error) {
	rec, err := h.loadUpdateRun(ctx)
	if err != nil {
		return nil, false, err
	}
	switch {
	case rec == nil || rec.Status == runDone:
		return nil, true, nil
	case rec.Status == runRunning:
		return nil, false, nil // neither failed nor fixed yet
	}
	p := health.Problem{Code: "update.failed", Object: "Vedette " + rec.To, Link: "/settings/updates"}
	if rec.Error != nil {
		p.Detail = *rec.Error
		if strings.Contains(*rec.Error, notRestoredWhy) {
			p.Code = "update.not_restored"
		}
	}
	return []health.Problem{p}, true, nil
}

// checkRelease reports that the publisher withdrew the running release, or published a security fix for it.
func (h *OSHandlers) checkRelease(ctx context.Context) ([]health.Problem, bool, error) {
	r, err := h.releaseNow(ctx)
	if err != nil {
		return nil, false, err
	}
	var out []health.Problem
	v := h.upd.version
	if hit := runningRevokedOf(r.idx, r.running, v); hit != nil && warnsRunning(hit.Action) {
		out = append(out, health.Problem{Code: "release.withdrawn", ObjectID: v, Object: "Vedette " + v, Detail: hit.Reason, Link: "/settings/updates"})
	}
	var fixes []string // the index keeps the advisories of old releases for good: only what still hits the running one counts
	for _, a := range advisoriesOf(r.idx, v, time.UTC) {
		if a.Status == "affected" {
			fixes = append(fixes, "Fixed in "+a.FixedIn+": "+strings.TrimSuffix(a.Title, ".")+".")
		}
	}
	if len(fixes) > 0 { // no version as the object: an update that does not fix it is the same problem, not a solved and a new one
		out = append(out, health.Problem{Code: "release.advisory", Detail: "This box runs Vedette " + v + ". " + strings.Join(fixes, " "), Link: "/settings/updates"})
	}
	return out, true, nil
}

// checkOS reads the host's last view of the operating system. A view older than osStale says nothing about what waits: what
// is open stays, and the old check is the problem.
func (h *OSHandlers) checkOS(ctx context.Context) ([]health.Problem, bool, error) {
	if h.host == nil {
		return nil, true, nil
	}
	on, err := h.updateCheckOn(ctx)
	if err != nil {
		return nil, false, err
	}
	st, err := h.hostState(ctx)
	never := isNoCheck(err)
	if err != nil && !never {
		return nil, false, err
	}
	var out []health.Problem
	link := "/settings/updates#os"
	if !never && supportEnded(st.OS, h.now()) {
		out = append(out, health.Problem{Code: "os.support_ended", Object: st.OS.Name, Detail: "Support ended on " + st.OS.SupportEnd + ".", Link: link})
	}
	if !on { // the administrator turned update checks off: nothing is looked for
		return out, true, nil
	}
	if never || h.now().Sub(st.LastCheck) > osStale {
		p := health.Problem{Code: "os.check_stale", Object: "System updates", Link: link, Detail: "The box has not checked yet."}
		if !never {
			p.Detail = "The last check that worked was on " + orgtime.Day(st.LastCheck, h.shownZone(ctx)) + "."
		}
		return append(out, p, health.Problem{Code: "os.security_updates", Unknown: true}), true, nil
	}
	if st.SecurityCount > 0 && !st.AutoSecurity {
		out = append(out, health.Problem{Code: "os.security_updates", Object: st.OS.Name, Link: link,
			Detail: fmt.Sprintf("%d security updates are waiting.", st.SecurityCount)})
	}
	return out, true, nil
}

// supportEnded says the release gets no more fixes: past its support and past its extended support.
func supportEnded(o api.OSDetails, now time.Time) bool {
	past := func(day string) bool {
		t, err := time.Parse(time.DateOnly, day)
		return err == nil && now.After(t.AddDate(0, 0, 1))
	}
	return past(o.SupportEnd) && (o.ExtendedEnd == nil || past(*o.ExtendedEnd))
}

// checkBackup reports a last scheduled backup that failed, or a schedule that has run none for one and a half times its
// interval.
func (c HealthConfig) checkBackup(ctx context.Context) ([]health.Problem, bool, error) {
	h := c.OS
	if h.host == nil || h.runMgr == nil || c.Schedules == nil {
		return nil, true, nil
	}
	view, err := c.Schedules.Get(ctx, BackupScheduleKey)
	if err != nil {
		return nil, false, err
	}
	if !view.Enabled {
		return nil, true, nil
	}
	runs, _, err := h.runMgr.List(ctx, corerun.Filter{Module: coreModule, Kind: BackupRunKind, Limit: backupRunsAsked})
	if err != nil {
		return nil, false, err
	}
	var last, good *corerun.Run
	for i := range runs {
		if last == nil && (runs[i].Status == corerun.Done || runs[i].Status == corerun.Failed) {
			last = &runs[i]
		}
		if good == nil && runs[i].Status == corerun.Done {
			good = &runs[i]
		}
	}
	link := "/settings/data"
	if last != nil && last.Status == corerun.Failed {
		p := health.Problem{Code: "backup.failed", Object: "Scheduled backup", Link: link}
		if last.Error != nil {
			p.Detail = *last.Error
		}
		return []health.Problem{p, {Code: "backup.late", Unknown: true}}, true, nil
	}
	every := 24 * time.Hour
	if view.Rule.Freq == "weekly" {
		every *= 7
	}
	since := h.upd.started // a box that has never made one has had since it started
	if good != nil && good.EndedAt != nil {
		if since, err = time.Parse(time.RFC3339Nano, *good.EndedAt); err != nil {
			return nil, false, fmt.Errorf("core: the last backup run: %w", err)
		}
	}
	// Also up this long: the run that catches up after the box was off has had its turn.
	late := h.now().Sub(since) > every*3/2
	switch {
	case !late && good != nil:
		return nil, true, nil
	case !late || h.now().Sub(h.upd.started) <= time.Hour: // too early to say: nothing was made, or the catch-up run has not had its turn
		return []health.Problem{{Code: "backup.late", Unknown: true}}, true, nil
	}
	p := health.Problem{Code: "backup.late", Object: "Scheduled backup", Link: link, Detail: "No backup has been made yet."}
	if good != nil {
		p.Detail = "The last good backup was on " + orgtime.StampZone(since, h.shownZone(ctx)) + "."
	}
	return []health.Problem{p}, true, nil
}

func (c HealthConfig) backupCheck(check health.Check) health.Check {
	check.Ended = func(ctx context.Context, _ health.Code, _ string) (health.EndReason, error) {
		if c.Schedules != nil {
			view, err := c.Schedules.Get(ctx, BackupScheduleKey)
			if err != nil {
				return "", err
			}
			if !view.Enabled {
				return health.EndTurnedOff, nil
			}
		}
		return health.EndRecovered, nil
	}
	return check
}

func (h *OSHandlers) checkRestore(ctx context.Context) ([]health.Problem, bool, error) {
	rec, err := h.loadRestore(ctx)
	if err != nil {
		return nil, false, err
	}
	if rec == nil || rec.Status != "failed" || !strings.HasPrefix(rec.Error, restoreNotBackWhy) {
		return nil, true, nil
	}
	return []health.Problem{{Code: "restore.incomplete", Object: "Restore", Detail: rec.Error, Link: "/settings/data"}}, true, nil
}

// checkRevert reports old network settings that did not come back: the host then plans a restart.
func (h *NetworkHandlers) checkRevert(ctx context.Context) ([]health.Problem, bool, error) {
	st, err := h.state(ctx, false)
	if err != nil {
		return nil, false, nil //nolint:nilerr // a host that does not answer is told by host.unreachable
	}
	if st.Pending == nil || st.Pending.RebootAt == nil {
		return nil, true, nil
	}
	return []health.Problem{{Code: "net.revert_failed", Object: "Network settings", Link: "/settings/network",
		Detail: "The box restarts by itself to get the old settings back."}}, true, nil
}

// shownZone is the zone a time of the system log is written in: the organization's, UTC when it cannot be read.
func (h *OSHandlers) shownZone(ctx context.Context) *time.Location {
	if h.zone != nil {
		if loc, err := h.location(ctx); err == nil {
			return loc
		}
	}
	return time.UTC
}
