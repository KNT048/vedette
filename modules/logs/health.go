package logs

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/health"
	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/modules/logs/signature"
)

// What the module reports to the system log. Every read is cheap (the listener's own state in memory, the sources, the hourly
// counters and two marks of logs.db), starts nothing and calls nothing out.
const (
	// silentWindow is the history a source is judged steady by, before its last line: lines in at least steadyHours of them.
	silentWindow = 48
	steadyHours  = 44 // 90% of silentWindow, rounded up
	// newSteadyHours in a row make a source that is not yet silentWindow old a steady one.
	// An office machine that is switched off at night does not reach it.
	newSteadyHours = 20
	silentFW       = time.Hour
	silentOther    = 4 * time.Hour
	silentAny      = 72 * time.Hour
	neverAfter     = 24 * time.Hour
	// warmup is the longest the listener has to be up before a silence counts: a box that was off has heard nobody.
	warmup = 4 * time.Hour
	// bucketKeep is how long the 5-minute counters stay. A source silent for less than silentAny is judged by windows that
	// ended up to silentAny before its last line: the counters that called it steady must still be there, or pruning would
	// read as a recovery.
	bucketKeep = 2*silentAny + silentWindow*time.Hour
	// linesDroppedFor is how long after the last rise of a drop counter lines count as being lost.
	linesDroppedFor = 3 * time.Minute
	// threatMatchFresh is how old the last failed lookup may be before the lists are asked again.
	threatMatchFresh = time.Hour
	// resumeHold keeps a pause that just ended open (not told again), so that a disk swinging at the edge is one problem.
	resumeHold = time.Hour
)

// firewalls are the kinds of source that are network firewalls: they log all day, so an hour of silence says something.
var firewalls = []string{"fortigate", "sophos", "paloalto", "cisco-asa", "cisco-ftd", "meraki", "mikrotik", "pfsense", "opnsense",
	"sonicwall", "watchguard", "checkpoint", "juniper-srx", "huawei", "draytek", "zyxel"}

// HealthChecks returns the module's checks for the system log.
func (s *Service) HealthChecks() []health.Check {
	check := func(name string, run func(context.Context) ([]health.Problem, bool, error), codes ...health.Code) health.Check {
		return health.Check{Name: ModuleID + "/" + name, Area: health.AreaLogs, Module: ModuleID, Codes: codes, Run: run}
	}
	sources := check("sources", s.checkSources, "logs.source_silent", "logs.source_never_sent")
	sources.Ended = s.sourceEnded
	threats := check("threats", s.checkThreatMatch, "logs.threat_match_off")
	threats.Ended = func(context.Context, health.Code, string) (health.EndReason, error) {
		if s.cfg.Feeds == nil || !s.cfg.Feeds.On() {
			return health.EndTurnedOff, nil
		}
		return health.EndRecovered, nil
	}
	return []health.Check{
		check("listener", s.checkListener, "logs.listener_down"),
		sources,
		check("storage", s.checkStorage, "logs.storage_paused", "logs.deleted_early"),
		check("dropped", s.checkDropped, "logs.lines_dropped"),
		threats,
		check("siem", s.checkSiem, "siem.not_delivering"),
	}
}

// socketsDown are the protocols whose socket is not open and why; nil known false while no listener runs.
func (s *Service) socketsDown() (down map[string]string, ports map[string]int, known bool) {
	srv := s.listening.Load()
	if srv == nil {
		return nil, nil, false
	}
	st := srv.Status()
	down, ports = map[string]string{}, map[string]int{"udp": st.Port, "tcp": st.Port, "tls": st.TLSPort}
	for proto, why := range map[string]string{"udp": st.UDPErr, "tcp": st.TCPErr, "tls": st.TLSErr} {
		if why != "" {
			down[proto] = why
		}
	}
	return down, ports, true
}

func (s *Service) checkListener(context.Context) ([]health.Problem, bool, error) {
	down, ports, known := s.socketsDown()
	if !known {
		return nil, false, nil
	}
	var out []health.Problem
	for _, proto := range []string{"udp", "tcp", "tls"} {
		why, ok := down[proto]
		if !ok {
			continue
		}
		name := "Syslog over " + strings.ToUpper(proto)
		if p := ports[proto]; p != 0 {
			name = fmt.Sprintf("%s, port %d", name, p)
		}
		out = append(out, health.Problem{Code: "logs.listener_down", ObjectID: proto, Object: name, Detail: "The port could not be opened: " + clipRunes(plainText(why), 200), Link: "/logs"})
	}
	return out, true, nil
}

// checkSources reports the sources that stopped sending and the new ones that never sent. A source behind a socket that is down is
// left as it is (the listener is the problem), and so is one whose silence the box has not been up long enough to see.
func (s *Service) checkSources(ctx context.Context) ([]health.Problem, bool, error) {
	down, _, known := s.socketsDown()
	since := s.listenSince.Load()
	if !known || since == 0 {
		return nil, false, nil
	}
	rows, err := s.loadSources(ctx)
	if err != nil {
		return nil, false, err
	}
	seen, err := s.lastReceived(ctx)
	if err != nil {
		return nil, false, err
	}
	now := s.now()
	up := now.Sub(time.Unix(0, since))
	var out []health.Problem
	var ips []string
	for _, r := range rows {
		last, heard := seen[r.ID]
		p := health.Problem{Code: "logs.source_silent", ObjectID: r.ID, Object: r.Name, Link: "/logs"}
		var quiet, need time.Duration
		fw := slices.Contains(firewalls, r.Kind)
		switch {
		case !heard:
			p.Code, quiet, need = "logs.source_never_sent", now.Sub(r.CreatedAt), neverAfter
			p.Detail = "Nothing has arrived from " + r.SenderIP + " since it was added."
		default:
			quiet, need = now.Sub(last), silentAny
			if quiet < silentAny && quiet >= silentFW {
				steady, err := s.steady(ctx, r, last)
				if err != nil {
					return nil, false, err
				}
				if steady {
					need = silentOther
					if fw {
						need = silentFW
					}
				}
			}
			p.Level = health.Medium
			if fw {
				p.Level = health.High
			}
			p.Detail = fmt.Sprintf("No line from %s since %s.", r.SenderIP, orgtime.StampZone(last, orgtime.At(ctx, s.cfg.Zone)))
		}
		if _, off := down[r.Proto]; off {
			out = append(out, health.Problem{Code: "logs.source_silent", ObjectID: r.ID, Unknown: true},
				health.Problem{Code: "logs.source_never_sent", ObjectID: r.ID, Unknown: true})
			continue
		}
		if quiet < need {
			continue
		}
		if up < min(need, warmup) {
			out = append(out, health.Problem{Code: p.Code, ObjectID: r.ID, Unknown: true})
			continue
		}
		out = append(out, p)
		ips = append(ips, r.SenderIP)
	}
	if len(ips) == 0 {
		return out, true, nil
	}
	// The device behind a reported source, read only when there is one to report.
	found, err := s.devicesFor(ctx, rows)
	if err != nil {
		return nil, false, err
	}
	for i := range out {
		for _, r := range rows {
			if !out[i].Unknown && r.ID == out[i].ObjectID && len(found[r.SenderIP]) == 1 {
				out[i].Devices = []health.Device{{ID: found[r.SenderIP][0].ID, Name: found[r.SenderIP][0].Name}}
			}
		}
	}
	return out, true, nil
}

// steady says whether the source was one that sends all day. An older source: lines in at least steadyHours of some
// silentWindow hours that ended no more than silentAny before its last line, so that a gap (the box was off, the link was
// down) does not make a chatty source one that is waited on for days. A source younger than the window: lines in each of the
// newSteadyHours hours up to its last line.
func (s *Service) steady(ctx context.Context, r sourceRow, last time.Time) (bool, error) {
	const perHour = 3600 / bucketSeconds
	to := last.Unix() / bucketSeconds / perHour
	from := to - int64(silentAny/time.Hour) - silentWindow + 1
	rows, err := s.cfg.Volume.Reader().QueryContext(ctx, `SELECT DISTINCT bucket / ? FROM logs_source_buckets WHERE source_id = ? AND bucket >= ? AND bucket < ? ORDER BY 1`,
		perHour, r.ID, from*perHour, (to+1)*perHour)
	if err != nil {
		return false, fmt.Errorf("logs: reading the hours of a source: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var hours []int64
	for rows.Next() {
		var h int64
		if err := rows.Scan(&h); err != nil {
			return false, fmt.Errorf("logs: reading the hours of a source: %w", err)
		}
		hours = append(hours, h)
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("logs: reading the hours of a source: %w", err)
	}
	if last.Sub(r.CreatedAt) < silentWindow*time.Hour {
		n := len(hours)
		return n >= newSteadyHours && hours[n-1]-hours[n-newSteadyHours] == newSteadyHours-1, nil
	}
	for i := steadyHours - 1; i < len(hours); i++ {
		if hours[i]-hours[i-steadyHours+1] < silentWindow {
			return true, nil
		}
	}
	return false, nil
}

// sourceEnded tells a deleted source from one that sends again.
func (s *Service) sourceEnded(ctx context.Context, _ health.Code, id string) (health.EndReason, error) {
	var n int
	if err := s.cfg.Config.Reader().QueryRowContext(ctx, `SELECT count(*) FROM logs_sources WHERE id = ?`, id).Scan(&n); err != nil {
		return "", fmt.Errorf("logs: reading a source: %w", err)
	}
	if n == 0 {
		return health.EndRemoved, nil
	}
	return health.EndRecovered, nil
}

// checkStorage reports the two states logs.db marks: storing is paused, and lines were deleted because of the disk.
func (s *Service) checkStorage(ctx context.Context) ([]health.Problem, bool, error) {
	var paused, early sql.NullString
	if err := s.cfg.Volume.Reader().QueryRowContext(ctx, `SELECT disk_paused_at, disk_alerted_at FROM logs_volume WHERE id = 1`).Scan(&paused, &early); err != nil {
		return nil, false, fmt.Errorf("logs: reading the storage marks: %w", err)
	}
	var out []health.Problem
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	switch {
	case paused.Valid:
		s.pauseSeen = s.now()
		out = append(out, health.Problem{Code: "logs.storage_paused", Object: "Log storage", Link: RetentionLink,
			Detail: "The disk is nearly full for reasons other than the logs. New lines are not stored; detection from them goes on."})
	case !s.pauseSeen.IsZero() && s.now().Sub(s.pauseSeen) < resumeHold:
		out = append(out, health.Problem{Code: "logs.storage_paused", Unknown: true})
	}
	if early.Valid {
		out = append(out, health.Problem{Code: "logs.deleted_early", Object: "Log storage", Link: RetentionLink,
			Detail: "The oldest logs were deleted to keep the free space the disk needs."})
	}
	return out, true, nil
}

// checkDropped reports lines the listener or the store lost lately; a paused store is told by checkStorage.
func (s *Service) checkDropped(context.Context) ([]health.Problem, bool, error) {
	srv := s.listening.Load()
	if srv == nil {
		return nil, false, nil
	}
	st := srv.Stats()
	total := st.RateDropped + st.QueueDropped + st.SinkLost
	now := s.now()
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if total > s.droppedSeen {
		s.droppedRise = now
	}
	s.droppedSeen = total // the counters of a new listener start at zero
	if s.droppedRise.IsZero() && now.Sub(time.Unix(0, s.listenSince.Load())) < linesDroppedFor {
		return []health.Problem{{Code: "logs.lines_dropped", Unknown: true}}, true, nil // too short since the start to say
	}
	if s.droppedRise.IsZero() || now.Sub(s.droppedRise) >= linesDroppedFor {
		return nil, true, nil
	}
	return []health.Problem{{Code: "logs.lines_dropped", Object: "Log collection", Link: "/logs",
		Detail: fmt.Sprintf("Since log collection started: %d lines over a source's rate limit, %d when the queue was full, %d that could not be stored.", st.RateDropped, st.QueueDropped, st.SinkLost)}}, true, nil
}

// checkThreatMatch reports that the last lookups of the threat feeds failed.
func (s *Service) checkThreatMatch(ctx context.Context) ([]health.Problem, bool, error) {
	if s.cfg.Feeds == nil || !s.cfg.Feeds.On() {
		return nil, true, nil
	}
	stale := s.iocWarned.Load() != nil && s.now().Sub(time.Unix(0, s.iocFailed.Load())) >= threatMatchFresh
	if stale || s.iocWarned.Load() == nil && !s.iocWorked.Load() {
		// No line asks: ask the lists about a documentation address, a read of the box's own data.
		if _, _, err := s.cfg.Feeds.Lookup(ctx, signature.KindIP, "192.0.2.1"); err != nil {
			s.noteLookupFailure(ctx, err)
		} else {
			s.iocWarned.Store(nil)
			s.iocWorked.Store(true)
		}
	}
	if s.iocWarned.Load() == nil {
		if !s.iocWorked.Load() {
			return []health.Problem{{Code: "logs.threat_match_off", Unknown: true}}, true, nil
		}
		return nil, true, nil
	}
	return []health.Problem{{Code: "logs.threat_match_off", Object: "Threat matching", Link: "/settings/feeds",
		Detail: "The threat lists cannot be read, so lines are stored without a match."}}, true, nil
}

// siemState is what the forwarder saw last; in memory, set by the job.
type siemState struct {
	tried  bool
	since  time.Time // the first failure since the last delivery; zero while delivering
	reason string
}

func (s *Service) noteSiem(reason string) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	s.siem.tried = true
	switch {
	case reason == "":
		s.siem.since, s.siem.reason = time.Time{}, ""
	default:
		if s.siem.since.IsZero() {
			s.siem.since = s.now()
		}
		s.siem.reason = reason
	}
}

// checkSiem reports that nothing has reached the SIEM since a send failed. After a restart, until something is sent, what was
// open stays open.
func (s *Service) checkSiem(ctx context.Context) ([]health.Problem, bool, error) {
	cfg, err := s.loadSiem(ctx, s.cfg.Config.Reader(), false)
	if err != nil {
		return nil, false, err
	}
	if !cfg.Enabled {
		return nil, true, nil
	}
	s.healthMu.Lock()
	st := s.siem
	s.healthMu.Unlock()
	switch {
	case !st.tried:
		return []health.Problem{{Code: "siem.not_delivering", Unknown: true}}, true, nil
	case st.since.IsZero():
		return nil, true, nil
	}
	name := cfg.Host
	if cfg.Format == "json" {
		name = "SIEM webhook"
	}
	detail := fmt.Sprintf("%s No record has been delivered since %s.", st.reason, orgtime.StampZone(st.since, orgtime.At(ctx, s.cfg.Zone)))
	if n := s.siemQ.droppedCount(); n > 0 {
		detail += fmt.Sprintf(" %d records were dropped because the queue was full.", n)
	}
	return []health.Problem{{Code: "siem.not_delivering", Object: name, Detail: detail, Link: "/settings/siem"}}, true, nil
}
