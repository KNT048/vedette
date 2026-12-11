package exposure

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/modules/scan/commonports"
)

// nmap's disruptive scripts (password guessing, denial of service and the login and crash checks) are the last step of a deep scan
// whose run allows the disruptive checks (runMode: the settings of the run's set; an automatic scan only with a confirmed group). They used to run inside the deep scan's first nmap run, before every other engine: a firewall that bans the box, or that the
// brute-force load overwhelms, then made the templates, ZAP and OpenVAS talk to nothing. Now the first nmap run is the sweep of every
// port with service identification and the safe scripts, and the disruptive scripts run after OpenVAS, on the open ports the scan
// found, so such a ban costs only this step.

// DisruptiveScanner is implemented by a ServiceScanner that runs nmap's disruptive scripts on the open ports of an address
// (cmd/vedette: sensor-active's ScanDisruptive), with the probe row before the job. A call that could not run for a reason the page
// may show returns *NotNeeded or *NotRun. The step's bound comes with ctx (StepBound), counted from when nmap is granted to the call;
// a call it ended returns context.DeadlineExceeded. ServiceScan.Scripts holds the script results.
type DisruptiveScanner interface {
	ScanDisruptive(ctx context.Context, t ScanTarget, ip netip.Addr, ports []int) (ServiceScan, error)
}

// DisruptiveTimeout bounds the step on each address, from when nmap is granted to it (a wait in nmap's queue does not count): nmap's
// own host timeout of the run (nmapargv.DisruptiveHostTimeout, 30 minutes) plus the checks around the job. cmd/vedette holds them
// together in a test.
const DisruptiveTimeout = 40 * time.Minute

// keyScriptDisruptive is the key space of a finding the disruptive scripts confirmed: an issue of the surface engine like keyScript,
// apart from it, so the deep scan's first nmap run (which does not run these scripts) never takes it for fixed. Only a later run of
// the disruptive scripts that finished on the address does.
const keyScriptDisruptive = "nse-disruptive:"

// The notes of the step.
const (
	notDisruptiveOff        = "The disruptive checks are not part of this scan."
	notDisruptiveNoScanner  = "nmap's disruptive scripts are not set up on this box."
	notDisruptiveNoAddress  = "No address of this scan got the deep scan with the disruptive checks allowed, so nmap's disruptive scripts did not run."
	notDisruptiveNoPorts    = "No open port was found for nmap's disruptive scripts to check."
	notDisruptiveEverywhere = "More than 40 ports answered, more than a normal box exposes (a router or firewall that answers for every port looks like this), so nmap's disruptive scripts were not sent over them."
	notDisruptiveFail       = "nmap's disruptive scripts failed, so they checked nothing. The box log has the error."
	notDisruptiveSlow       = "nmap's disruptive scripts did not finish within %d minutes, so what they found is not shown."
	// notDisruptiveUnfinished: the run ended, but the scanner says its batch did not finish on some ports: their findings stay as they were.
	notDisruptiveUnfinished = "They did not finish on %s of %s, so what they found there before stays open."
)

// disruptiveStep is the last step of a deep scan: nmap's disruptive scripts on the open ports this scan found on the target (an IP
// target, or each deep-scanned address of a domain), then the liveness check. What they confirm is written as issues of the surface engine (keyScriptDisruptive).
// A stop of the run leaves the step to the run's end (close).
func (s *Service) disruptiveStep(ctx context.Context, x *corerun.Exec, ex *scanExec, user string, t Target, c Content, deep []deepAddr) {
	rs := runStepsOf(ctx)
	mode := ex.mode
	lt := liveTarget(t, user)
	if s.skipIfGone(ctx, lt, c, stepKeyDisruptive) {
		return
	}
	ds, _ := s.cfg.Services.(DisruptiveScanner)
	switch {
	case !mode.Disruptive && ex.unconfirmed&ackGroups != 0: // turned on for automatic scans and not confirmed
		rs.skip(ctx, stepKeyDisruptive, notUnconfirmed)
		return
	case !mode.Disruptive && mode.Off&(GroupDoS|GroupLogins|GroupChange) == 0:
		rs.skip(ctx, stepKeyDisruptive, notDisruptiveOff)
		return
	case !mode.Disruptive: // the rules allow them, this target's settings turned every group off
		rs.skip(ctx, stepKeyDisruptive, NotBySettings(ex.set))
		return
	case ds == nil:
		rs.skip(ctx, stepKeyDisruptive, notDisruptiveNoScanner)
		return
	}
	type addr struct {
		st ScanTarget
		ip netip.Addr
	}
	var addrs []addr
	var reused []string // the addresses whose disruptive results a domain's step reused (INV-47)
	if t.Kind == KindIP {
		ip, err := netip.ParseAddr(t.Value)
		if err != nil {
			return
		}
		addrs = append(addrs, addr{s.scanTarget(ctx, t, user, ex.set, mode), ip})
	} else {
		st := s.scanTarget(ctx, t, user, ex.set, mode)
		for _, a := range deep {
			if src := s.observerOf(ctx).reusedOf(a.ip.String()); src != nil { // INV-47: nothing is sent again
				if src.disruptive {
					reused = append(reused, clipText("Not run again on "+a.ip.String()+": "+s.reuseLine(src)+".", maxLineText))
				}
				continue
			}
			stD, line, err := s.deepGate(ctx, st, a.ip)
			if err != nil {
				return
			}
			if line == "" && stD.Mode.Disruptive { // every deep-scanned address of the proven domain
				addrs = append(addrs, addr{stD, a.ip})
			}
		}
	}
	if len(addrs) == 0 && len(reused) > 0 {
		rs.skip(ctx, stepKeyDisruptive, strings.Join(reused, " "))
		return
	}
	if len(addrs) == 0 {
		rs.skip(ctx, stepKeyDisruptive, notDisruptiveNoAddress)
		return
	}
	open := openPorts(c)
	if !slices.ContainsFunc(addrs, func(a addr) bool { return len(open[a.ip.String()]) > 0 }) {
		rs.skip(ctx, stepKeyDisruptive, notDisruptiveNoPorts)
		return
	}
	if slices.ContainsFunc(addrs, func(a addr) bool { return len(open[a.ip.String()]) > commonports.MaxBelievableOpen }) {
		rs.skip(ctx, stepKeyDisruptive, notDisruptiveEverywhere) // a router or SYN proxy answering for every port: nothing real to check
		return
	}
	if !s.beforeEngine(ctx, lt, &c, stepKeyDisruptive, stepNameDisruptive, "scripts") {
		return
	}
	rs.start(ctx, stepKeyDisruptive)
	rs.reportTo(stepKeyDisruptive)
	defer rs.reportTo("")
	var notes []string
	var rows []ScriptRow
	finished := map[string]bool{}
	failed, ran := false, false
	for _, a := range addrs {
		k := a.ip.String()
		ports := slices.DeleteFunc(slices.Clone(open[k]), func(p int) bool { return s.lostPort(ctx, k, p) || a.st.Skips(p) })
		if len(ports) == 0 { // every open port of it stopped answering earlier in the run: the note says so
			if len(open[k]) > 0 {
				notes = append(notes, clipText("Not run on "+k+". "+s.lostText(ctx, lt, map[string][]int{k: s.observerOf(ctx).lostOf()[k]}), maxLineText))
			}
			continue
		}
		// The step's bound goes with the call: the scanner counts it from when nmap is granted to it, never the wait in its queue.
		res, err := ds.ScanDisruptive(withStepBound(ctx, stepKeyDisruptive, DisruptiveTimeout), a.st, a.ip, ports)
		slow := errors.Is(err, context.DeadlineExceeded)
		reason, cause, notRan := whyNot(err)
		switch {
		case ctx.Err() != nil: // stopped: the run's end says so
			return
		case err == nil:
			// The scripts ran to the end on the ports they were given, but a batch the scanner says did not finish read nothing
			// there; the address as a whole (a finding about no port) only when every port open on it ran: a port lost earlier in
			// the run or skipped by its settings was not given to them.
			ran = true
			done := slices.DeleteFunc(slices.Clone(ports), func(p int) bool { return slices.Contains(res.Unfinished, p) })
			for _, p := range done {
				finished[scriptPortKey(k, p)] = true
			}
			if len(done) == len(open[k]) {
				finished[k] = true
			}
			got, vuln := 0, 0
			for _, r := range sanitizeScripts(res.Scripts) {
				if r.IP == k {
					rows = append(rows, r)
					got++
					if r.vulnerable() {
						vuln++
					}
				}
			}
			notes = append(notes, fmt.Sprintf("Ran on %s of %s: %s, %d saying VULNERABLE.", plural(len(ports), "open port"), k, plural(got, "result"), vuln))
			if n := len(ports) - len(done); n > 0 {
				notes = append(notes, fmt.Sprintf(notDisruptiveUnfinished, plural(n, "port"), k))
			}
		case notRan:
			line := clipText("Did not run on "+k+": "+reason, maxLineText)
			notes = append(notes, line)
			notRunOn(ctx, stepKeyDisruptive, cause, line) // it should have run there: the step and the run say so
		case slow || errors.Is(err, ErrServicesTimedOut):
			failed = true
			notes = append(notes, fmt.Sprintf(notDisruptiveSlow, int(DisruptiveTimeout/time.Minute)))
		default:
			failed = true
			s.cfg.Log.ErrorContext(ctx, "exposure: nmap's disruptive scripts failed", "target", t.Value, "ip", k, "error", err)
			notes = append(notes, notDisruptiveFail)
		}
	}
	note := strings.Join(append(notes, reused...), " ")
	if len(rows) > 0 || len(finished) > 0 {
		fresh, err := s.writeDisruptive(ctx, t, x.ID(), rows, finished)
		if err != nil {
			s.cfg.Log.ErrorContext(ctx, "exposure: storing what nmap's disruptive scripts found failed", "target", t.Value, "error", err)
			rs.end(ctx, stepKeyDisruptive, corerun.Failed, "What nmap's disruptive scripts found could not be stored.")
			return
		}
		s.alertNews(ctx, t, x.ID(), stepKeyDisruptive, ex.first, nil, fresh)
	}
	switch {
	case failed && !ran:
		rs.end(ctx, stepKeyDisruptive, corerun.Failed, note)
	case failed:
		rs.end(ctx, stepKeyDisruptive, corerun.Partial, note)
	case !ran:
		rs.skip(ctx, stepKeyDisruptive, cmp.Or(note, notDisruptiveNoPorts))
	default:
		rs.end(ctx, stepKeyDisruptive, corerun.Done, note)
	}
}

// writeDisruptive writes the issues of the disruptive scripts of a scan whose other rows are written: what they confirmed, and, where
// they finished (finished: scriptPortKey of each port, and "ip" of an address whose every open port they finished on), the earlier
// findings of these scripts they no longer confirm are gone.
func (s *Service) writeDisruptive(ctx context.Context, t Target, runID string, rows []ScriptRow, finished map[string]bool) ([]NewIssue, error) {
	wctx, cancel := context.WithTimeout(store.Detach(ctx), saveTimeout)
	defer cancel()
	issues := scriptIssues(rows, keyScriptDisruptive)
	covered := func(x issueWhere) bool { // on its own port where the scripts finished, or about the address where they finished on every port
		if !strings.HasPrefix(x.key, keyScriptDisruptive) {
			return false
		}
		if x.service {
			return x.seen && finished[scriptPortKey(x.ip, x.port)]
		}
		return finished[ipKey(x.ip)]
	}
	var out []NewIssue
	err := s.write(wctx, func(tx *sql.Tx, _ func(string, any)) error {
		if _, err := loadTarget(wctx, tx, t.ID); err != nil {
			return err
		}
		hosts, err := storedHostAddrs(wctx, tx, t)
		if err != nil {
			return err
		}
		fresh, reopened, err := writeIssues(wctx, tx, t.ID, runID, store.FormatTS(s.clock()), hosts, issues, engineSet{EngineSurface: len(finished) > 0},
			map[IssueEngine]coverFunc{EngineSurface: covered})
		if err != nil {
			return err
		}
		again, err := s.auditAgain(wctx, tx, reopened)
		if err != nil {
			return err
		}
		var countErr error
		if err := updateSummary(wctx, tx, runID, func(sum *scanSummary) {
			if sum.Counts != nil {
				sum.Counts.NewIssues += len(fresh)
				countErr = rowCounts(wctx, tx, t.ID, sum.Counts)
			}
		}); err != nil {
			return err
		}
		if countErr != nil {
			return countErr
		}
		out, err = issueHolders(wctx, tx, fresh, again)
		return err
	})
	return out, err
}
