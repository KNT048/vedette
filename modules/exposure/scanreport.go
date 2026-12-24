package exposure

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	corerun "github.com/knt048/vedette/core/run"
	"github.com/knt048/vedette/core/store"
)

// The report of a scan (#1516). When a scan that wrote its rows ends (done, partial or stopped), the box reads what it left and keeps it
// with the scan (exp_scan.summary "report"), so its run page shows the report as it was when the scan ended, whatever later scans change:
// what opened and closed since the previous scan, the issues new in this scan (an exploited CVE marked), the risky services open to the
// Internet (remote desktop, file sharing, databases, remote shells: services that should not answer the whole Internet, named whatever
// engine found them, never a separate alert), and the open issues by severity with the most severe listed. When the target's deep-scan
// settings say so (report_email), the report is also emailed to the recipients of the email alert channel (ReportMail), for a scheduled
// scan and a Scan now alike. A scan that wrote nothing (it failed or was stopped before its save step) has no report.

// reportMax bounds each list of a report; the totals count the rest.
const reportMax = 50

// ReportService is one service in a report: where it answers (the target that holds its row: a name or an address), its address and
// port, what it is, and for a risky service how risky and why.
type ReportService struct {
	Where   string `json:"where"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Risk    string `json:"risk,omitempty"` // risky services only: "high" or "medium"
	Why     string `json:"why,omitempty"`  // risky services only: what it is and why it should not be open to everyone
}

// ReportIssue is one issue in a report.
type ReportIssue struct {
	ID        string   `json:"id"`
	Where     string   `json:"where"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	CVEs      []string `json:"cves"`
	Exploited bool     `json:"exploited"` // it carries a CVE exploited in the wild
}

// SeverityCounts counts open issues by severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// ReportEmailed is how the email of a report went: when, and the error when it did not.
type ReportEmailed struct {
	At    string `json:"at"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// ScanReport is the report of one scan (contract.ts ScanReport).
type ScanReport struct {
	RunID    string `json:"run_id"`
	TargetID string `json:"target_id"`
	Target   string `json:"target"`
	Mode     string `json:"mode"`
	// Set is the settings the scan used, "automatic" or "manual" (ScanView.Set); read with the report, never kept in it.
	Set     string `json:"set"`
	EndedAt string `json:"ended_at"`
	// Outcome is how the scan ended: done, partial (it did not check everything: an engine did not finish, a step was refused or
	// blocked), stopped (a person or the box stopped it) or failed; OutcomeReason says why when it is not done. A report of a scan
	// that is not done says so first, with what it did not check, so it never reads as a clean result.
	Outcome       string          `json:"outcome"`
	OutcomeReason string          `json:"outcome_reason,omitempty"`
	NotChecked    []NotCheckedRow `json:"not_checked"` // what the scan did not check and why (its "Not checked" lines), at most reportMax
	// Baseline: the target's first rows; nothing is new or closed "since the previous scan".
	Baseline            bool            `json:"baseline"`
	OpenServices        int             `json:"open_services"`
	NewServices         []ReportService `json:"new_services"`
	NewServicesTotal    int             `json:"new_services_total"`
	ClosedServices      []ReportService `json:"closed_services"`
	ClosedServicesTotal int             `json:"closed_services_total"`
	RiskyServices       []ReportService `json:"risky_services"`
	NewIssues           []ReportIssue   `json:"new_issues"`
	NewIssuesTotal      int             `json:"new_issues_total"`
	OpenIssues          SeverityCounts  `json:"open_issues"`
	TopIssues           []ReportIssue   `json:"top_issues"` // the most severe open issues, at most reportMax
	Emailed             *ReportEmailed  `json:"emailed"`    // nil: not emailed (the setting is off, or no mail path is wired)
}

// ReportMail is a scan report as an email; cmd/vedette sends it through notify's report mail to the recipients of the email alert
// channel. Path is the scan's run page on this box.
type ReportMail struct {
	Title, What, Action string
	Items               []string
	Path                string
}

// riskyService is what makes an open service risky on the Internet.
type riskyService struct {
	risk, what, why string
}

// The risky services, by the name an identification gives (nmap's service names) and by the port a service usually answers on, for a
// port no probe named. The list follows what external attack-surface products and CISA's guidance on internet-exposed management
// interfaces flag: remote desktops and shells, Windows file sharing, databases and caches, container and cluster control, and the old
// clear-text protocols.
var (
	riskyRemote = riskyService{"high", "Remote Desktop (RDP)", "remote control of a Windows machine: a favourite of ransomware gangs; reach it through a VPN"}
	riskySMB    = riskyService{"high", "Windows file sharing (SMB)", "file shares and Windows remote calls must never answer the Internet"}
	riskyTelnet = riskyService{"high", "Telnet", "a remote shell that sends passwords in clear text"}
	riskyVNC    = riskyService{"high", "VNC remote desktop", "remote control of a screen, often with a weak or no password"}
	riskyDocker = riskyService{"high", "Docker API", "whoever reaches it runs containers on the host"}
	riskySSH    = riskyService{"medium", "SSH remote shell", "keep it to keys only, or to the addresses that need it"}
	riskyFTP    = riskyService{"medium", "FTP", "file transfer that sends passwords in clear text"}
	riskySNMP   = riskyService{"medium", "SNMP", "device management that can leak its whole configuration"}
	riskyRPC    = riskyService{"high", "Windows RPC", "Windows remote calls must never answer the Internet"}
)

func riskyDB(name string) riskyService {
	return riskyService{"high", name + " database", "a database must be reached by its applications, never by the whole Internet"}
}

var riskyByName = map[string]riskyService{
	"ms-wbt-server": riskyRemote, "microsoft-ds": riskySMB, "netbios-ssn": riskySMB, "msrpc": riskyRPC, "telnet": riskyTelnet,
	"vnc": riskyVNC, "docker": riskyDocker, "ssh": riskySSH, "ftp": riskyFTP, "snmp": riskySNMP,
	"ms-sql-s": riskyDB("Microsoft SQL Server"), "mysql": riskyDB("MySQL"), "postgresql": riskyDB("PostgreSQL"), "oracle-tns": riskyDB("Oracle"),
	"mongodb": riskyDB("MongoDB"), "mongod": riskyDB("MongoDB"), "redis": riskyDB("Redis"), "elasticsearch": riskyDB("Elasticsearch"),
	"couchdb": riskyDB("CouchDB"), "memcache": riskyDB("Memcached"), "memcached": riskyDB("Memcached"),
}

var riskyByPort = map[int]riskyService{
	3389: riskyRemote, 445: riskySMB, 139: riskySMB, 135: riskyRPC, 23: riskyTelnet, 5900: riskyVNC, 5901: riskyVNC, 2375: riskyDocker,
	2376: riskyDocker, 22: riskySSH, 21: riskyFTP, 161: riskySNMP,
	1433: riskyDB("Microsoft SQL Server"), 3306: riskyDB("MySQL"), 5432: riskyDB("PostgreSQL"), 1521: riskyDB("Oracle"),
	27017: riskyDB("MongoDB"), 6379: riskyDB("Redis"), 9200: riskyDB("Elasticsearch"), 5984: riskyDB("CouchDB"), 11211: riskyDB("Memcached"),
}

// riskOf says whether an open service is risky on the Internet: by the name a probe gave it, else by its port when nothing named it
// (or only the usual service of the port did). A web service (is_web) on a database port is the database's own HTTP API: still risky.
func riskOf(name, ident string, port int) (riskyService, bool) {
	if r, ok := riskyByName[strings.ToLower(name)]; ok {
		return r, true
	}
	if ident == "probed" && name != "" { // a probe named something else on that port: believe the probe
		return riskyService{}, false
	}
	r, ok := riskyByPort[port]
	return r, ok
}

// reportTries is how often building and storing a report is tried: nothing rebuilds it later, so a busy database must not lose it.
const reportTries = 3

// finishReport builds the report of a scan that ended, keeps it with the scan and emails it when the target asks for it. An error
// says the scan has no report; a mail that failed is recorded on the report and is not one.
func (s *Service) finishReport(ctx context.Context, runID, targetID string, closed []string, outcome, why string) error {
	ctx, cancel := context.WithTimeout(store.Detach(ctx), saveTimeout)
	defer cancel()
	t, err := loadTarget(ctx, s.cfg.DB.Reader(), targetID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil // deleted while it ran
		}
		return err
	}
	var r ScanReport
	for try := range reportTries {
		if try > 0 {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(time.Duration(try) * 100 * time.Millisecond):
			}
		}
		if r, err = s.buildReport(ctx, runID, t, closed); err != nil {
			continue
		}
		r.Outcome, r.OutcomeReason = outcome, clipText(why, 1000)
		// the report is stored first: a mail server that hangs never costs the run page its report
		if err = s.write(ctx, func(tx *sql.Tx, _ func(string, any)) error {
			return updateSummary(ctx, tx, runID, func(sum *scanSummary) { sum.Report = &r })
		}); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("exposure: the report of scan %s: %w", runID, err)
	}
	if !t.Deep.ReportEmail || s.cfg.ReportMail == nil {
		return nil
	}
	mctx, stop := context.WithTimeout(store.Detach(ctx), reportMailTimeout)
	n, err := s.cfg.ReportMail(mctx, reportMail(r, s.loc()))
	stop()
	e := ReportEmailed{At: store.FormatTS(s.clock()), OK: err == nil}
	detail := fmt.Sprintf("the report of scan %s, mailed to the %s of the email alert channel", runID, plural(n, "recipient"))
	if err != nil {
		e.Error = clipText(err.Error(), 300)
		detail = fmt.Sprintf("the report of scan %s was not mailed: %s", runID, e.Error)
		s.cfg.Log.WarnContext(ctx, "exposure: emailing the scan report failed", "run", runID, "error", err)
	}
	wctx, done := context.WithTimeout(store.Detach(ctx), saveTimeout)
	defer done()
	if err := s.write(wctx, func(tx *sql.Tx, _ func(string, any)) error { // data that left the box: audited (INV-48)
		if err := updateSummary(wctx, tx, runID, func(sum *scanSummary) {
			if sum.Report != nil {
				sum.Report.Emailed = &e
			}
		}); err != nil {
			return err
		}
		return s.audit(wctx, tx, SystemUser, "exposure.report_email", t.Value, auditClip(detail))
	}); err != nil {
		s.cfg.Log.WarnContext(ctx, "exposure: recording the scan report email failed", "run", runID, "error", err)
	}
	return nil
}

// reportMailTimeout bounds one email of a report, apart from the writes around it.
const reportMailTimeout = 2 * time.Minute

// scanOutcome is how a scan whose rows were written ended, and why when it is not done: the result its run takes (runScan).
func scanOutcome(res corerun.Result, err error, stopped bool) (string, string) {
	switch {
	case err != nil && stopped:
		return "stopped", "The scan was stopped before it finished: what it had saved is reported."
	case err != nil:
		return "failed", failNote(err) // never the raw error: the reason goes to the API and the email
	case res.Status == corerun.Partial:
		return "partial", cmp.Or(res.Error, "The scan did not check everything.")
	}
	return "done", ""
}

// buildReport reads the report of run runID of target t from the rows: the rows this run saw last (last_run_id) on every target that
// holds them (a domain's scan writes the names its children own on the children), new when they opened during the run; closed are the
// services the run closed.
func (s *Service) buildReport(ctx context.Context, runID string, t Target, closed []string) (ScanReport, error) {
	q := s.cfg.DB.Reader()
	r := ScanReport{RunID: runID, TargetID: t.ID, Target: t.Value, EndedAt: store.FormatTS(s.clock()),
		NewServices: []ReportService{}, ClosedServices: []ReportService{}, RiskyServices: []ReportService{}, NewIssues: []ReportIssue{}, TopIssues: []ReportIssue{}}
	var started sql.NullString
	var doc string
	if err := q.QueryRowContext(ctx, `SELECT x.mode, x.summary, r.started_at FROM exp_scan x JOIN core_run r ON r.id = x.run_id WHERE x.run_id = ?`, runID).
		Scan(&r.Mode, &doc, &started); err != nil {
		return r, fmt.Errorf("the scan: %w", err)
	}
	r.NotChecked = []NotCheckedRow{}
	var sum scanSummary
	if err := json.Unmarshal([]byte(doc), &sum); err == nil {
		r.NotChecked = append(r.NotChecked, sum.NotChecked[:min(len(sum.NotChecked), reportMax)]...)
	}
	from := cmp.Or(started.String, r.EndedAt)
	var others int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM exp_scan WHERE target_id = ? AND run_id <> ? AND json_extract(summary, '$.counts') IS NOT NULL`,
		t.ID, runID).Scan(&others); err != nil {
		return r, fmt.Errorf("the earlier scans: %w", err)
	}
	r.Baseline = others == 0

	rows, err := q.QueryContext(ctx, `SELECT g.value, s.ip, s.port, s.name, s.product, s.version, s.ident, ifnull(s.opened_at, s.first_seen) >= ?
		FROM exp_service s JOIN exp_target g ON g.id = s.target_id WHERE s.last_run_id = ? AND s.state = 'open' ORDER BY g.value, s.ip, s.port`, from, runID)
	if err != nil {
		return r, fmt.Errorf("the services: %w", err)
	}
	for rows.Next() {
		var v ReportService
		var name, product, version, ident string
		var fresh bool
		if err := rows.Scan(&v.Where, &v.IP, &v.Port, &name, &product, &version, &ident, &fresh); err != nil {
			_ = rows.Close()
			return r, fmt.Errorf("the services: %w", err)
		}
		v.Service = serviceWords(name, product, version)
		r.OpenServices++
		if risk, ok := riskOf(name, ident, v.Port); ok {
			rv := v
			rv.Risk, rv.Why, rv.Service = risk.risk, risk.why, risk.what
			if product != "" {
				rv.Service += ": " + strings.TrimSpace(product+" "+version)
			}
			if len(r.RiskyServices) < reportMax {
				r.RiskyServices = append(r.RiskyServices, rv)
			}
		}
		if fresh && !r.Baseline {
			r.NewServicesTotal++
			if len(r.NewServices) < reportMax {
				r.NewServices = append(r.NewServices, v)
			}
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return r, fmt.Errorf("the services: %w", err)
	}
	slices.SortStableFunc(r.RiskyServices, func(a, b ReportService) int { return cmp.Compare(serviceRiskRank(b.Risk), serviceRiskRank(a.Risk)) })

	if len(closed) > 0 && !r.Baseline {
		ids, err := json.Marshal(closed)
		if err != nil {
			return r, fmt.Errorf("the closed services: %w", err)
		}
		rows, err := q.QueryContext(ctx, `SELECT g.value, s.ip, s.port, s.name, s.product, s.version FROM exp_service s JOIN exp_target g ON g.id = s.target_id
			WHERE s.id IN (SELECT value FROM json_each(?)) ORDER BY g.value, s.ip, s.port`, string(ids))
		if err != nil {
			return r, fmt.Errorf("the closed services: %w", err)
		}
		for rows.Next() {
			var v ReportService
			var name, product, version string
			if err := rows.Scan(&v.Where, &v.IP, &v.Port, &name, &product, &version); err != nil {
				_ = rows.Close()
				return r, fmt.Errorf("the closed services: %w", err)
			}
			v.Service = serviceWords(name, product, version)
			r.ClosedServicesTotal++
			if len(r.ClosedServices) < reportMax {
				r.ClosedServices = append(r.ClosedServices, v)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return r, fmt.Errorf("the closed services: %w", err)
		}
	}

	rows, err = q.QueryContext(ctx, `SELECT i.id, g.value, i.title, i.severity, i.cves, i.exploited IS 1, ifnull(i.opened_at, i.first_seen) >= ?
		FROM exp_issue i JOIN exp_target g ON g.id = i.target_id WHERE i.last_run_id = ? AND i.state = 'open'
		ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, i.title, i.id`, from, runID)
	if err != nil {
		return r, fmt.Errorf("the issues: %w", err)
	}
	type issueRow struct {
		ReportIssue
		raw   string
		fresh bool
	}
	var issues []issueRow
	for rows.Next() {
		var i issueRow
		if err := rows.Scan(&i.ID, &i.Where, &i.Title, &i.Severity, &i.raw, &i.Exploited, &i.fresh); err != nil {
			_ = rows.Close()
			return r, fmt.Errorf("the issues: %w", err)
		}
		issues = append(issues, i)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return r, fmt.Errorf("the issues: %w", err)
	}
	for _, i := range issues {
		switch i.Severity {
		case "critical":
			r.OpenIssues.Critical++
		case "high":
			r.OpenIssues.High++
		case "medium":
			r.OpenIssues.Medium++
		case "low":
			r.OpenIssues.Low++
		default:
			r.OpenIssues.Info++
		}
		listed := len(r.TopIssues) < reportMax || i.fresh && !r.Baseline && len(r.NewIssues) < reportMax
		if !listed {
			if i.fresh && !r.Baseline {
				r.NewIssuesTotal++
			}
			continue
		}
		i.CVEs = []string{}
		_ = json.Unmarshal([]byte(i.raw), &i.CVEs)
		if !i.Exploited {
			if hit, err := s.exploitedOf(ctx, i.raw); err == nil && hit != "" {
				i.Exploited = true
			}
		}
		if len(r.TopIssues) < reportMax {
			r.TopIssues = append(r.TopIssues, i.ReportIssue)
		}
		if i.fresh && !r.Baseline {
			r.NewIssuesTotal++
			if len(r.NewIssues) < reportMax {
				r.NewIssues = append(r.NewIssues, i.ReportIssue)
			}
		}
	}
	return r, nil
}

func serviceRiskRank(r string) int {
	if r == "high" {
		return 1
	}
	return 0
}

// serviceWords names a service: its product and version when identified, else its name ("" when nothing named it: "unknown service").
func serviceWords(name, product, version string) string {
	switch {
	case product != "":
		return strings.TrimSpace(product + " " + version)
	case name != "":
		return name
	}
	return "unknown service"
}

// ReportOf is GET /exposure/scans/{run_id}/report: the report kept with a scan; 404 while the scan runs or when it wrote nothing.
func (s *Service) ReportOf(ctx context.Context, runID string) (ScanReport, error) {
	var doc string
	var auto sql.NullInt64
	var trigger string
	err := s.cfg.DB.Reader().QueryRowContext(ctx, `SELECT x.summary, x.auto, r.trigger FROM exp_scan x JOIN core_run r ON r.id = x.run_id WHERE x.run_id = ?`, runID).Scan(&doc, &auto, &trigger)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanReport{}, apiErr(404, "not_found", "There is no external scan with this id.")
	}
	if err != nil {
		return ScanReport{}, fmt.Errorf("reading the scan report: %w", err)
	}
	var sum scanSummary
	if err := json.Unmarshal([]byte(doc), &sum); err != nil || sum.Report == nil {
		return ScanReport{}, apiErr(404, "no_report", "This scan has no report: it is still running, it saved nothing, or it ran before reports were kept.")
	}
	rep := *sum.Report
	rep.Set = scanSetOf(auto, trigger).String()
	return rep, nil
}

// reportMail words a report as an email: the numbers in its text, the risky services and the new issues as its lines (the most
// urgent first), and the run page as its link.
func reportMail(r ScanReport, loc *time.Location) ReportMail {
	exploited := 0
	for _, i := range r.NewIssues {
		if i.Exploited {
			exploited++
		}
	}
	open := r.OpenIssues.Critical + r.OpenIssues.High + r.OpenIssues.Medium + r.OpenIssues.Low + r.OpenIssues.Info
	head := "Scan report"
	switch r.Outcome {
	case "partial":
		head = "Scan report (partly done)"
	case "stopped":
		head = "Scan report (stopped)"
	case "failed":
		head = "Scan report (failed)"
	}
	m := ReportMail{Title: fmt.Sprintf("%s: %s, %s, %s", head, r.Target, plural(r.OpenServices, "open service"), plural(open, "open issue")),
		Path: "/runs/" + r.RunID}
	ended := r.EndedAt
	if at, err := time.Parse(time.RFC3339, r.EndedAt); err == nil {
		ended = orgtime.Stamp(at, loc)
	}
	what := []string{fmt.Sprintf("The %s scan of %s ended %s.", r.Mode, r.Target, ended)}
	if r.Outcome != "" && r.Outcome != "done" { // first, so it never reads as a clean result
		what = append(what, "It did not check everything, so what it did not see may still be exposed: "+strings.TrimSuffix(r.OutcomeReason, ".")+".")
	}
	if len(r.NotChecked) > 0 { // in the text, which is never cut, not in the lines (a message keeps the first 20)
		var nc []string
		for _, n := range r.NotChecked {
			nc = append(nc, strings.TrimSuffix(n.Text, "."))
		}
		what = append(what, "Not checked: "+clipText(strings.Join(nc, "; "), 1500)+".")
	}
	if r.Baseline {
		what = append(what, "This is its first scan: what it found is the starting point the next scans compare with.")
	} else {
		what = append(what, fmt.Sprintf("Since the previous scan: %s, %s closed, %s.", plural(r.NewServicesTotal, "new open service"),
			plural(r.ClosedServicesTotal, "service"), plural(r.NewIssuesTotal, "new issue")))
		if exploited > 0 {
			what = append(what, plural(exploited, "new issue")+" carries a CVE exploited in the wild.")
		}
	}
	if n := len(r.RiskyServices); n > 0 {
		what = append(what, plural(n, "risky service")+" open to the Internet.")
	}
	what = append(what, fmt.Sprintf("Open issues: %d critical, %d high, %d medium, %d low.", r.OpenIssues.Critical, r.OpenIssues.High, r.OpenIssues.Medium, r.OpenIssues.Low))
	m.What = strings.Join(what, " ")
	// the lines, most urgent first (a message keeps the first 20): new issues exploited in the wild, the risky services, the other new
	// issues, then what opened
	issue := func(i ReportIssue) string {
		line := fmt.Sprintf("New issue (%s): %s on %s", i.Severity, i.Title, i.Where)
		if i.Exploited {
			line += ", exploited in the wild"
		}
		return line
	}
	for _, i := range r.NewIssues {
		if i.Exploited {
			m.Items = append(m.Items, issue(i))
		}
	}
	for _, v := range r.RiskyServices {
		m.Items = append(m.Items, fmt.Sprintf("Risky: %s open on %s port %d (%s)", v.Service, v.Where, v.Port, v.Why))
	}
	for _, i := range r.NewIssues {
		if !i.Exploited {
			m.Items = append(m.Items, issue(i))
		}
	}
	for _, v := range r.NewServices {
		m.Items = append(m.Items, fmt.Sprintf("Newly open: %s on %s port %d", v.Service, v.Where, v.Port))
	}
	switch {
	case r.Outcome != "" && r.Outcome != "done":
		m.Action = "Open the scan in Vedette to see why it did not check everything, then scan again."
	case exploited > 0 || len(r.RiskyServices) > 0:
		m.Action = "Fix the exploited issues first, and close the risky services or allow them only from the addresses that need them."
	case r.NewIssuesTotal > 0 || r.NewServicesTotal > 0:
		m.Action = "Check what is new: open the scan in Vedette for the details."
	default:
		m.Action = "Nothing new since the previous scan."
	}
	return m
}
