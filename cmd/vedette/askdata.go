package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/modules/ai"
	"github.com/knt048/vedette/modules/honeypot"
	"github.com/knt048/vedette/modules/notify"
)

// askAreaMax caps the rows of one area handed to the assistant's read_box, which filters and pages them.
const askAreaMax = 400

// aiAskArea is ai.Config.AskArea: the parts of the box beyond devices and findings, each as rows of short text (S-AI-5). Every column is chosen here:
// no log line, no text an attacker typed into a decoy, no secret, no name of the person who handled something. The services are read when asked, not
// when the box is built.
func aiAskArea(d *deps) func(context.Context, string) (ai.AreaData, bool, error) {
	module := map[string]string{ai.AreaIncidents: "notify", ai.AreaScans: "scan", ai.AreaExposure: "exposure", ai.AreaHoneypot: "honeypot", ai.AreaLogs: "logs", ai.AreaExploited: "feeds"}
	return func(ctx context.Context, area string) (ai.AreaData, bool, error) {
		id, ok := module[area]
		if !ok {
			return ai.AreaData{}, false, fmt.Errorf("ask area: unknown area")
		}
		if d.Reg != nil && !d.Reg.Enabled(id) {
			return ai.AreaData{}, false, nil
		}
		var out ai.AreaData
		var err error
		switch area {
		case ai.AreaIncidents:
			out, err = askIncidents(ctx, d)
		case ai.AreaScans:
			out, err = askScans(ctx, d)
		case ai.AreaExposure:
			out, err = askExposure(ctx, d)
		case ai.AreaHoneypot:
			if d.Honeypot == nil {
				return ai.AreaData{}, false, nil
			}
			out, err = askHoneypot(ctx, d.Honeypot)
		case ai.AreaLogs:
			var on bool
			if out, on, err = askLogs(ctx, d); err == nil && !on {
				return ai.AreaData{}, false, nil
			}
		case ai.AreaExploited:
			out, err = askExploited(ctx, d)
		}
		if err != nil {
			return ai.AreaData{}, false, fmt.Errorf("ask area %s: %w", area, err)
		}
		if len(out.Rows) > askAreaMax {
			out.Rows = out.Rows[:askAreaMax]
			out.Note = strings.TrimSpace(out.Note + fmt.Sprintf(" Only the first %d were read.", askAreaMax))
		}
		return out, true, nil
	}
}

// askWhatKinds are the incidents whose "What happened" is worded from what the box measured. Every other kind goes without it: a log incident quotes the
// line and the account names tried, which can hold a password typed in the wrong field (PRIVACY flow 3). A new kind is left out until it is added here.
var askWhatKinds = []notify.IncidentKind{notify.IncidentTrap, notify.IncidentBadAddress, notify.IncidentUnknownDevice, notify.IncidentIntrusion}

func askIncidents(ctx context.Context, d *deps) (ai.AreaData, error) {
	list, err := newNotify(d).Incidents(ctx)
	if err != nil {
		return ai.AreaData{}, err
	}
	out := ai.AreaData{What: "incidents", Columns: askIncidentColumns}
	slices.SortStableFunc(list, func(a, b notify.Incident) int { // open ones first; the list's own order (newest first) stays within
		x, y := a.Status != notify.StatusResolved, b.Status != notify.StatusResolved
		switch {
		case x == y:
			return 0
		case x:
			return -1
		}
		return 1
	})
	for _, i := range list {
		out.Rows = append(out.Rows, askIncidentRow(i))
	}
	return out, nil
}

// askIncidentColumns are the columns of the incidents, of the list and of one read by its id.
var askIncidentColumns = []string{"Incident", "Severity", "Status", "Devices", "Last seen", "Times", "What happened", "What to do"}

func askIncidentRow(i notify.Incident) ai.AskRow {
	what := ""
	if slices.Contains(askWhatKinds, i.Kind) {
		what = aiVal(i.What, 240)
	}
	action := aiVal(i.Action, 240)
	if i.Kind == notify.IncidentAccess { // what to do names the account, and the account names of a log are not for the AI yet
		action = ""
	}
	devs, find := askDevices(i.Devices)
	return ai.AskRow{Href: "/incidents/" + i.ID, Find: find, Cells: []string{aiVal(i.Title, 200), string(i.Severity), string(i.Status), devs, i.LastSeen,
		strconv.Itoa(i.Count), what, action}}
}

// askDevicesNamed and askDevicesLen bound the devices of a row: a cell is cut at 240 characters, and a list cut there would not say
// how many devices there are.
const askDevicesNamed, askDevicesLen = 10, 240

// askDevices is the devices of an incident as its row shows them: all of them, or how many there are with the first ones. find is then
// every name, so a search for one that is not shown still finds the incident.
func askDevices(devs []notify.Device) (cell, find string) {
	names := make([]string, len(devs))
	for k, v := range devs {
		names[k] = aiVal(v.Name, 64)
	}
	n := min(len(names), askDevicesNamed)
	if cell = strings.Join(names, ", "); n == len(names) && utf8.RuneCountInString(cell) <= askDevicesLen {
		return cell, ""
	}
	for ; n > 0; n-- {
		cell = fmt.Sprintf("%d devices: %s and %d more", len(names), strings.Join(names[:n], ", "), len(names)-n)
		if utf8.RuneCountInString(cell) <= askDevicesLen {
			break
		}
	}
	return cell, strings.Join(names, " ")
}

// aiAskIncident is ai.Config.AskIncident: one incident by its id, in the columns of the list, whose newest askAreaMax leave out the
// rest. Not found for an id the box does not hold and while notify is off.
func aiAskIncident(d *deps) func(context.Context, string) (ai.AreaData, bool, error) {
	return func(ctx context.Context, id string) (ai.AreaData, bool, error) {
		if d.Reg != nil && !d.Reg.Enabled(notify.ModuleID) {
			return ai.AreaData{}, false, nil
		}
		det, err := newNotify(d).IncidentDetail(ctx, id)
		if ae, ok := apierr.As(err); ok && ae.Status == http.StatusNotFound {
			return ai.AreaData{}, false, nil
		}
		if err != nil {
			return ai.AreaData{}, false, fmt.Errorf("ask incident: %w", err)
		}
		return ai.AreaData{What: "incidents", Columns: askIncidentColumns, Rows: []ai.AskRow{askIncidentRow(det.Incident)}}, true, nil
	}
}

func askScans(ctx context.Context, d *deps) (ai.AreaData, error) {
	runs, err := scanService(*d).Runs(ctx)
	if err != nil {
		return ai.AreaData{}, err
	}
	out := ai.AreaData{What: "scans", Columns: []string{"Started", "Status", "Trigger", "Devices", "Confirmed", "Confirmed on"}, Note: "Newest first. A check that did not match does not prove a device is safe."}
	for _, r := range runs {
		var hit []string
		for _, x := range r.Results {
			if x.Result == "matched" && len(hit) < 5 {
				hit = append(hit, aiVal(x.Label, 64)+" "+aiVal(aiStr(x.Template), 60))
			}
		}
		out.Rows = append(out.Rows, ai.AskRow{Href: "/scans", Cells: []string{r.StartedAt, r.Status, r.Trigger, fmt.Sprintf("%d of %d", r.Done, r.Total), strconv.Itoa(r.Matched), strings.Join(hit, "; ")}})
	}
	return out, nil
}

func askExposure(ctx context.Context, d *deps) (ai.AreaData, error) {
	t, err := exposureService(*d).Tree(ctx)
	if err != nil {
		return ai.AreaData{}, err
	}
	out := ai.AreaData{What: "public targets", Columns: []string{"Target", "Kind", "Open services", "Web sites", "Issues", "Worst", "Last scan"}, Note: "Only the targets added to External exposure are looked at."}
	for _, n := range t.Items {
		last := "never"
		if n.LastScan != nil && n.LastScan.StartedAt != nil {
			last = *n.LastScan.StartedAt
		}
		out.Rows = append(out.Rows, ai.AskRow{Href: "/exposure/" + n.ID, Cells: []string{aiVal(n.Value, 120), string(n.Kind), strconv.Itoa(n.Counts.Services), strconv.Itoa(n.Counts.Web), strconv.Itoa(n.Counts.Issues),
			aiStr(n.Counts.Worst), last}})
	}
	return out, nil
}

func askHoneypot(ctx context.Context, s *honeypot.Service) (ai.AreaData, error) {
	hits, err := s.Hits(ctx, honeypot.HitFilter{})
	if err != nil {
		return ai.AreaData{}, err
	}
	out := ai.AreaData{What: "touches of a decoy", Columns: []string{"Time", "From", "Device", "Decoy", "Service", "Kind"}, Note: "Newest first. What the visitor typed is not given."}
	for _, h := range hits {
		svc, decoy := "", h.TrapIP
		if strings.Contains(string(h.Kind), "token") { // the value of a token is a secret of the box: its label instead
			decoy = h.TrapHostname
		}
		if h.Service != nil {
			svc = string(*h.Service)
		}
		out.Rows = append(out.Rows, ai.AskRow{Href: "/honeypot/hits/" + h.ID, Cells: []string{h.TS, h.SrcIP, aiVal(aiStr(h.SrcName), 64), aiVal(decoy, 120), svc, string(h.Kind)}})
	}
	return out, nil
}

// askLogDigest is what read_box takes of GET /logs/digest: kinds of line, counts and connections. The answer of logs goes through JSON
// into it, and the sample line of an item has no field here, so it cannot reach the AI.
type askLogDigest struct {
	Lines24h int `json:"lines_24h"`
	New      []struct {
		Signature  string `json:"signature"`
		SourceName string `json:"source_name"`
		Count      int    `json:"count"`
		FirstSeen  string `json:"first_seen"`
	} `json:"new"`
	Spikes []struct {
		Signature      string  `json:"signature"`
		SourceName     string  `json:"source_name"`
		Count          int     `json:"count"`
		BaselinePerDay float64 `json:"baseline_per_day"`
	} `json:"spikes"`
	BadConnections []struct {
		TS        string  `json:"ts"`
		AssetName *string `json:"asset_name"`
		SrcIP     string  `json:"src_ip"`
		Dest      string  `json:"dest"`
		Blocked   bool    `json:"blocked"`
		LookedUp  bool    `json:"looked_up"`
	} `json:"bad_connections"`
}

// readLogDigest reads the digest of the logs; false while the logs module is off or the box has no logs.db.
func readLogDigest(ctx context.Context, d *deps) (askLogDigest, bool, error) {
	var out askLogDigest
	if d.Reg != nil && !d.Reg.Enabled("logs") {
		return out, false, nil
	}
	svc := logsService(*d)
	if svc == nil {
		return out, false, nil
	}
	dg, err := svc.Digest(ctx)
	if err != nil {
		return out, false, fmt.Errorf("logs digest: %w", err)
	}
	raw, err := json.Marshal(dg)
	if err != nil {
		return out, false, fmt.Errorf("logs digest: %w", err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, false, fmt.Errorf("logs digest: %w", err)
	}
	return out, true, nil
}

func askLogs(ctx context.Context, d *deps) (ai.AreaData, bool, error) {
	dg, on, err := readLogDigest(ctx, d)
	if err != nil || !on {
		return ai.AreaData{}, on, err
	}
	out := ai.AreaData{What: "things to look at", Columns: []string{"What", "Kind of line or address", "Source", "Count", "Usual a day", "First seen"},
		Note: fmt.Sprintf("The last 24 hours: %s lines in all. These rows are kinds of line and counts: no line is among them.", groupDigits(dg.Lines24h))}
	for _, c := range dg.BadConnections {
		what := "connection to a listed address"
		switch {
		case c.Blocked:
			what = "blocked attempt to a listed address"
		case c.LookedUp:
			what = "lookup of a listed name (no connection)"
		}
		src := c.SrcIP
		if c.AssetName != nil {
			src = aiVal(*c.AssetName, 64) + " " + src
		}
		out.Rows = append(out.Rows, ai.AskRow{Href: "/logs", Cells: []string{what, aiVal(c.Dest, 200), src, "1", "", c.TS}})
	}
	for _, x := range dg.New {
		out.Rows = append(out.Rows, ai.AskRow{Href: "/logs", Cells: []string{"new kind of line", aiVal(x.Signature, 200), aiVal(x.SourceName, 64), groupDigits(x.Count), "", x.FirstSeen}})
	}
	for _, x := range dg.Spikes {
		out.Rows = append(out.Rows, ai.AskRow{Href: "/logs", Cells: []string{"far more than usual", aiVal(x.Signature, 200), aiVal(x.SourceName, 64), groupDigits(x.Count), groupDigits(int(x.BaselinePerDay)), ""}})
	}
	return out, true, nil
}

// groupDigits writes a count with thousands separators: a long number must not read as an identity number to the hooks.
func groupDigits(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func askExploited(ctx context.Context, d *deps) (ai.AreaData, error) {
	res, err := feedsHandlers(*d).FeedsGetFeedsHot(ctx, oas.FeedsGetFeedsHotParams{Window: oas.FeedsGetFeedsHotWindow7d})
	if err != nil {
		return ai.AreaData{}, err
	}
	out := ai.AreaData{What: "vulnerabilities", Columns: []string{"CVE", "Vendor", "Product", "Listed since", "Ransomware use"}, Note: "The last 7 days."}
	for _, row := range res.Rows {
		for _, c := range row.Cves {
			out.Rows = append(out.Rows, ai.AskRow{Href: "/cve/" + c.Cve, Cells: []string{c.Cve, aiVal(row.Vendor, 80), aiVal(row.Product, 80), c.DateAdded, strconv.FormatBool(c.Ransomware)}})
		}
	}
	return out, nil
}
