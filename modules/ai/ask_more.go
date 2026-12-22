package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/knt048/vedette/core/apierr"
)

// read_box reads the parts of the box beyond devices and findings: incidents, scans, external exposure, the honeypot, the logs' digest and the
// recently exploited vulnerabilities. One tool with an area, so the model is not sent six more definitions with every turn.

// The areas of read_box.
const (
	AreaIncidents = "incidents"
	AreaScans     = "scans"
	AreaExposure  = "exposure"
	AreaHoneypot  = "honeypot"
	AreaLogs      = "logs"
	AreaExploited = "exploited"
)

// AskAreas lists the areas of read_box.
func AskAreas() []string {
	return []string{AreaIncidents, AreaScans, AreaExposure, AreaHoneypot, AreaLogs, AreaExploited}
}

// AreaData is one area as rows of short text, newest or most serious first: what the model reads and what the table shows are the same. It never holds
// a log line, a secret, a typed password of a honeypot or who handled something.
type AreaData struct {
	What    string // "incidents": what the rows are, in the plural
	Columns []string
	Rows    []AskRow
	Note    string // what the rows do not say ("the last 30 days")
}

const (
	readBoxTool   = "read_box"
	readBoxDesc   = "Read another part of the box: incidents (alerts, open first), scans (vulnerability scans of the network and their results), exposure (what is reachable from the Internet), honeypot (who touched the decoys), logs (today's new and unusual kinds of line and connections to listed addresses), exploited (vulnerabilities attackers started to use in the last 7 days, with the vendor and product). text keeps the rows with every word of it. Returns the row count and the first limit rows (default 10)."
	readBoxSchema = `{"type":"object","properties":{"area":{"type":"string","enum":["incidents","scans","exposure","honeypot","logs","exploited"]},"text":{"type":"string","maxLength":80},"limit":{"type":"integer","minimum":1,"maximum":50}},"required":["area"],"additionalProperties":false}`
)

func (s *Service) readBoxTool(data Data) toolImpl {
	spec := map[string]argSpec{"area": {kind: "string", enum: AskAreas()}, "text": {kind: "string", max: 80}, "limit": {kind: "int", min: 1, max: askRowsMax}}
	return productTool(readBoxTool, readBoxDesc, readBoxSchema, spec, []string{"area"}, func(ctx context.Context, a map[string]any) (toolOut, error) { return s.toolReadBox(ctx, data, a) })
}

func (s *Service) toolReadBox(ctx context.Context, data Data, raw map[string]any) (toolOut, error) {
	area := str(raw, "area")
	d, on, err := s.cfg.AskArea(ctx, area)
	if err != nil {
		return toolOut{}, readFailed(err)
	}
	if !on {
		return toolOut{}, errToolFailed{"that part of Vedette is turned off, so the box holds nothing about it"}
	}
	if area == AreaExploited {
		if err := countHere(ctx, data, &d); err != nil {
			return toolOut{}, readFailed(err)
		}
	}
	words := strings.Fields(strings.ToLower(str(raw, "text")))
	var hit []AskRow
	for _, r := range d.Rows {
		hay := strings.ToLower(strings.Join(r.Cells, " "))
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(hay, w) }) {
			hit = append(hit, r)
		}
	}
	list := hit[:min(len(hit), limitOf(raw))]
	rows := make([]map[string]any, len(list))
	for i, r := range list {
		m := map[string]any{}
		if area == AreaIncidents { // what a suggested action names
			put(m, "id", clip(r.Href[strings.LastIndex(r.Href, "/")+1:], 96))
		}
		for j, c := range r.Cells {
			if j < len(d.Columns) {
				put(m, d.Columns[j], clip(c, 240))
			}
		}
		rows[i] = m
	}
	text, shown := fit(len(rows), 0, func(n, _ int) any {
		return struct {
			Area  string           `json:"area"`
			Total int              `json:"total"`
			Note  string           `json:"note"`
			Rows  []map[string]any `json:"rows"`
		}{area, len(hit), strings.TrimSpace(shownNote(d.What, len(hit), n) + " " + d.Note), rows[:n]}
	})
	out := toolOut{Text: text, Summary: plural(len(hit), "row", "rows"), Cite: strings.ToUpper(area[:1]) + area[1:] + ": " + plural(len(d.Rows), "row", "rows") + " searched"}
	if shown > 0 {
		t := &AskTable{Columns: d.Columns, Rows: []AskRow{}}
		for _, r := range list[:shown] {
			cells := make([]string, len(r.Cells))
			for j, c := range r.Cells {
				cells[j] = clip(c, 240)
			}
			t.Rows = append(t.Rows, AskRow{Href: r.Href, Cells: cells})
		}
		out.Table = t
	}
	return out, nil
}

// countHere adds to each exploited vulnerability how many devices of the box have an open finding of it, and puts those first: the question is nearly
// always "does this concern us", and asking list_findings for each CVE would take a call a row.
func countHere(ctx context.Context, data Data, d *AreaData) error {
	if data == nil {
		return nil
	}
	found, err := data.Findings(ctx)
	if err != nil {
		return err
	}
	on := map[string]map[string]bool{}
	for _, f := range found {
		if f.Status == "confirmed" || f.Status == "suspected" {
			if on[f.CVE] == nil {
				on[f.CVE] = map[string]bool{}
			}
			on[f.CVE][f.AssetID] = true
		}
	}
	rows, matched := make([]AskRow, len(d.Rows)), 0
	for i, r := range d.Rows {
		n := len(on[r.Cells[0]])
		if n > 0 {
			matched++
		}
		rows[i] = AskRow{Href: r.Href, Cells: append(slices.Clone(r.Cells), fmt.Sprint(n))}
	}
	sort.SliceStable(rows, func(i, j int) bool { return len(on[rows[i].Cells[0]]) > len(on[rows[j].Cells[0]]) })
	d.Rows, d.Columns = rows, append(slices.Clone(d.Columns), "Devices here")
	d.Note = strings.TrimSpace(fmt.Sprintf("%s %d of all %d match a device here (an open finding), listed first; the others match none.", d.Note, matched, len(rows)))
	return nil
}

// ---- the devices and findings of one question

// askSnapshot reads the devices and the findings once for a question: its counts, its lookups, its commands and its actions all look at the same rows, and a
// box with many findings is not read again at each step.
type askSnapshot struct {
	Data
	mu       sync.Mutex
	assets   []AssetRow
	findings []FindingRow
	hasA     bool
	hasF     bool
}

func (d *askSnapshot) Assets(ctx context.Context) ([]AssetRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.hasA {
		rows, err := d.Data.Assets(ctx)
		if err != nil {
			return nil, err
		}
		d.assets, d.hasA = rows, true
	}
	return d.assets, nil
}

func (d *askSnapshot) Findings(ctx context.Context) ([]FindingRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.hasF {
		rows, err := d.Data.Findings(ctx)
		if err != nil {
			return nil, err
		}
		d.findings, d.hasF = rows, true
	}
	return d.findings, nil
}

// ---- what every question carries

// boxSummary is a few counts of the box, so the model knows its size and shape without a call. Counts and the box's own words only: a device's name
// could hold what a hook stops, and that would stop the question.
func boxSummary(ctx context.Context, d Data) (DataBlock, bool) {
	var none DataBlock
	if d == nil {
		return none, false
	}
	assets, err := d.Assets(ctx)
	if err != nil {
		return none, false
	}
	found, err := d.Findings(ctx)
	if err != nil {
		return none, false
	}
	kinds, sev := map[string]int{}, map[string]int{}
	review, open, confirmed, devices := 0, 0, 0, map[string]bool{}
	for _, a := range assets {
		if a.IsBox {
			continue
		}
		kinds[cmpStr(boxKind(a.Kind), "unknown type")]++
		if !a.Approved && !a.Ignored {
			review++
		}
	}
	for _, f := range found {
		if f.Status != "confirmed" && f.Status != "suspected" {
			continue
		}
		open++
		sev[cmpStr(boxKind(f.Severity), "no severity")]++
		devices[f.AssetID] = true
		if f.Status == "confirmed" {
			confirmed++
		}
	}
	others, _ := countAssets(assets)
	return Untrusted(SourceBox, "what this box holds now, in counts", fmt.Sprintf("%s (%s); %d waiting for review. %s on %s (%s); %d confirmed.",
		plural(others, "device", "devices"), counted(kinds), review, plural(open, "open finding", "open findings"), plural(len(devices), "device", "devices"), counted(sev), confirmed)), true
}

// boxKind keeps a kind or severity only when it is one plain word.
func boxKind(k string) string {
	if kindArgRE.MatchString(k) {
		return k
	}
	return ""
}

func counted(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = fmt.Sprintf("%d %s", m[k], k)
	}
	return cmpStr(strings.Join(out, ", "), "none")
}

// AskAbout is the page a question was asked from.
type AskAbout struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// aboutBlock is the thing the question is about. Its facts go only when the before-AI hooks pass them as they are; else its id alone, which the model
// can read with its tools.
func (s *Service) aboutBlock(ctx context.Context, data Data, hooks *HookRunner, a AskAbout) (DataBlock, error) {
	var none DataBlock
	gone := apierr.New(http.StatusNotFound, "not_found", "What the question is about is no longer on the box.")
	if !idArgRE.MatchString(a.ID) {
		return none, gone
	}
	var facts any
	switch a.Kind {
	case "device":
		if data == nil {
			return none, gone
		}
		rows, err := data.Assets(ctx)
		if err != nil {
			return none, fmt.Errorf("ai: ask about a device: %w", err)
		}
		i := slices.IndexFunc(rows, func(r AssetRow) bool { return r.ID == a.ID })
		if i < 0 {
			return none, gone
		}
		r := rows[i]
		facts = map[string]any{"name": clip(r.Name, 80), "ip": clip(r.IP, 45), "kind": clip(r.Kind, 32), "vendor": clip(r.Vendor, 60), "model": clip(r.Model, 60), "os": clip(r.OS, 80),
			"ports": cleanAll(r.Ports[:min(len(r.Ports), 20)], 40), "software": cleanAll(r.Software[:min(len(r.Software), 12)], 80)}
	case "finding":
		if data == nil {
			return none, gone
		}
		f, ok, err := data.Finding(ctx, a.ID)
		if err != nil {
			return none, fmt.Errorf("ai: ask about a finding: %w", err)
		}
		if !ok {
			return none, gone
		}
		facts = findingMap(f)
	case "incident":
		if s.cfg.AskArea == nil {
			return none, gone
		}
		d, on, err := s.cfg.AskArea(ctx, AreaIncidents)
		if err != nil {
			return none, fmt.Errorf("ai: ask about an incident: %w", err)
		}
		i := slices.IndexFunc(d.Rows, func(r AskRow) bool { return strings.HasSuffix(r.Href, "/"+a.ID) })
		if !on || i < 0 {
			return none, gone
		}
		m := map[string]any{}
		for j, c := range d.Rows[i].Cells {
			put(m, d.Columns[j], clip(c, 400))
		}
		facts = m
	default:
		return none, gone
	}
	id := "The question is about the " + a.Kind + " with id " + a.ID + "."
	b, err := json.Marshal(facts)
	if err != nil {
		return none, fmt.Errorf("ai: ask about: %w", err)
	}
	label := "what the question is about"
	full := Untrusted(SourceBox, label, id+"\n"+string(b))
	hctx, cancel := context.WithTimeout(ctx, s.hookTimeout())
	defer cancel()
	if r, err := hooks.Run(hctx, BeforeAI, full.Text); err != nil || r.Outcome == OutcomeBlocked || r.Outcome == OutcomeHeld {
		return Untrusted(SourceBox, label, id), nil //nolint:nilerr // the facts are left out; the tools can still read them
	}
	return full, nil
}

// ---- questions worth asking now

// AskSuggestion is contract.ts AskSuggestion.
type AskSuggestion struct {
	Key    string `json:"key"`
	Device string `json:"device"`
}

const askSuggestions = 3

// AskSuggestions picks up to three questions from the state of the box, the most useful first. It calls no AI.
func (s *Service) AskSuggestions(ctx context.Context) ([]AskSuggestion, error) {
	s.suggested.mu.Lock() // one read at a time, kept a minute: every opening of the page asks
	defer s.suggested.mu.Unlock()
	if now := s.cfg.Clock(); s.suggested.items == nil || now.Sub(s.suggested.at) >= time.Minute || now.Before(s.suggested.at) {
		items, err := s.askSuggestions(ctx)
		if err != nil {
			return nil, err
		}
		s.suggested.items, s.suggested.at = items, now
	}
	return slices.Clone(s.suggested.items), nil
}

// suggestionBook keeps the last suggestions.
type suggestionBook struct {
	mu    sync.Mutex
	at    time.Time
	items []AskSuggestion
}

func (s *Service) askSuggestions(ctx context.Context) ([]AskSuggestion, error) {
	out := []AskSuggestion{}
	if s.cfg.Data == nil {
		return out, nil
	}
	assets, err := s.cfg.Data.Assets(ctx)
	if err != nil {
		return nil, fmt.Errorf("ai: suggestions: %w", err)
	}
	found, err := s.cfg.Data.Findings(ctx)
	if err != nil {
		return nil, fmt.Errorf("ai: suggestions: %w", err)
	}
	add := func(on bool, key, device string) {
		if on && len(out) < askSuggestions {
			out = append(out, AskSuggestion{Key: key, Device: device})
		}
	}
	open := func(port string) string {
		for _, a := range assets {
			if !a.IsBox && !a.Ignored && slices.ContainsFunc(a.Ports, func(p string) bool { return strings.HasPrefix(p, port+"/tcp") }) {
				return clip(a.Name, 60)
			}
		}
		return ""
	}
	anyOpen := slices.ContainsFunc(found, func(f FindingRow) bool { return f.Status == "confirmed" || f.Status == "suspected" })
	telnet, rdp, smb := open("23"), open("3389"), open("445")
	runs := func(os string) bool {
		return slices.ContainsFunc(assets, func(a AssetRow) bool { return !a.IsBox && strings.Contains(strings.ToLower(a.OS), os) })
	}
	add(anyOpen, "fix_first", "")
	add(telnet != "", "close_telnet", telnet)
	add(rdp != "", "limit_rdp", rdp)
	add(smb != "", "limit_smb", smb)
	add(slices.ContainsFunc(assets, func(a AssetRow) bool { return !a.IsBox && !a.Approved && !a.Ignored }), "review_devices", "")
	add(runs("windows"), "harden_windows", "")
	add(runs("linux") || runs("ubuntu") || runs("debian"), "harden_linux", "")
	add(s.cfg.AskArea != nil, "incidents", "")
	return out, nil
}
