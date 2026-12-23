package reports

import (
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/core/textfmt"
)

// maxMailHandled is how many handled lines the email lists; the page has them all.
const maxMailHandled = 10

var statusLabels = map[string]string{
	"under_attack": "Active attack", "exploited": "Exploited", "public_exploit": "Public exploit",
	"critical_edge": "Critical on edge", "update_recommended": "No known exploit",
	"patched": "Patched", "mitigated": "Mitigated", "accepted": "Risk accepted", "not_relevant": "Not relevant", "false_positive": "False positive",
}

var howLabels = map[string]string{
	"distro_fixed": "the distribution's package is fixed", "scan_clear": "the safe check came back clear",
	"data_corrected": "the match was corrected", "not_installed": "the software is not installed",
	"outside_window":            "the CVE is outside the reporting window",
	"shared_research_withdrawn": "the shared research or identification that alone found it was withdrawn",
}

// dayOf is the organisation's day of a moment with its year ("24 Nov 2026"), as every page writes it beside the dates of a finding.
func dayOf(at string, loc *time.Location) string {
	t := parseTS(at)
	if t.IsZero() {
		return ""
	}
	return orgtime.Day(t, loc)
}

// zoneOf is the zone a document was made in (its period's tz), UTC when it cannot be loaded.
func zoneOf(d Document) *time.Location {
	if l, err := time.LoadLocation(d.Period.TZ); err == nil && d.Period.TZ != "" {
		return l
	}
	return time.UTC
}

// HandledLine is who handled a finding and how, from the stored fields, in the words the pages use: "Patched by Vedette: version moved
// 6.24 → 7.23 (18 Nov 2026)", "Patched by Vedette: WinRAR was removed (18 Nov 2026)", "Mitigated by ana@example.com (17 Nov 2026):
// firewall rule", "Risk accepted until 24 Dec 2026 by ana@example.com (17 Nov 2026)". The day is written in loc, the organisation's zone.
func HandledLine(h Handled, software string, loc *time.Location) string {
	status := statusLabels[h.Resolution]
	if h.Resolution == "accepted" && h.AcceptedUntil != nil {
		status = "Risk accepted until " + *h.AcceptedUntil
		if d, err := time.Parse(time.DateOnly, *h.AcceptedUntil); err == nil {
			status = "Risk accepted until " + orgtime.CalendarDay(d)
		}
	}
	by := h.By
	if by == "system" {
		by = "Vedette"
	}
	var how string
	switch h.Via {
	case "person":
	case "version_moved":
		how = fmt.Sprintf("version moved %s → %s", versionOrUnknown(h.FromVersion), versionOrUnknown(h.ToVersion))
		if h.By != "system" { // a person changed the version they had entered: theirs, in the words the pages use
			how = fmt.Sprintf("version changed %s → %s", versionOrUnknown(h.FromVersion), versionOrUnknown(h.ToVersion))
		}
	case "software_removed":
		how = "the software was removed"
		if software != "" {
			how = software + " was removed"
		}
	default:
		how = howLabels[h.Via]
	}
	line := fmt.Sprintf("%s by %s (%s)", status, by, dayOf(h.At, loc))
	if how != "" {
		line = fmt.Sprintf("%s by %s: %s (%s)", status, by, how, dayOf(h.At, loc))
	}
	if h.Note != nil && *h.Note != "" {
		line += ": " + clip(*h.Note, 200)
	}
	return line
}

// ItemLine is HandledLine of a finding the period lists as handled, with the day it opened again when it is open at the period's end
// ("…: open again since 24 Nov 2026"), so a reader does not take a reopened finding for one that is done.
func ItemLine(it HandledItem, loc *time.Location) string {
	line := HandledLine(it.Handled, it.Product, loc)
	if it.ReopenedAt != nil {
		line += "; open again since " + dayOf(*it.ReopenedAt, loc)
	}
	return line
}

// FlowLine is how the open findings moved through the period, in the order the page's chart draws it, so the figures add up: "Open at
// the start: 0. New: 892. Handled: 11. Reopened: 4. Open now: 885." A change no count names (a finding left out since the start) is
// "Other changes".
func FlowLine(s ReportSummary) string {
	line := fmt.Sprintf("Open at the start: %s. New: %s. Handled: %s.", textfmt.GroupDigits(s.OpenBefore), textfmt.GroupDigits(s.New), textfmt.GroupDigits(s.Handled))
	if s.KeptSince != nil { // nothing was kept before the box began: the new count is everything it found
		line = "Vedette began keeping findings in this period, so everything it found counts as new. " + line
	}
	if s.Mitigated > 0 {
		line += fmt.Sprintf(" Mitigated (still affected): %s.", textfmt.GroupDigits(s.Mitigated))
	}
	if s.Reopened > 0 {
		line += fmt.Sprintf(" Reopened: %s.", textfmt.GroupDigits(s.Reopened))
	}
	if other := s.OpenNow - (s.OpenBefore + s.New - s.Handled - s.Mitigated + s.Reopened); other != 0 {
		line += fmt.Sprintf(" Other changes: %+d.", other)
	}
	return line + fmt.Sprintf(" Open now: %s.", textfmt.GroupDigits(s.OpenNow))
}

// versionOrUnknown gives the version, or "?" when it is not known.
func versionOrUnknown(s *string) string {
	if s == nil || *s == "" {
		return "?"
	}
	return *s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%s %s", textfmt.GroupDigits(n), many)
}

// firstLine is one of the things to do first, as a sentence: what, where and the fix.
func firstLine(f FirstThing) string {
	where := ""
	if len(f.Devices) > 0 {
		where = " on " + f.Devices[0].Name
		if f.DeviceCount > 1 {
			where += fmt.Sprintf(" and %s", plural(f.DeviceCount-1, "more device", "more devices"))
		}
	}
	fix := ""
	switch {
	case f.Fix.Version != nil && (f.Fix.Kind == "update" || f.Fix.Kind == "distro_update" || f.Fix.Kind == "feature_update"):
		fix = ": update to " + *f.Fix.Version
	case f.Fix.Kind == "os_update" && f.Fix.Ref != nil:
		fix = ": install " + *f.Fix.Ref
	case f.Fix.Kind == "restart" && f.Fix.Version != nil:
		fix = ": restart it to run the installed " + *f.Fix.Version
	case f.Fix.Kind == "none_yet":
		fix = ": no fix is published yet; follow the vendor advisory"
	case f.Fix.Kind == "end_of_life":
		fix = ": the product is at its end of life and no fix will come; replace it"
	}
	if fix != "" {
		fix += ChannelNote(f.Fix.Channel)
	}
	line := fmt.Sprintf("%s: %s in %s%s%s", statusLabels[f.Status], f.CVE, f.Product, where, fix)
	if n := FirstNote(f); n != "" {
		line += ". " + n
	}
	return line
}

// FirstNote is what a thing to do first says besides its fix, as Home's headline says it: that the update is not known to fix the
// CVE it comes first for, and what that CVE needs (its own fix, often on the release line the device runs); that the update is on
// another release line than the one installed. "" when neither.
func FirstNote(f FirstThing) string {
	var parts []string
	if c := f.CauseFix; c != nil {
		parts = append(parts, fmt.Sprintf("It is not known to fix %s, the CVE it is ranked by: %s.", f.CVE, causeNeed(f.Fix, *c)))
	}
	if f.LineChange && f.Fix.Version != nil && f.Version != nil {
		parts = append(parts, fmt.Sprintf("%s is on another release line than %s: check that this device can run it. If it cannot, protect it another way or plan to replace it.",
			*f.Fix.Version, *f.Version))
	}
	return strings.Join(parts, " ")
}

// causeNeed is what a CVE needs when the step's release is not known to fix it, in the words of the findings pages (findings.json
// byFix.need): its own release, an upstream release only, no fixed release named, no fix yet, no fix ever.
func causeNeed(step, own Fix) string {
	version := ""
	if own.Version != nil {
		version = *own.Version + ChannelNote(own.Channel)
	}
	switch {
	case own.Kind == "none_yet":
		return "it has no fix yet"
	case own.Kind == "end_of_life":
		return "the product is at its end of life: no fix will come"
	case version == "" && own.Kind == "distro_update":
		return "it has no fixed package yet"
	case version == "":
		return "no fixed release is named for it (see the vendor advisory)"
	case (step.Kind == "distro_update" || step.Kind == "restart") && own.Kind != "distro_update" && own.Kind != "restart":
		return fmt.Sprintf("it has only an upstream fix (%s), no fixed package", version)
	}
	return "it is fixed in " + version
}

// digest is the email of a document: what to do first, what was handled with who and how, and the figures, with the path of the
// sent document (notify makes it a link when the box has a web address, and leaves it out otherwise: no line says "linked"). Names come from the network; buildDocument cleaned them and notify cleans them again.
func digest(d Document, sentID string) Mail {
	m := Mail{Path: "/reports/sent/" + sentID}
	from, to, loc := parseTS(d.Period.From), parseTS(d.Period.To), zoneOf(d)
	period := fmt.Sprintf("%s to %s", orgtime.Short(from, loc), orgtime.Day(to.Add(-time.Millisecond), loc))
	m.Title = fmt.Sprintf("%s, %s", d.Title, period)
	var what, items []string
	if b := d.Brief; b != nil {
		m.Title = fmt.Sprintf("%s: %s (%s)", d.Title, b.Headline(), period)
		if l := b.Lead(); l != "" {
			what = append(what, l)
		}
		what = append(what, b.GrowthLine(loc))
		if b.Note != "" {
			what = append(what, "Note: "+clip(b.Note, maxNote))
		}
		for _, x := range b.Decisions {
			ask, why := x.Words()
			items = append(items, "Decision needed: "+ask+" "+why)
		}
		for _, u := range b.Unexplained {
			items = append(items, "Unexplained: "+u.Line(loc))
		}
	}
	if s := d.Summary; s != nil {
		if d.Brief == nil {
			m.Title = fmt.Sprintf("%s: %s open, %s handled (%s)", d.Title, textfmt.GroupDigits(s.OpenNow), textfmt.GroupDigits(s.Handled), period)
		}
		what = append(what, FlowLine(*s))
		var parts []string
		for _, c := range s.OpenByStatus {
			parts = append(parts, fmt.Sprintf("%s: %s", statusLabels[c.Status], textfmt.GroupDigits(c.N)))
		}
		if len(parts) > 0 {
			what = append(what, strings.Join(parts, ", ")+".")
		}
		// the mail's own heading says "What to do first": the first thing follows it as it is, the others are marked "Then"
		for i, f := range s.First {
			if i == 0 {
				m.Action = firstLine(f)
				continue
			}
			items = append(items, "Then: "+firstLine(f))
		}
	}
	if h := d.Handled; h != nil {
		n := 0
		for _, dev := range h.Devices {
			for _, it := range dev.Items {
				if n == maxMailHandled {
					break
				}
				// each handled line says it is one, and which CVE: it no longer runs on from the things to do
				items = append(items, fmt.Sprintf("Handled: %s, %s on %s: %s", it.CVE, it.Product, dev.Device.Name, ItemLine(it, loc)))
				n++
			}
		}
		if total := countHandled(h); total > n {
			items = append(items, fmt.Sprintf("%s more on the report page.", plural(total-n, "handled finding", "handled findings")))
		}
	}
	if x := d.Detections; x != nil && x.ModuleOn {
		n := 0
		for _, k := range x.ByKind {
			n += k.N
		}
		what = append(what, fmt.Sprintf("Detections: %s.", plural(n, "incident", "incidents")))
	}
	if len(what) == 0 {
		// true with or without the link: notify leaves the link out when the box has no web address
		what = append(what, "The whole report is in Vedette, under Reports, History.")
	}
	m.What, m.Items = strings.Join(what, "\n"), items
	return m
}

func countHandled(h *ReportHandled) int {
	n := 0
	for _, t := range h.Totals {
		n += t.N
	}
	return n
}
