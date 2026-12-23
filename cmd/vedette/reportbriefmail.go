package main

import (
	"fmt"
	"time"

	"github.com/knt048/vedette/core/orgtime"
	"github.com/knt048/vedette/modules/notify/channel"
	"github.com/knt048/vedette/modules/reports"
)

// reportManagementDoc is the mail of the people who get the management page alone.
func reportManagementDoc(d reports.Document) *channel.Doc {
	return reportMailDoc(reports.Document{Title: d.Title, GeneratedAt: d.GeneratedAt, Org: d.Org, Period: d.Period, Brief: d.Brief})
}

// reportBriefSections is the management page as the email has it, in the order of the page: the figures, what management decides, what
// nobody has explained, what the plan removes, and why the total moved.
func reportBriefSections(d reports.Document, loc *time.Location) []channel.DocSection {
	b := d.Brief
	first := channel.DocSection{Title: d.Title}
	if l := b.Lead(); l != "" {
		first.Paragraphs = append(first.Paragraphs, l)
	}
	if b.Note != "" {
		first.Paragraphs = append(first.Paragraphs, b.Note)
	}
	figures := channel.DocTable{Head: []string{"Figure", "Now"}}
	figures.Rows = append(figures.Rows, []string{"Devices with a known-exploited flaw", fmt.Sprintf("%s of %s", reportNum(b.AtRisk), reportNum(b.Devices))})
	if b.AtRiskOther > 0 {
		figures.Rows = append(figures.Rows, []string{"Devices not added and public addresses with one", reportNum(b.AtRiskOther)})
	}
	if b.Exploited > 0 {
		figures.Rows = append(figures.Rows, []string{"Flaws past the date CISA asks US agencies to fix them by", fmt.Sprintf("%s of %s", reportNum(b.Overdue), reportNum(b.Exploited))})
	}
	updates := reportNum(b.Updates)
	if t := b.UpdatesTop; t != nil {
		updates += fmt.Sprintf(" (%s on %s closed %s)", t.Product, t.Device.Name, reportPlural(t.Findings, "flaw", "flaws"))
	}
	figures.Rows = append(figures.Rows, []string{"Updates seen in this period", updates},
		[]string{"Devices checked", fmt.Sprintf("%s of %s", reportNum(b.Checked), reportNum(b.Devices))})
	first.Tables = append(first.Tables, figures)
	out := []channel.DocSection{first}

	if len(b.Decisions) > 0 {
		t := channel.DocTable{Head: []string{"Decision", "Why"}}
		for _, x := range b.Decisions {
			if x.Hidden {
				continue
			}
			ask, why := x.Words()
			t.Rows = append(t.Rows, []string{ask, why})
		}
		if len(t.Rows) > 0 {
			s := channel.DocSection{Title: "Decisions needed from you", Tables: []channel.DocTable{t}}
			if b.MoreAsked > 0 {
				s.More = reportPlural(b.MoreAsked, "more device or product to replace is in the work plan.", "more devices or products to replace are in the work plan.")
			}
			out = append(out, s)
		}
	}
	if len(b.Unexplained) > 0 {
		s := channel.DocSection{Title: "Still unexplained"}
		for _, u := range b.Unexplained {
			s.Paragraphs = append(s.Paragraphs, u.Line(loc))
		}
		if b.MoreEvents > 0 {
			s.Paragraphs = append(s.Paragraphs, reportPlural(b.MoreEvents, "more event is open under Incidents.", "more events are open under Incidents."))
		}
		out = append(out, s)
	}
	if len(b.Steps) > 1 {
		t := channel.DocTable{Head: []string{"Once this is done", "Flaws with known attacks left"}}
		for _, s := range b.Steps {
			what := map[string]string{"now": "Today", "computers": "PCs updated", "others": "Other devices updated"}[s.Kind]
			if s.Device != nil {
				what = reports.SystemName(s.System, s.Device.Name) + " updated"
			}
			t.Rows = append(t.Rows, []string{what, reportNum(s.Left)})
		}
		out = append(out, channel.DocSection{Title: "What the plan removes", Tables: []channel.DocTable{t}})
	}
	if d.Options.Sections.New || d.Options == (reports.Options{}) { // the management page alone carries no options
		out = append(out, channel.DocSection{Title: "What changed in the total", Paragraphs: []string{b.GrowthLine(loc)}})
	}
	return out
}

// reportPlanSections is the work plan: what covers every exploited finding, then what has public attack code.
func reportPlanSections(p *reports.Plan) []channel.DocSection {
	first := channel.DocSection{Title: "Work plan"}
	if p.FirstSteps == 0 {
		first.Paragraphs = append(first.Paragraphs, "No update is urgent: no open flaw has known attacks.")
	} else {
		first.Paragraphs = append(first.Paragraphs, fmt.Sprintf("%s %s with known attacks and %s of the %s open flaws.",
			reportPlural(p.FirstSteps, "update covers", "updates cover"), reportPlural(p.Exploited, "flaw", "flaws"), reportNum(p.FirstFindings), reportNum(p.Open)))
		first.Tables = append(first.Tables, reportPlanTable(p.First, true))
	}
	if p.FirstMore > 0 {
		first.More = reportPlural(p.FirstMore, "more update is not listed.", "more updates are not listed.")
	}
	out := []channel.DocSection{first}
	if p.NextSteps > 0 {
		next := channel.DocSection{Title: "Then: updates with public attack code", Tables: []channel.DocTable{reportPlanTable(p.Next, false)}}
		if p.NextMore > 0 {
			next.More = reportPlural(p.NextMore, "more update is not listed.", "more updates are not listed.")
		}
		out = append(out, next)
	}
	return out
}

func reportPlanTable(ds []reports.PlanDevice, exploited bool) channel.DocTable {
	t := channel.DocTable{Head: []string{"Device", "Update", "Flaws"}}
	if exploited {
		t.Head = []string{"Device", "Update", "Known attacks", "All flaws", "Oldest CISA date"}
	}
	for _, d := range ds {
		for _, s := range d.Steps {
			what := reportFix(s.Fix, s.Version)
			if s.Unproven > 0 && s.Fix.Version != nil {
				what += ". " + reportPlural(s.Unproven, "flaw is", "flaws are") + " not known to be fixed by it: see the vendor advisory"
			}
			if s.LineChange {
				what += ". It is on another release line: check that this device can run it"
			}
			row := []string{reportDevice(d.Device), what, reportNum(s.Findings)}
			if exploited {
				due := ""
				if at, err := time.Parse(time.DateOnly, s.Due); err == nil {
					due = orgtime.CalendarDay(at)
				}
				row = []string{row[0], what, reportNum(s.Exploited), row[2], due}
			}
			t.Rows = append(t.Rows, row)
		}
	}
	return t
}
