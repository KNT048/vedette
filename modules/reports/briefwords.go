package reports

import (
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/core/textfmt"
)

// The words of the management page in the emails; the page has the same ones in web/src/locales/en/reports.json (brief).

func num(n int) string { return textfmt.GroupDigits(n) }

// Headline is the one thing the report says.
func (b Brief) Headline() string {
	switch b.Level {
	case LevelAct:
		n := b.AtRisk + b.AtRiskOther
		return "Action needed: " + plural(n, "device runs", "devices run") + " software that attackers are known to exploit"
	case LevelPlan:
		if b.NextSteps > 0 {
			return "No known attacks on this software, but " + plural(b.NextSteps, "update", "updates") + " should not wait"
		}
		return "No known attacks on this software, but an event needs an answer"
	case LevelUnknown:
		return "Vedette cannot check any device yet, so this report cannot say how safe they are"
	}
	return "Nothing urgent on the devices Vedette checked"
}

// Lead is the sentence under the headline: how much work it is and what is asked of management.
func (b Brief) Lead() string {
	var parts []string
	if b.PlanSteps > 0 {
		pcs := ""
		if b.PlanPCs > 0 && b.PlanPCs < b.PlanSteps {
			pcs = fmt.Sprintf(", %s of them on PCs", num(b.PlanPCs))
		}
		s := plural(b.PlanSteps, "update covers", "updates cover") + " it" + pcs
		// what the plan leaves is said here too: "covers it" would promise the reader more than the updates are known to fix
		if n := len(b.Steps); n > 0 && b.Steps[n-1].Left > 0 {
			all, left := b.Steps[0].Left, b.Steps[n-1].Left
			verb := "fix"
			if b.PlanSteps == 1 {
				verb = "fixes"
			}
			if pcs != "" {
				pcs += ","
			}
			s = fmt.Sprintf("%s%s %s %s of the %s flaws with known attacks", plural(b.PlanSteps, "update", "updates"), pcs, verb, num(all-left), num(all))
			if left >= all {
				s = "No update is known to fix these flaws yet"
			}
		}
		parts = append(parts, s+".")
	}
	n := 0
	for _, d := range b.Decisions {
		if !d.Hidden {
			n++
		}
	}
	if n > 0 {
		parts = append(parts, plural(n, "decision is", "decisions are")+" needed from you.")
	}
	if b.Mitigated > 0 {
		parts = append(parts, plural(b.Mitigated, "more flaw with known attacks is", "more flaws with known attacks are")+" blocked by a measure, not fixed.")
	}
	return strings.Join(parts, " ")
}

// SystemName names a device by what runs on it, then its own name: "FortiGate (edge-fw)".
func SystemName(system, device string) string {
	if system == "" || strings.Contains(strings.ToLower(device), strings.ToLower(system)) {
		return device
	}
	return system + " (" + device + ")"
}

func names(ds []DeviceRef, systems []string, total int) string {
	var out []string
	for i, d := range ds {
		system := ""
		if i < len(systems) {
			system = systems[i]
		}
		out = append(out, SystemName(system, d.Name))
	}
	if more := total - len(ds); more > 0 {
		out = append(out, plural(more, "more device", "more devices"))
	}
	if len(out) > 1 {
		return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
	}
	return strings.Join(out, "")
}

// Words is a decision as a request and its reason.
func (d Decision) Words() (ask, why string) {
	on := names(d.Devices, d.Systems, d.DeviceCount)
	flaws := plural(d.Findings, "flaw", "flaws") + " with known attacks"
	switch d.Kind {
	case DecideMaintenance:
		ask = "Approve a maintenance window for " + on + "."
		why = "They carry " + flaws
		if d.DeviceCount == 1 {
			why = "It carries " + flaws
		}
		if d.Ransomware > 0 {
			why += fmt.Sprintf(", %s used in ransomware attacks", num(d.Ransomware))
		}
		why += ". Updating can interrupt the network or the services on it, so it needs an agreed time."
	case DecideReplace:
		ask = "Replace " + names(d.Devices, nil, d.DeviceCount) + ", or isolate it from the network."
		if d.EndOfLife {
			why = d.Product + " is at its end of life: no fix will come for its " + flaws + "."
			break
		}
		why = fmt.Sprintf("It has %s, and the update named for it (%s) is on another release line than %s: this device may not run it.", flaws, d.To, d.From)
		if d.Unfixed > 0 {
			why += " " + plural(d.Unfixed, "of them has", "of them have") + " no known fixed release."
		}
	case DecideRetire:
		ask = "Remove or replace " + d.Product + " on " + names(d.Devices, nil, d.DeviceCount) + "."
		why = "It is at its end of life: no fix will come for its " + flaws + "."
	case DecidePaid:
		ask = "Pay for extended security updates on " + on + ", or move to a supported release."
		why = "The fixes for " + flaws + " come only with a subscription."
	case DecideCoverage:
		ask = "Agree that company PCs and servers get the Vedette agent."
		why = fmt.Sprintf("%s have it. This report cannot say whether the %s Vedette can't check are safe.", plural(d.WithAgent, "device", "devices"), plural(d.DeviceCount, "device", "devices"))
		if d.WithAgent == 1 {
			why = strings.Replace(why, "1 device have", "1 device has", 1)
		}
	}
	return ask, why
}

// Line is an unexplained event in one sentence.
func (u Unexplained) Line(loc *time.Location) string {
	who := u.Title
	if u.Device != nil && u.Kind == "trap" {
		who = u.Device.Name + " touched a decoy"
		if u.Hits > 1 {
			who += " " + num(u.Hits) + " times"
		}
		return who + ", last on " + dayOf(u.At, loc) + ". Nobody should: it was a test, or someone is exploring the network."
	}
	if u.Kind == "exposed" {
		line := u.Title + " (" + u.Target + ")"
		if d := dayOf(u.At, loc); d != "" {
			line += ", last checked " + d
		}
		return line + ". Confirm it is closed."
	}
	return who + ", " + dayOf(u.At, loc) + ". Nobody has closed this alert."
}

// GrowthLine says why the number of open flaws moved, so a deeper check does not read as new danger.
func (b Brief) GrowthLine(loc *time.Location) string {
	var s string
	switch {
	case b.KeptSince != nil:
		s = fmt.Sprintf("Vedette began checking on %s and has found %s.", dayOf(*b.KeptSince, loc), plural(b.OpenNow, "open flaw", "open flaws"))
	case b.OpenNow == b.OpenBefore:
		s = fmt.Sprintf("Open flaws stayed at %s.", num(b.OpenNow))
	default:
		s = fmt.Sprintf("Open flaws went from %s to %s.", num(b.OpenBefore), num(b.OpenNow))
	}
	if b.Published != nil && b.NewOpen > 0 {
		s += fmt.Sprintf(" Of the %s found in this period, %s published in it", num(b.NewOpen), plural(*b.Published, "was", "were"))
		if *b.Published < b.NewOpen {
			s += "; the rest are older flaws that Vedette has now found"
		}
		s += "."
	}
	if b.NoExploit > 0 {
		s += fmt.Sprintf(" %s of the %s have no known exploit and can follow the normal update cycle.", num(b.NoExploit), num(b.OpenNow))
	}
	return s
}
