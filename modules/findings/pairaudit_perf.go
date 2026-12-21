//go:build perf

package findings

import (
	"maps"
	"slices"
	"strings"

	"github.com/knt048/vedette/core/productid"
)

// Measurement only (the perf harness, cmd/vedette/perf_rematch_test.go): the count checks the package's tests run at the end of every
// test (checkVerdicts), on a copy of a real database.

// AuditPairs makes every pass from now on check each device it counts for related pairs without a state (unansweredPairs), and the
// next pass match every device in full.
func (s *Service) AuditPairs() {
	s.auditPairs = true
	s.stamps.clear()
}

// PairAudit is, by device id, the related pairs the last pass that counted the device left without a state ("CVE on line"); only the
// devices with any.
func (s *Service) PairAudit() map[string][]string {
	s.covers.mu.Lock()
	defer s.covers.mu.Unlock()
	out := map[string][]string{}
	for _, id := range slices.Sorted(maps.Keys(s.covers.m)) {
		if u := s.covers.m[id].unanswered; len(u) > 0 {
			out[id] = slices.Clone(u)
		}
	}
	return out
}

// StoredCauseKnown says an undecided stored pair's cause is on a closed list (storedCauseKnown).
func StoredCauseKnown(cause string) bool { return storedCauseKnown(cause) }

// RuleOne is what the measurement of rule 1 (every statement a device makes about its own system with a version is a stored line)
// reads of one device.
type RuleOne struct {
	// Missing are the statements of the device's system with a version that count, in the order inventory takes them (syncStatedOS:
	// a person's OS while it stands; else its SNMP answer, else its answers to the firmware read, else its announcements; none its own
	// agent contradicts), for which no stored line holds the version: one of the statement's source or product, or an OS or firmware
	// line of its maker (inventory's withoutRepeated). Each as "source: text".
	Missing []string
	// BuiltOS: the match stands in a row of its own for the device's network OS (deviceOS), a line no store holds.
	BuiltOS bool
	// The named exceptions: a model with no statement of a version (ModelOnly), only guessed lines (GuessOnly), an agent's OS no
	// statement reads, a distribution's machine whose packages and kernel line stand for it (AgentDistro).
	ModelOnly, GuessOnly, AgentDistro bool
}

// RuleOneOf is RuleOne for device a, whose maker inventory keeps as maker.
func RuleOneOf(a Asset, maker string) RuleOne {
	var out RuleOne
	_, _, out.BuiltOS = deviceOS(a)
	type said struct{ source, text string }
	var says []said
	switch {
	case a.ManualOS != "":
		says = append(says, said{"manual", a.ManualOS})
	case a.SNMPOS != "":
		says = append(says, said{"snmp", a.SNMPOS})
	case len(a.AskedOS) > 0:
		for _, s := range a.AskedOS {
			says = append(says, said{"ask", s.OS})
		}
	default:
		for _, s := range a.StatedOS {
			says = append(says, said{"passive", s.OS})
		}
	}
	agent, agentOK := productid.ReadStatement(a.AgentOS)
	stated := false
	for _, s := range says {
		st, ok := productid.ReadStatementFor(maker, a.Model, s.text)
		if !ok || strings.TrimSpace(st.Version) == "" {
			continue
		}
		if s.source != "manual" && a.AgentOS != "" && (!agentOK || agent.Product.Key != st.Product.Key) {
			continue // the device's own agent reads another OS: the agent's reading wins
		}
		stated = true
		if !slices.ContainsFunc(a.Software, func(sw Software) bool {
			if !strings.EqualFold(strings.TrimSpace(sw.Version), strings.TrimSpace(st.Version)) {
				return false
			}
			// the statement's source or product, or (inventory's withoutRepeated) an OS or firmware line of the same maker that another
			// source holds: one firmware is one line
			return sw.Source == s.source || slices.ContainsFunc(sw.KevKeys, func(k string) bool {
				return productid.NormalizeKey(k) == productid.NormalizeKey(st.Product.Key)
			}) || productid.SameMaker(st.Product.Vendor, osCPEVendor(sw.CPE))
		}) {
			out.Missing = append(out.Missing, s.source+": "+s.text)
		}
	}
	out.ModelOnly = !stated && a.Model != "" && a.AgentOS == ""
	out.GuessOnly = len(a.Software) > 0 && !slices.ContainsFunc(a.Software, func(sw Software) bool { return !sw.Guess })
	out.AgentDistro = a.AgentOS != "" && !agentOK && !strings.Contains(strings.ToLower(a.AgentOS), "windows")
	return out
}

// osCPEVendor is the vendor of an operating-system or firmware CPE in either form ("cpe:2.3:o:hp:..." and "cpe:/o:hp:..." are "hp"), ""
// for any other.
func osCPEVendor(cpe string) string {
	rest, ok := strings.CutPrefix(cpe, "cpe:2.3:o:")
	if !ok {
		if rest, ok = strings.CutPrefix(cpe, "cpe:/o:"); !ok {
			return ""
		}
	}
	vendor, _, _ := strings.Cut(rest, ":")
	return strings.ReplaceAll(vendor, `\`, "")
}

// UnlinkedNames is the lines of identity none of the last pass, by name ("publisher|name", sorted): what the identification of
// software may ask the AI about.
func (s *Service) UnlinkedNames() []string {
	asks, _ := s.covers.unlinked()
	out := make([]string, 0, len(asks))
	for _, a := range asks {
		out = append(out, a.key.publisher+"|"+a.key.name)
	}
	return out
}
