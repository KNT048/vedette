// Package feedguard is the box's check on a new release of the project's signed feed files (the shared research and identity feeds,
// the OpenJDK, bulletin and advisory facts): a release that would close an abnormal share of the box's open findings is not applied
// on its own. The files are built and signed every day by the feed repository's scheduled workflow; a fault there, or a stolen feed
// key, must not be able to quietly close what a box reports. Opening is never held: a wrong match is cheap, a missed one is not.
//
// The bounds come from the feed's own history: up to 2026-12-19 no release dropped a single fact of the one before it (5 research
// releases, 2 of the OpenJDK facts, 1 of the bulletin facts), and a maintainer's withdrawal file takes out one or two claims. So a
// release is held when it would take away what the open findings of at least MinCount CVEs (or names, for the identity feed) stand
// on, and those are at least SharePercent of the ones that stand on the feed now, or MaxCount or more whatever the share.
package feedguard

import "fmt"

const (
	// MinCount is the fewest CVEs (or names) a release must take away before it can be held: a withdrawal of one or two claims
	// applies on its own.
	MinCount = 3
	// SharePercent is the share of the CVEs (or names) that stand on the feed now that a release may take away on its own.
	SharePercent = 20
	// MaxCount is held whatever the share.
	MaxCount = 25
)

// Abnormal says a release that would take away what the open findings of closing CVEs (or names) stand on, out of the standing ones
// that stand on the applied release now, is held.
func Abnormal(closing, standing int) bool {
	if closing < MinCount {
		return false
	}
	return closing >= MaxCount || closing*100 >= standing*SharePercent
}

// Notice is the sentence an administrator reads when a release of what (for example "The shared research feed 2026.12.19.1") was
// held; unit names what is counted ("CVEs", "program names"); accept says how to take it anyway.
func Notice(what string, closing, standing int, unit, accept string) string {
	return fmt.Sprintf("%s was not applied: it would close open findings of %d %s at once (of %d that stand on the data applied now), "+
		"far more than a normal release does. The data applied before is kept. If the Vedette project announced this change, %s",
		what, closing, unit, standing, accept)
}
