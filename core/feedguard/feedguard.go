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

import (
	"fmt"
	"slices"
	"time"
)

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

// Window is how far back the closes of applied releases are added up: a release is judged with what the releases applied in the
// Window before it took away, so a change cut into small daily releases is held as it would be whole.
const Window = 7 * 24 * time.Hour

// Ledger is what a box keeps of one feed file between runs: the hash of the content it applied, and what each release it applied in
// the Window took away (the keys: CVEs, or program names).
type Ledger struct {
	SHA    string   `json:"sha,omitempty"`
	Closed []Closed `json:"closed,omitempty"`
}

// Closed is what one applied release took away, and when.
type Closed struct {
	At   time.Time `json:"at"`
	Keys []string  `json:"keys"`
}

// Verdict is the judgement of one release against a Ledger.
type Verdict struct {
	Unchanged bool // the content applied already: nothing to judge or apply
	Hold      bool
	// SameVersion: the release has the version applied but other content; a signer never does that, so it is held whatever it closes
	SameVersion       bool
	Closing, Standing int // what the Window's releases and this one take away (keys), of what stood at the Window's start
}

// Judge judges a release with content hash sha and the version applied (sameVersion) that would take away closing of the standing
// keys that stand on the applied content now. Closing is added to what the Window's applied releases took away; standing to what they
// took away and no longer stands. A ledger with no hash (a box before this check) judges the closes only.
func (l *Ledger) Judge(now time.Time, sha string, sameVersion bool, closing []string, standing int) Verdict {
	if l.SHA != "" && sha == l.SHA {
		return Verdict{Unchanged: true}
	}
	if sameVersion && l.SHA != "" {
		return Verdict{Hold: true, SameVersion: true}
	}
	l.prune(now)
	prior := map[string]bool{}
	for _, c := range l.Closed {
		for _, k := range c.Keys {
			prior[k] = true
		}
	}
	all := map[string]bool{}
	for _, k := range closing {
		all[k] = true
	}
	ref := standing
	for k := range prior {
		if !all[k] {
			ref++ // closed in the Window, so no longer among the standing ones
		}
		all[k] = true
	}
	v := Verdict{Closing: len(all), Standing: ref}
	v.Hold = Abnormal(v.Closing, v.Standing)
	return v
}

// Applied records a release applied: its hash, and what it took away (kept for the Window).
func (l *Ledger) Applied(now time.Time, sha string, closing []string) {
	l.prune(now)
	l.SHA = sha
	if len(closing) > 0 {
		l.Closed = append(l.Closed, Closed{At: now.UTC(), Keys: slices.Clone(closing)})
	}
}

func (l *Ledger) prune(now time.Time) {
	l.Closed = slices.DeleteFunc(l.Closed, func(c Closed) bool { return now.Sub(c.At) >= Window })
}

// SameVersionNotice is the sentence an administrator reads when a release came with the version applied and other content.
func SameVersionNotice(what string, accept string) string {
	return fmt.Sprintf("%s was not applied: it has the version already applied but other content, which a correct release never has. "+
		"The data applied before is kept. %s", what, accept)
}
