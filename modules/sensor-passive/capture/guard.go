package capture

import (
	"errors"
	"fmt"

	"github.com/knt048/vedette/core/linkclass"
)

// The SPAN card guard (INV-1): nothing the sensor sends, no membership and no question, may leave through the SPAN card, and a
// card that has the SPAN card anywhere below it (a bridge or bond with the SPAN card as a port, a VLAN on it, an Open vSwitch
// bridge over it) sends its frames out of that port. So before every join, every renewal and every question, and every beat, the
// sensor reads the card's lower chain from the kernel and refuses when the SPAN card is in it, when any read fails, when a bound
// of the walk is reached, or when the chain cannot be listed (Open vSwitch ports are not in sysfs) and the SPAN card is built on
// something. An error or a truncation means "cannot show the SPAN card is absent": it refuses. No remembered answer is used.

// LinkFacts is what the guard reads: the kernel's lower links, fresh at each call. *linkclass.Classifier is it.
type LinkFacts interface {
	// Chain is everything below a link: its lower links, a bridge's ports, a bond's or team's slaves.
	Chain(name string) (linkclass.Chain, error)
	// HasUpper says whether something is built on a link (it is enslaved, or the parent of a VLAN or macvlan).
	HasUpper(name string) (bool, error)
}

// refusingLinks is the LinkFacts of a Runner built without any: it can show nothing, so with a SPAN card it refuses.
type refusingLinks struct{}

func (refusingLinks) Chain(string) (linkclass.Chain, error) {
	return linkclass.Chain{}, errors.New("no source of link facts")
}
func (refusingLinks) HasUpper(string) (bool, error) {
	return false, errors.New("no source of link facts")
}

// spanGuard returns why the discovery card must not be used, "" when it may. With no SPAN card there is nothing to guard.
func spanGuard(f LinkFacts, span bool, spanCard, card string) string {
	if !span || spanCard == "" {
		return ""
	}
	ch, err := f.Chain(card)
	if err != nil {
		return fmt.Sprintf("the links under %s could not be read, so it cannot be shown that the SPAN card is not one of them: %v", card, err)
	}
	if ch.Contains(spanCard) {
		return fmt.Sprintf("the SPAN card %s is under %s: its frames would leave through the SPAN card", spanCard, card)
	}
	if ch.Unlistable {
		up, err := f.HasUpper(spanCard)
		if err != nil {
			return fmt.Sprintf("the links of the SPAN card could not be read: %v", err)
		}
		if up {
			return fmt.Sprintf("%s has Open vSwitch ports that cannot be listed and the SPAN card %s is part of something", card, spanCard)
		}
	}
	return ""
}

// guard is spanGuard for the settings Run follows now.
func (r *Runner) guard(st Settings, card string) string {
	f := r.links
	if f == nil {
		f = refusingLinks{}
	}
	return spanGuard(f, st.Span, st.Interface, card)
}
