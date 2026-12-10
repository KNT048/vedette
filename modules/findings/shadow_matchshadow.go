//go:build matchshadow

package findings

import (
	"fmt"
	"os"
	"sync/atomic"
)

// Built with the matchshadow tag (a measurement on a copy of a real database), the match reads every pair it skips the full way too
// and reports on stderr each one that would have said something.
func init() {
	var skipped, loud atomic.Int64
	skippedPair = func(cve, softwareID string, silent bool) {
		if n := skipped.Add(1); n%1_000_000 == 0 {
			fmt.Fprintf(os.Stderr, "findings shadow: %d skipped pairs read, %d said something\n", n, loud.Load())
		}
		if !silent {
			loud.Add(1)
			fmt.Fprintf(os.Stderr, "findings shadow: a skipped pair said something: %s on %s\n", cve, softwareID)
		}
	}
}
