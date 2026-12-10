package findings

import (
	"fmt"
	"os"
	"sync"
	"testing"
)

// TestMain reads, in every test of the package, each (entry, row) pair the match skips (devMatch.read, speakRows) the full way as well,
// and fails the run when one would have said anything: a finding, a proof, a question, an item, a mark on the entry's reading.
func TestMain(m *testing.M) {
	var mu sync.Mutex
	var skipped, loud int
	var first []string
	skippedPair = func(cve, softwareID string, silent bool) {
		mu.Lock()
		defer mu.Unlock()
		skipped++
		if !silent {
			loud++
			if len(first) < 20 {
				first = append(first, cve+" on "+softwareID)
			}
		}
	}
	code := m.Run()
	if loud > 0 {
		fmt.Fprintf(os.Stderr, "findings: %d of %d skipped (entry, row) pairs would have said something; first: %v\n", loud, skipped, first)
		code = 1
	} else if testing.Verbose() {
		fmt.Fprintf(os.Stderr, "findings: %d skipped (entry, row) pairs, all silent\n", skipped)
	}
	os.Exit(code)
}
