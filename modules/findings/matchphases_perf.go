//go:build perf

package findings

import "os"

// In a measurement build, VEDETTE_PERF_STEPS logs every match with its steps (the slow-match line), not only the slow ones.
func init() {
	if os.Getenv("VEDETTE_PERF_STEPS") != "" {
		slowMatch = 0
	}
}
