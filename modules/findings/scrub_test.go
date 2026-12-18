package findings

import (
	"fmt"
	"testing"
)

// A device or account whose name is also a word many catalogue products share ("linux", "server", "dell") is not masked in a
// program's name: the word names products, not the customer, and masking it turned "Windows Subsystem for Linux" into "... for [name]"
// (the AI then could not identify it, and the name could not be shared). A name with any other word, a person's name or a name with
// digits stays masked.
func TestIdentityScrubberLeavesCommonProductWords(t *testing.T) {
	t.Parallel()
	var names []CatalogueName
	for i := range 12 { // "linux", "server" and "dell" each name 12 products; "anna" names one
		names = append(names, CatalogueName{Vendor: fmt.Sprintf("v%d", i), Product: fmt.Sprintf("linux_server_%d", i)},
			CatalogueName{Vendor: "dell", Product: fmt.Sprintf("tool_%d", i)})
	}
	names = append(names, CatalogueName{Vendor: "anna", Product: "notes"})
	for i := range 12 { // a short word and a pair of common words
		names = append(names, CatalogueName{Vendor: "j", Product: fmt.Sprintf("gold_shop_%d", i)})
	}
	sc := newScrubber([]string{"linux", "Server", "dell-01", "anna", "Linux Lab", "J Jenkins", "Gold Shop"}, commonProductWords(names))
	for in, want := range map[string]string{
		"Windows Subsystem for Linux": "Windows Subsystem for Linux",
		"Microsoft SQL Server 2022":   "Microsoft SQL Server 2022",
		"Backup agent for dell-01":    "Backup agent for [name]", // a name with a word no product shares (01)
		"Anna's notes sync":           "[name]'s notes sync",     // a word one product shares is no common word
		"Agent for Linux Lab":         "Agent for [name]",        // a name of two words, one of them not common
		"Sync for J Jenkins":          "Sync for [name]",         // an initial is never a common word
		"Gold Shop POS":               "[name] POS",              // two common words may name a business: masked
	} {
		if got := sc.clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}
