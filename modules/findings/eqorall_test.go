package findings

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A read of one device's rows reaches them through the device's index: no statement of the module filters a column with
// "(?n = ” OR col = ?n)", which SQLite plans as a read of the whole table whatever the value (eqOrAll). On a box with many devices a
// match pass read every finding and every question once per device, several times.
func TestNoFilterReadsTheWholeTableForOneValue(t *testing.T) {
	t.Parallel()
	// "(?n = '' OR col = ?n)", unnumbered, the other way round, or with IS NULL: every form reads the whole table
	all := regexp.MustCompile(`(?i)\(\s*(\?\d*\s*(=\s*''|IS NULL)\s+OR\s+[a-z_.]+\s*=\s*\?\d*|[a-z_.]+\s*=\s*\?\d*\s+OR\s+\?\d*\s*(=\s*''|IS NULL))\s*\)`)
	src := os.DirFS(".")
	files, err := fs.Glob(src, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := fs.ReadFile(src, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range all.FindAllString(string(b), -1) {
			t.Errorf("%s: %s reads the whole table for one value: use eqOrAll", name, m)
		}
	}
}
