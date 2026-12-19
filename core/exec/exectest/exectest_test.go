package exectest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// executableWrite matches a test writing a file with an executable mode in one call (os.WriteFile(..., 0o7xx) or 0o5xx).
var executableWrite = regexp.MustCompile(`os\.WriteFile\([^\n]*,\s*0o?[57][0-7][0-7]\)`)

// TestNoTestWritesAnExecutableOutsideWriteScript keeps every fake program written through WriteScript: a plain
// os.WriteFile of an executable races with a parallel test's fork and fails with ETXTBSY on Linux.
func TestNoTestWritesAnExecutableOutsideWriteScript(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	var bad []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "web", "dist", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") || filepath.Base(filepath.Dir(path)) == "exectest" {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // test: reads the repository's own test files
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			if executableWrite.MatchString(line) {
				rel, _ := filepath.Rel(root, path)
				bad = append(bad, rel+":"+strconv.Itoa(i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("write fake programs with exectest.WriteScript (ETXTBSY otherwise): %s", strings.Join(bad, ", "))
	}
}
