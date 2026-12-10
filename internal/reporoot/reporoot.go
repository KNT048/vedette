// Package reporoot finds files of the repository from a test. It walks up from the working directory (go test runs in the
// package directory), so it works when the test binary is built with -trimpath, where source paths are not absolute.
package reporoot

import (
	"os"
	"path/filepath"
	"regexp"
)

var modulePattern = regexp.MustCompile(`(?m)^module\s+github\.com/knt048/vedette\s*$`)

// Dir returns the repository root: the nearest parent of the working directory whose go.mod declares this module.
func Dir() string {
	dir, err := os.Getwd()
	if err != nil {
		panic("reporoot: " + err.Error())
	}
	for {
		if raw, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && modulePattern.Match(raw) { //nolint:gosec // reads go.mod of a parent of the working directory
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("reporoot: no go.mod of github.com/knt048/vedette above the working directory")
		}
		dir = parent
	}
}

// Path joins elem onto the repository root.
func Path(elem ...string) string {
	return filepath.Join(append([]string{Dir()}, elem...)...)
}
