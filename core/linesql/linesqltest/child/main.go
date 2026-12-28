// Command child is the query child of the tests: the same linesql.ChildMain that `vedette linesql` runs.
package main

import (
	"os"

	"github.com/knt048/vedette/core/linesql"
)

func main() { os.Exit(linesql.ChildMain(os.Stdin, os.Stdout, os.Stderr)) }
