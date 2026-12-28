package main

import (
	"strings"
	"testing"

	"github.com/knt048/vedette/core/linesql"
)

func TestLineSQLCommandIsExactlyOneArgument(t *testing.T) {
	if !linesqlCommand([]string{"linesql"}) {
		t.Fatal("`vedette linesql` is not recognised")
	}
	for _, args := range []string{"", "linesql x", "x linesql", "-version", "healthcheck", "pdftext", "LINESQL"} {
		if linesqlCommand(strings.Fields(args)) {
			t.Fatalf("%q is taken for the query child", args)
		}
	}
}

// Run after every package of the binary has started and before any test: what `vedette linesql` finds when it sets itself up.
var engineAtStart = linesql.CheckEngine()

func TestNoPackageOpensSQLiteWhenItStarts(t *testing.T) {
	if engineAtStart != nil {
		t.Fatalf("the query child cannot set up its engine in this binary: %v", engineAtStart)
	}
}
