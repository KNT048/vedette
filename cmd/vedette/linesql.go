package main

import "github.com/knt048/vedette/core/linesql"

// `vedette linesql`: the child process that runs one SELECT over log lines. core/linesql starts this same binary with exactly this
// one argument, the statement and the lines on stdin and the result on stdout. It is checked in main before any flag, signal handler,
// database or key, and it exits with the code of linesql.ChildMain (a Go fatal error exits 2, which the parent reads as a crash).
func linesqlCommand(args []string) bool {
	return len(args) == 1 && args[0] == linesql.Subcommand
}
