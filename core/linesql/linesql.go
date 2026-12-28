// Package linesql runs one SELECT over log lines in a child process with limits.
//
// The statement is written by a model that reads untrusted lines, and the lines themselves are untrusted data. A statement can ask
// for more memory and time than the box has, and a fault of the engine would run with everything the core process holds. So the
// engine runs only in `vedette linesql` (ChildMain, the same binary), started through core/exec with a fixed argv, a clean
// environment, everything on stdin, limits it sets on itself before reading, a wall-clock kill and capped output. The child gets
// the lines it is given and nothing else: it cannot open a file or a socket.
//
// The one entry for other packages is Run. It does not mask anything: the caller passes only lines that may be read.
package linesql

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/knt048/vedette/core/exec"
)

// Row is one line of the table lines(n, t, at, source, text).
type Row struct {
	N      int     // its number in the table, from 1
	T      float64 // seconds since 1970
	At     string  // "2026-12-24 14:03:07", the time of the box
	Source string
	Text   string
}

// Result is what the statement gave. A cell is one line of at most MaxCell runes; NULL is "".
type Result struct {
	Columns []string
	Rows    [][]string // at most MaxRows
	More    bool       // there were more rows than MaxRows
}

// The caps. MaxLines and MaxBytes are of the table (MaxBytes counts the text of the lines): the caller refuses more, Run too.
const (
	MaxLines     = 50_000
	MaxBytes     = 24 << 20
	MaxStatement = 4 << 10
	MaxRows      = 100
	MaxCell      = 200
)

const (
	maxColumns = 64
	maxOutput  = 12 << 20 // MaxRows × maxColumns × MaxCell runes of 4 bytes, and the JSON around them
	maxStderr  = 4 << 10  // enough to see the Go runtime say it is out of memory
)

// wallLimit: the child is killed after this, whatever the caller's deadline (a test shortens it).
var wallLimit = 15 * time.Second

// Subcommand is the argv[1] of the child: `vedette linesql`.
const Subcommand = "linesql"

// Marker is written by the child before its answer and required by the parent.
const Marker = "VDLQ1\n"

// StatementError is what SQLite (or the cell) said against the statement: the model corrects it. Its text can hold words of the
// statement.
type StatementError struct{ Text string }

func (e *StatementError) Error() string { return e.Text }

var (
	// ErrNoChild means no child is registered in this binary: Run starts nothing.
	ErrNoChild = errors.New("linesql: no query child is registered in this binary")
	// ErrLimit means the statement ran out of time or memory, or the table is larger than the caps. The error's text can say more.
	ErrLimit = errors.New("linesql: the query hit a limit")
	// ErrCrashed means the child died on its own or spoke out of turn. The core process is untouched.
	ErrCrashed = errors.New("linesql: the query process crashed")
)

// input is what the parent writes to the child's stdin (gob); answer is what the child writes after Marker (JSON).
type input struct {
	Statement string
	Rows      []Row
}

type answer struct {
	Result
	Statement string `json:",omitempty"` // the words against the statement
	Limit     string `json:",omitempty"` // the words of a time or memory limit
}

var (
	childMu   sync.Mutex
	childPath string // empty until a binary registers itself: only cmd/vedette does (UseSelf)
)

// UseSelf makes the running binary the child: `vedette` calls it once in main.
func UseSelf() {
	p := "/proc/self/exe"
	if runtime.GOOS != "linux" {
		exe, err := os.Executable()
		if err != nil {
			return
		}
		p = exe
	}
	SetChild(p)
}

// SetChild registers the absolute path of a program that runs ChildMain for argv `linesql`; "" unregisters. Tests call it through
// linesqltest.BuildChild.
func SetChild(path string) {
	childMu.Lock()
	defer childMu.Unlock()
	childPath = path
}

func child() string {
	childMu.Lock()
	defer childMu.Unlock()
	return childPath
}

// Ready says whether a child is registered in this binary: without one the tool is not offered.
func Ready() bool { return child() != "" }

var active = make(chan struct{}, 1)

// Run gives rows to one SELECT in a child process and returns what it says. One at a time: it waits for its turn until ctx ends.
// Errors: ErrNoChild, *StatementError, ErrLimit, ErrCrashed, or the context's error.
func Run(ctx context.Context, statement string, rows []Row) (Result, error) {
	exe := child()
	if exe == "" {
		return Result{}, ErrNoChild
	}
	if len(statement) > MaxStatement {
		return Result{}, &StatementError{fmt.Sprintf("the statement is longer than %d bytes", MaxStatement)}
	}
	if len(rows) > MaxLines {
		return Result{}, fmt.Errorf("%w: more than %d lines", ErrLimit, MaxLines)
	}
	size := 0
	for i := range rows {
		size += len(rows[i].Text)
	}
	if size > MaxBytes {
		return Result{}, fmt.Errorf("%w: more than %d bytes of lines", ErrLimit, MaxBytes)
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	var stdin bytes.Buffer
	stdin.Grow(size + len(rows)*64 + len(statement))
	if err := gob.NewEncoder(&stdin).Encode(input{statement, rows}); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrCrashed, err)
	}
	run, err := exec.NewRunner(slog.Default(), exec.Binary{
		Name: "vedette-linesql", Path: exe,
		Validate:  validArgs,
		MaxOutput: maxOutput,
		MaxStderr: maxStderr,
	})
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrCrashed, err)
	}
	wall, cancel := context.WithTimeout(ctx, wallLimit)
	defer cancel()
	res, err := run.Run(wall, "vedette-linesql", []string{Subcommand}, &stdin)

	// stderr is never logged or returned: the child read untrusted bytes. It is only looked at for the runtime's own "out of memory".
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return Result{}, ctx.Err()
	case errors.Is(err, context.DeadlineExceeded):
		return Result{}, fmt.Errorf("%w: %s", ErrLimit, tookTooLong)
	case errors.As(err, &exitErr):
		switch {
		case exitErr.ExitCode == -1: // killed by a signal: SIGKILL from the kernel's limits
			return Result{}, fmt.Errorf("%w: %s", ErrLimit, tookTooLong)
		case exitErr.ExitCode == 2 && (bytes.Contains(res.Stderr, []byte("out of memory")) || bytes.Contains(res.Stderr, []byte("cannot allocate"))):
			return Result{}, fmt.Errorf("%w: %s", ErrLimit, outOfMemory)
		}
		return Result{}, fmt.Errorf("%w (exit %d)", ErrCrashed, exitErr.ExitCode)
	default:
		return Result{}, fmt.Errorf("%w: %w", ErrCrashed, err)
	}
	return read(res)
}

// read takes the child's answer apart; output without the marker, cut at the cap or with more than a result may hold is a crash.
func read(res exec.Result) (Result, error) {
	body, ok := bytes.CutPrefix(res.Stdout, []byte(Marker))
	var a answer
	if !ok || res.Truncated || json.Unmarshal(body, &a) != nil {
		return Result{}, ErrCrashed
	}
	switch {
	case a.Statement != "":
		return Result{}, &StatementError{a.Statement}
	case a.Limit != "":
		return Result{}, fmt.Errorf("%w: %s", ErrLimit, a.Limit)
	case len(a.Rows) > MaxRows || len(a.Columns) == 0 || len(a.Columns) > maxColumns:
		return Result{}, ErrCrashed
	}
	for _, r := range a.Rows {
		if len(r) != len(a.Columns) {
			return Result{}, ErrCrashed
		}
	}
	return a.Result, nil
}

// validArgs is the allowlist of the argv: exactly the subcommand, nothing else.
func validArgs(args []string) error {
	if !slices.Equal(args, []string{Subcommand}) {
		return errors.New("the argv must be exactly the linesql subcommand")
	}
	return nil
}
