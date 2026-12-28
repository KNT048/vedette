package linesql

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"time"
)

// Exit codes of the child (`vedette linesql`). Whatever the statement did is in the answer and exits 0. A Go fatal error or panic
// exits with 2, so 2 is never a code of ours.
const (
	ExitOK    = 0
	ExitInput = 10 // stdin is not what a parent writes
	ExitSetup = 13 // the limits or the engine could not be set up: the child refuses to read anything without them
)

const (
	maxInput   = MaxBytes + MaxLines*200 + 64<<10 // the lines, their other columns, the statement
	heapLimit  = 256 << 20                        // what SQLite may hold; beyond it the statement gets "out of memory"
	softMemory = 384 << 20                        // the GC works harder from here
)

// queryText is how long the statement may run before the child stops it and says why. It is below the CPU limit and the parent's
// kill, which end a statement that the engine cannot interrupt. A string so that a test child can be built with a long one.
var queryText = "8s"

// ChildMain is the whole of `vedette linesql`. Everything it needs is set up and every limit set before the first byte of stdin is
// read; after that no file or socket can be opened. Nothing but a fixed word goes to stderr.
func ChildMain(stdin io.Reader, stdout, stderr io.Writer) int {
	runtime.LockOSThread()
	say := func(what string) { _, _ = fmt.Fprintln(stderr, "linesql: "+what) }
	if err := setLimits(); err != nil {
		say("limits not set")
		return ExitSetup
	}
	debug.SetMemoryLimit(softMemory)
	queryLimit, err := time.ParseDuration(queryText)
	if err != nil {
		say("bad query limit")
		return ExitSetup
	}
	c, err := openCell(heapLimit)
	if err != nil {
		say("engine not set up")
		return ExitSetup
	}
	defer func() { _ = c.close() }()
	// The runtime opens its poller with the first timer; it must exist before no file can be opened.
	time.AfterFunc(time.Hour, func() {}).Stop()
	if err := lockFiles(); err != nil {
		say("limits not set")
		return ExitSetup
	}

	var in input
	if err := gob.NewDecoder(io.LimitReader(stdin, maxInput)).Decode(&in); err != nil {
		say("input unreadable")
		return ExitInput
	}
	a := c.answer(context.Background(), in, queryLimit)
	out, err := json.Marshal(a)
	if err != nil {
		say("answer not written")
		return ExitInput
	}
	if _, err := stdout.Write(append([]byte(Marker), out...)); err != nil {
		return ExitInput
	}
	return ExitOK
}

// answer runs one request and puts what came of it, rows or words, in the answer.
func (c *cell) answer(ctx context.Context, in input, limit time.Duration) answer {
	statement, err := oneSelect(in.Statement)
	if err == nil {
		var res Result
		if res, err = c.run(ctx, statement, in.Rows, limit); err == nil {
			return answer{Result: res}
		}
	}
	var st *StatementError
	if errors.As(err, &st) {
		return answer{Statement: st.Text}
	}
	var lim limitError
	if errors.As(err, &lim) {
		return answer{Limit: string(lim)}
	}
	return answer{Statement: oneLine(err.Error(), maxError)}
}

type limitError string

func (e limitError) Error() string { return string(e) }
