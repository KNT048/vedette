// Package exec is the only place Vedette starts external processes (SYS-1, core PRE-4/POST-4).
// A Runner holds an allowlist of binaries; each call names one, passes an argv array that the
// binary's validator accepted, and must carry a deadline. There is no shell anywhere.
//
// OS assumption: Unix (process groups). Other platforms get ErrUnsupportedOS from Run.
package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultMaxOutput is the per-stream capture limit when Binary.MaxOutput is 0.
const DefaultMaxOutput int64 = 4 << 20

const waitDelay = 2 * time.Second

var (
	// ErrNotAllowed means the binary name is not on the allowlist.
	ErrNotAllowed = errors.New("exec: binary not allowed")
	// ErrNoDeadline means the context has no deadline; every run must be bounded.
	ErrNoDeadline = errors.New("exec: context has no deadline")
	// ErrBadArgs means the argv was rejected (NUL byte or the binary's validator).
	ErrBadArgs = errors.New("exec: arguments rejected")
	// ErrUnsupportedOS is returned on platforms without process groups.
	ErrUnsupportedOS = errors.New("exec: unsupported operating system")
)

// Binary describes one allowlisted program.
type Binary struct {
	Name      string                    // key used by callers
	Path      string                    // absolute path; PATH is never searched
	Validate  func(args []string) error // must accept the whole argv before the process starts
	MaxOutput int64                     // per-stream capture limit in bytes; 0 = DefaultMaxOutput
	// MaxStderr, when > 0, is a capture limit for stderr alone, and stderr then never sets Result.Truncated (Truncated means
	// stdout). 0 keeps the one MaxOutput limit for both streams, and either of them sets Truncated.
	MaxStderr int64
	// Env adds KEY=value entries after the fixed PATH and LANG. Only keys on the allowlist
	// (DEBIAN_FRONTEND, HOME with an absolute path, and NEEDRESTART_MODE=l and NEEDRESTART_SUSPEND=1 with exactly
	// those values) are accepted; the parent environment is never inherited.
	Env []string
	// ProxyEnv, when set, is asked at every run for the variables of the box's proxy (host/ops/proxy.go), which change while the
	// Runner lives; it sees the accepted argv, so only a command that downloads gets them. Only the keys of proxyEnvKeys are accepted,
	// and a run with any other is refused. The value may hold a password: it is never logged and never in an argv.
	ProxyEnv func(args []string) []string
	// TTY gives the program a terminal of its own (#830): a new pseudo-terminal is its stdin and its controlling terminal, in a new
	// session it leads, so a program that stays quiet without one talks. nmap 7.95 prints its --stats-every progress only when
	// /dev/tty opens and its process group is the terminal's foreground one (nmap_tty.cc tty_init and keyWasPressed; nmap changed
	// that only in 2026-06, "Allow --stats-every and --noninteractive together", nmap#3175). stdout and stderr stay the capped
	// pipes; what the program writes to the terminal is read and dropped, so it never blocks on it. It is a property of the
	// allowlist entry, never an argument, and a run of a TTY binary takes no stdin. Linux only; elsewhere, or when no terminal can
	// be opened, the program runs as without TTY (a warning, once per Runner).
	TTY bool
}

// Result is what a finished process produced.
type Result struct {
	Stdout, Stderr []byte
	ExitCode       int
	Truncated      bool // stdout or stderr hit MaxOutput; the rest was discarded
	Duration       time.Duration
}

// ExitError is returned (together with the Result) when the process exits non-zero.
// It carries no output: stderr may hold secrets, read it from Result.
type ExitError struct {
	Name     string
	ExitCode int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exec: %s exited with code %d", e.Name, e.ExitCode)
}

// Runner runs allowlisted binaries.
type Runner struct {
	log        *slog.Logger
	bins       map[string]Binary
	ptmx       string                     // the master device of the terminals of TTY binaries
	inTerminal func(*syscall.SysProcAttr) // how a TTY child takes its terminal (a test makes it fail in the child)
	noTTY      sync.Once                  // the warning that a TTY binary runs without a terminal
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// NewRunner validates the allowlist. Names must be unique, paths absolute, Validate non-nil.
func NewRunner(log *slog.Logger, bins ...Binary) (*Runner, error) {
	if log == nil {
		return nil, errors.New("exec: nil logger")
	}
	r := &Runner{log: log, bins: make(map[string]Binary, len(bins)), ptmx: "/dev/ptmx", inTerminal: inTerminal}
	for _, b := range bins {
		switch {
		case !nameRE.MatchString(b.Name):
			return nil, fmt.Errorf("exec: binary name %q must match %s", b.Name, nameRE)
		case !filepath.IsAbs(b.Path) || strings.ContainsRune(b.Path, 0):
			return nil, fmt.Errorf("exec: binary %q: path %q must be absolute", b.Name, b.Path)
		case b.Validate == nil:
			return nil, fmt.Errorf("exec: binary %q: Validate is required", b.Name)
		case b.MaxOutput < 0 || b.MaxStderr < 0:
			return nil, fmt.Errorf("exec: binary %q: negative MaxOutput or MaxStderr", b.Name)
		}
		if err := checkEnv(b.Env); err != nil {
			return nil, fmt.Errorf("exec: binary %q: %w", b.Name, err)
		}
		if _, dup := r.bins[b.Name]; dup {
			return nil, fmt.Errorf("exec: binary %q listed twice", b.Name)
		}
		if b.MaxOutput == 0 {
			b.MaxOutput = DefaultMaxOutput
		}
		r.bins[b.Name] = b
	}
	return r, nil
}

// allowedEnv is the whole list of keys a binary may add to the fixed environment: what vedette-host needs, and HOME for the
// scan container's nuclei (an absolute path on a tmpfs, so that no ~/.config of the image is read).
// Everything else (LD_*, LC_*, PATH, LANG, PYTHON*, ...) is refused by name,
// so a typo or a hostile caller cannot reshape how the child loads code or localises output.
var allowedEnv = map[string]bool{"DEBIAN_FRONTEND": true, "HOME": true, "NEEDRESTART_MODE": true, "NEEDRESTART_SUSPEND": true}

// constEnv are the keys of allowedEnv that take one value only: the applier of vedette-host's self-update runs apt and
// dpkg with needrestart told to list, not restart, and to stay out of the way (as install.sh apt_run does).
var constEnv = map[string]string{"NEEDRESTART_MODE": "l", "NEEDRESTART_SUSPEND": "1"}

// proxyEnvKeys are the keys Binary.ProxyEnv may give: curl's, podman's (Go) and apt's names of a proxy, and Go's folder of more
// certificate authorities.
var proxyEnvKeys = map[string]bool{"http_proxy": true, "https_proxy": true, "no_proxy": true, "SSL_CERT_DIR": true}

func checkProxyEnv(env []string) error {
	seen := make(map[string]bool, len(env))
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		switch {
		case !ok || !proxyEnvKeys[k] || seen[k]:
			return fmt.Errorf("proxy env key %q is not allowed", k)
		case strings.ContainsAny(v, "\x00\r\n"):
			return fmt.Errorf("proxy env value of %s holds a control character", k)
		case k == "SSL_CERT_DIR" && (!filepath.IsAbs(v) || filepath.Clean(v) != v):
			return errors.New("proxy env value of SSL_CERT_DIR must be a clean absolute path")
		}
		seen[k] = true
	}
	return nil
}

// checkEnv accepts KEY=value entries whose key is on allowedEnv, once each, without NUL.
func checkEnv(env []string) error {
	seen := make(map[string]bool, len(env))
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		switch {
		case !ok || !allowedEnv[k]:
			return fmt.Errorf("env key %q is not allowed", k)
		case strings.ContainsRune(v, 0):
			return fmt.Errorf("env value of %s contains NUL", k)
		case k == "HOME" && (!filepath.IsAbs(v) || v == "/" || filepath.Clean(v) != v):
			return fmt.Errorf("env value of HOME must be a clean absolute path other than /")
		case constEnv[k] != "" && v != constEnv[k]:
			return fmt.Errorf("env value of %s must be %s", k, constEnv[k])
		case seen[k]:
			return fmt.Errorf("env key %s listed twice", k)
		}
		seen[k] = true
	}
	return nil
}

// capped keeps the first max bytes and silently drops the rest, so the child never blocks on a full pipe. watch, when set, sees a
// copy of the bytes that are kept, as they arrive; what it returns is ignored.
type capped struct {
	buf       bytes.Buffer
	max       int64
	truncated bool
	watch     io.Writer
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - int64(c.buf.Len()); int64(n) > room {
		c.truncated = true
		p = p[:room]
	}
	c.buf.Write(p)
	if c.watch != nil && len(p) > 0 {
		_, _ = c.watch.Write(p)
	}
	return n, nil
}

// Watch lets a caller read a process's output while it runs (#830: the progress lines nmap prints). Each writer gets a copy of the
// bytes Run keeps (never more than the capture limit), in order, from the goroutine that copies the pipe: it must be quick and
// must not block, or the child blocks on a full pipe. A nil writer sees nothing. The output is the child's: untrusted.
type Watch struct {
	Stdout, Stderr io.Writer
}

// Run starts the allowlisted binary name with args. ctx must have a deadline; when it expires the
// whole process group is killed. A non-zero exit returns the Result and an *ExitError.
func (r *Runner) Run(ctx context.Context, name string, args []string, stdin io.Reader) (Result, error) {
	return r.RunWatch(ctx, name, args, stdin, Watch{})
}

// RunWatch is Run with a Watch on the output.
func (r *Runner) RunWatch(ctx context.Context, name string, args []string, stdin io.Reader, w Watch) (Result, error) {
	bin, ok := r.bins[name]
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrNotAllowed, name)
	}
	if _, ok := ctx.Deadline(); !ok {
		return Result{}, fmt.Errorf("%w (binary %s)", ErrNoDeadline, name)
	}
	for i, a := range args {
		if strings.ContainsRune(a, 0) {
			return Result{}, fmt.Errorf("%w: argument %d contains NUL", ErrBadArgs, i)
		}
	}
	if err := bin.Validate(args); err != nil {
		return Result{}, fmt.Errorf("%w: %s: %w", ErrBadArgs, name, err)
	}
	env := append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}, bin.Env...)
	if bin.ProxyEnv != nil {
		more := bin.ProxyEnv(args)
		if err := checkProxyEnv(more); err != nil {
			return Result{}, fmt.Errorf("%w: %s: %w", ErrBadArgs, name, err)
		}
		env = append(env, more...)
	}
	if bin.TTY && stdin != nil {
		return Result{}, fmt.Errorf("%w: %s reads its terminal, it takes no stdin", ErrBadArgs, name)
	}

	stdout, stderr := &capped{max: bin.MaxOutput, watch: w.Stdout}, &capped{max: bin.MaxOutput, watch: w.Stderr}
	if bin.MaxStderr > 0 {
		stderr.max = bin.MaxStderr
	}
	newCmd := func() (*osexec.Cmd, error) {
		cmd := osexec.CommandContext(ctx, bin.Path, args...) //nolint:gosec // path from the allowlist, argv validated, no shell
		cmd.Env = env
		cmd.Dir = "/"
		cmd.Stdin = stdin
		cmd.Stdout, cmd.Stderr = stdout, stderr
		cmd.WaitDelay = waitDelay
		return cmd, isolate(cmd)
	}
	cmd, err := newCmd()
	if err != nil {
		return Result{}, err
	}
	var term *terminal
	defer func() { term.close() }()
	if bin.TTY {
		term = r.attachTerminal(ctx, name, cmd)
	}

	// Keep this goroutine on one OS thread while the child runs: on Linux the child's
	// Pdeathsig fires when the thread that forked it exits, not when the process does.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	start := time.Now()
	runErr := cmd.Start()
	if runErr != nil && term != nil && !errors.Is(runErr, fs.ErrNotExist) {
		// The child could not take the terminal (its setsid or TIOCSCTTY failed, review r1 #1): it runs without one, as when no
		// terminal opens, rather than not at all. A missing binary is missing either way: no second start, no warning.
		term.close()
		term = nil
		r.warnNoTTY(ctx, name, runErr)
		if cmd, err = newCmd(); err != nil {
			return Result{}, err
		}
		runErr = cmd.Start()
	}
	if runErr == nil {
		term.started()
		runErr = cmd.Wait()
	}
	reapGroup(cmd) // whatever the child left behind dies with the command, however it ended
	// A grandchild that kept the output pipes open only delays Run; the child itself succeeded.
	if errors.Is(runErr, osexec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		runErr = nil
	}
	res := Result{
		Stdout: stdout.buf.Bytes(), Stderr: stderr.buf.Bytes(),
		ExitCode: -1, Truncated: stdout.truncated || stderr.truncated && bin.MaxStderr == 0, Duration: time.Since(start),
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	r.log.DebugContext(ctx, "exec finished", "binary", name, "exit_code", res.ExitCode, "duration", res.Duration)

	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, fmt.Errorf("exec: %s: %w", name, ctxErr)
	}
	var exitErr *osexec.ExitError
	switch {
	case runErr == nil:
		return res, nil
	case errors.As(runErr, &exitErr):
		return res, &ExitError{Name: name, ExitCode: res.ExitCode}
	default:
		return res, fmt.Errorf("exec: %s: %w", name, runErr)
	}
}

// terminal is the pseudo-terminal of one run of a TTY binary.
type terminal struct {
	master, peer *os.File
	drained      chan struct{} // closed when the reader of the master stopped; nil until the child started
}

// attachTerminal gives cmd a new terminal as its stdin and controlling terminal (Binary.TTY). When none can be opened the child runs
// without one, as before #830, and the Runner says so once: nil is returned, and the nil terminal's methods do nothing.
func (r *Runner) attachTerminal(ctx context.Context, name string, cmd *osexec.Cmd) *terminal {
	master, peer, err := openTerm(r.ptmx)
	if err != nil {
		r.warnNoTTY(ctx, name, err)
		return nil
	}
	cmd.Stdin = peer
	r.inTerminal(cmd.SysProcAttr)
	return &terminal{master: master, peer: peer}
}

// warnNoTTY says once per Runner that a TTY binary runs without a terminal.
func (r *Runner) warnNoTTY(ctx context.Context, name string, err error) {
	r.noTTY.Do(func() {
		r.log.WarnContext(ctx, "exec: no terminal could be opened, the program runs without one (no live progress)", "binary", name, "error", err)
	})
}

// started is called once the child runs: the peer is the child's now (this process keeps no copy, so the master reads EIO once the
// child's session is gone), and what the child writes to its terminal is read and dropped, a buffer at a time, so it never fills.
// The master stays open while the child runs: closing it would hang the terminal up and SIGHUP the child.
func (t *terminal) started() {
	if t == nil {
		return
	}
	_ = t.peer.Close()
	t.drained = make(chan struct{})
	go func() {
		defer close(t.drained)
		_, _ = io.Copy(io.Discard, t.master)
	}()
}

// close releases the terminal after the run. The reader ends with the master (or earlier, with EIO); it is waited for at most
// waitDelay, the bound Run already gives a grandchild that holds the output open.
func (t *terminal) close() {
	if t == nil {
		return
	}
	_ = t.peer.Close() // already closed when the child started; this is for a start that failed
	_ = t.master.Close()
	if t.drained != nil {
		select {
		case <-t.drained:
		case <-time.After(waitDelay):
		}
	}
}
