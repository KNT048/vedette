package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The scanner's log (gbLogCap). Greenbone's compose.yaml has configure-openvas rewrite openvas_log.conf at every start with
// `sed "s/127/128/"`, so the scanner logs at level 128 (debug) to openvas.log in the volume openvas_log_data_vol; a few deep scans
// made it about 1.3 GB on a test box, and its page cache made up most of the scanner container's memory peak. compose.yaml stays
// Greenbone's file and the override changes no service's command but gvmd's, so the host bounds the file itself: at every up and
// every gbLogEvery while OpenVAS runs (from an up, or the host's start with gvmd running, until the down), it finds the volume's
// directory with `podman volume inspect` and, when openvas.log is larger than gbLogMax, truncates it to zero in place, with one log
// line. Vedette never reads that log (results come over GMP); it is there for troubleshooting.
//
// Truncating in place is safe for the writers: the scanner logs through gvm-libs, whose log handler opens the file with
// g_io_channel_new_file(log_file, "a", ...) (gvm-libs base/logging.c, gvm_log_func; v23.18.0), and GLib maps the mode "a" to
// O_WRONLY|O_CREAT|O_APPEND (glib/giounix.c, g_io_channel_new_file). Every write of an O_APPEND descriptor goes to the file's end
// as it is at the time of the write, so after the truncation the scanner goes on at the new end: no hole, no lost descriptor, no
// restart. Truncating to zero (not keeping a tail) is the only cut that is atomic against a writer that never stops.
//
// The bound, 64 MiB: the file is a debug trace nobody reads by default, and its page cache is charged to the scanner's container
// (ospd-openvas, limited to 2 GiB in compose.vedette.yaml): 64 MiB plus what a scan writes in gbLogEvery stays a few percent of
// that limit, while the last minutes of a scan stay on disk for a troubleshooting session.
//
// Security: the volume's directory is the container's; its root can make anything there, including a symlink named openvas.log
// that points at a host file. The host opens the file with O_NOFOLLOW (a symlink is refused, not followed), O_NONBLOCK (a FIFO
// never blocks the open) and O_NOCTTY, checks through the descriptor that it is a regular file of one name (a hard link would
// need a host file the container can name, which it cannot; refused anyway), and truncates that descriptor. The directory itself
// is podman's (the mountpoint podman reports, a clean absolute path); a container sees only its content.

const (
	gbLogVolume = gbProject + "_openvas_log_data_vol"
	gbLogName   = "openvas.log"
	gbLogMax    = 64 << 20
	gbLogEvery  = 5 * time.Minute
)

// gbLogMountArgv asks podman for the directory of the scanner's log volume.
func gbLogMountArgv() []string {
	return []string{"volume", "inspect", "--format", "{{.Mountpoint}}", gbLogVolume}
}

// gbLogCap is one look at the scanner's log: it truncates openvas.log past gbLogMax. A volume podman does not have (OpenVAS never
// started) is nothing to do; any other failure is returned for the caller to log, never a failure of an up.
func (o *Ops) gbLogCap(ctx context.Context) error {
	out, stderr, code, err := o.gbStepE(ctx, gbStepWait, binPodman, gbLogMountArgv()...)
	switch {
	case err != nil:
		return err
	case code != 0 && strings.Contains(strings.ToLower(string(stderr)), "no such volume"):
		return nil
	case code != 0:
		return fmt.Errorf("ops: podman volume inspect %s: exit code %d: %s", gbLogVolume, code, gbStderr(stderr))
	}
	dir := strings.TrimSuffix(out, "\n")
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || strings.ContainsFunc(dir, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("ops: podman reports the volume %s at %q, not a clean absolute path", gbLogVolume, dir)
	}
	file := filepath.Join(dir, gbLogName)
	before, cut, err := gbLogTruncate(file, gbLogMax)
	if err != nil {
		return err
	}
	if cut {
		o.log.InfoContext(ctx, "greenbone: the scanner's log passed its bound and was emptied in place", "file", file, "size_before", before, "bound", gbLogMax)
	}
	return nil
}

// gbLogTruncate truncates the file to zero when it is larger than bound, through a descriptor opened without following a symlink.
// It returns the size it found and whether it truncated; a missing file is nothing to do.
func gbLogTruncate(file string, bound int64) (int64, bool, error) {
	f, err := os.OpenFile(file, os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0) //nolint:gosec // see the security note above
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("ops: open the scanner's log (a symlink is never followed): %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return 0, false, fmt.Errorf("ops: stat the scanner's log: %w", err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	switch {
	case !st.Mode().IsRegular():
		return 0, false, fmt.Errorf("ops: the scanner's log %s is not a regular file (%s)", file, st.Mode().Type())
	case !ok || sys.Nlink != 1:
		return 0, false, fmt.Errorf("ops: the scanner's log %s has another name too", file)
	case st.Size() <= bound:
		return st.Size(), false, nil
	}
	if err := f.Truncate(0); err != nil {
		return st.Size(), false, fmt.Errorf("ops: truncate the scanner's log: %w", err)
	}
	return st.Size(), true, nil
}

// gbLogStart starts the looks at the scanner's log every gbLogEvery, in place of those that run, on the process's context. ok is
// asked under gbMu, as for gbResyncStart: looks never start after the down that ended their up. The down (gbOp) and Close end them.
func (o *Ops) gbLogStart(ok func() bool) {
	o.mu.Lock()
	parent := o.loopCtx
	o.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	o.gbMu.Lock()
	defer o.gbMu.Unlock()
	if !ok() {
		return
	}
	if o.gbLogStop != nil {
		o.gbLogStop()
	}
	ctx, cancel := context.WithCancel(parent)
	o.gbLogStop = cancel
	go o.gbLogLoop(ctx)
}

// gbLogLoop looks at the log every gbLogEvery until ctx ends; a failure is logged once per run of the loop.
func (o *Ops) gbLogLoop(ctx context.Context) {
	t := time.NewTicker(gbLogEvery)
	defer t.Stop()
	warned := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := o.gbLogCap(ctx); err != nil && ctx.Err() == nil && !warned {
			o.log.WarnContext(ctx, "greenbone: could not look at the scanner's log; the host tries again every few minutes", "error", err.Error())
			warned = true
		}
	}
}

// gbLogStopLocked ends the looks (greenbone.down, Close); the caller holds gbMu.
func (o *Ops) gbLogStopLocked() {
	if o.gbLogStop != nil {
		o.gbLogStop()
		o.gbLogStop = nil
	}
}
