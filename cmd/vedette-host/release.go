package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/knt048/vedette/host/config"
	"github.com/knt048/vedette/host/ops"
	"github.com/knt048/vedette/host/server"
)

// vedette-host -release-network: the one-shot the package's prerm runs after it stopped the unit on remove (never on upgrade): the
// host puts back what it changed for the SPAN card (its own systemd-networkd file, NetworkManager profile and companion file, udev
// rule, and the stanzas an ifupdown take-over commented out, with ifup) and keeps its intent and consent, so a reinstall that keeps its data sets the card again. Best effort, bounded, and it
// always ends with exit 0: a package removal must never fail because of it. Whatever it could not do is on the one line it prints.

// releaseNetworkTimeout stays under the prerm's bound (240 s): the revert of a waiting change of the management card needs ifdown
// (15 s) and ifup (90 s), twice when /etc's settings do not come up, and must never be cut half way.
const releaseNetworkTimeout = 225 * time.Second

func runReleaseNetwork(ctx context.Context, confPath, stateDir, auditLog string, stdout io.Writer, env environment) error {
	say := func(s string) { _, _ = fmt.Fprintln(stdout, "vedette-host: release-network: "+s) }
	if env.goos != "linux" || env.euid != 0 {
		say("skipped: it runs only as root on Linux")
		return nil
	}
	cfg, err := config.Load(confPath, env.configOwner)
	if err != nil {
		say("skipped: " + err.Error())
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, releaseNetworkTimeout)
	defer cancel()
	if server.SocketLive(ctx, cfg.Socket) {
		say("skipped: vedette-host is running; stop it first")
		return nil
	}
	sys, err := ops.New(opsConfig(cfg, stateDir, auditLog, env))
	if err != nil {
		say("skipped: the host's state could not be opened: " + err.Error())
		return nil
	}
	defer sys.Close()
	unlock, err := sys.LockState(ctx)
	if err != nil {
		say("skipped: another vedette-host holds the state directory")
		return nil
	}
	defer unlock()
	if notes, err := server.OpenNoteWriter(auditLog, env.configOwner); err == nil {
		defer func() { _ = notes.Close() }()
		sys.AuditTo(notes)
	}
	if err := sys.ReleaseProxy(); err != nil {
		say("the proxy of the system's own downloads: " + err.Error())
	}
	if err := sys.ReleaseNetwork(ctx); err != nil {
		say("done with errors: " + err.Error())
		return nil
	}
	if sys.NetworkKept() {
		say("done: the SPAN card's settings are kept for a reinstall (an ifupdown take-over was put back)")
		return nil
	}
	say("done")
	return nil
}
