package ops

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
)

// The companion file of the SPAN card on a NetworkManager box (spec 5.1). When systemd-networkd also runs (Ubuntu with netplan
// keeps it running next to NetworkManager) it would configure the card the moment NetworkManager lets go of it, so one small
// file tells networkd to leave that card alone: matched by the permanent address, Unmanaged=yes. It sorts before the 05- file
// of the networkd applier, so that applier's reader never takes it for an edited file of its own.

const (
	companionName   = "04-vedette-span-unmanaged.network"
	companionHeader = "# vedette-span-companion format=1"
)

// renderCompanion is the whole file for the card with the permanent address mac (a validMAC).
func renderCompanion(mac string) []byte {
	return []byte(companionHeader + "\n[Match]\nPermanentMACAddress=" + mac + "\n\n[Link]\nUnmanaged=yes\n")
}

// processRuns says whether a process whose /proc/<pid>/comm is comm runs. It reads names only and runs nothing; the kernel cuts
// comm to 15 bytes, so systemd-networkd is "systemd-network".
func (o *Ops) processRuns(comm string) bool {
	entries, err := os.ReadDir(o.path("proc"))
	if err != nil {
		return false
	}
	for i, e := range entries {
		if i >= maxProcScan {
			break
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(o.path("proc/" + e.Name() + "/comm"))
		if err == nil && strings.TrimSpace(string(b)) == comm {
			return true
		}
	}
	return false
}

// networkdRuns says whether systemd-networkd is running now.
func (o *Ops) networkdRuns() bool { return o.processRuns("systemd-network") }

// networkdReload is "networkctl reload" when networkd runs. A failure is logged and ignored: networkd installed but stopped is
// normal on a box that NetworkManager runs (and it reads the file when it starts), so it never fails the change.
func (o *Ops) networkdReload(ctx context.Context) {
	if !o.networkdRuns() {
		return
	}
	if _, code, err := o.exec(ctx, binNetworkctl, "reload"); err != nil || code != 0 {
		o.log.WarnContext(ctx, "networkctl reload after the SPAN companion file failed; networkd reads it when it next starts")
	}
}

// applyCompanion writes the companion file for the card with the permanent address mac and asks networkd to read it (only when
// networkd runs). A file that is already right is left alone and nothing is reloaded.
func (o *Ops) applyCompanion(ctx context.Context, mac string) error {
	if !validMAC(mac) {
		return errNoHWAddress
	}
	want := renderCompanion(mac)
	if cur, st := o.readNoFollowIn(spanNetDir, companionName, maxNetworkFile); st == fileOK && bytes.Equal(cur, want) {
		return nil
	}
	if err := o.writeIn(spanNetDir, companionName, want, 0o644); err != nil {
		return err
	}
	o.networkdReload(ctx)
	return nil
}

// removeCompanion removes the companion file when it is the host's (it starts with the header) and tells networkd. A file a
// person put at that name is left alone.
func (o *Ops) removeCompanion(ctx context.Context) error {
	cur, st := o.readNoFollowIn(spanNetDir, companionName, maxNetworkFile)
	switch {
	case st == fileAbsent:
		return nil
	case st != fileOK || !bytes.HasPrefix(cur, []byte(companionHeader)):
		return nil
	}
	if err := o.removeIn(spanNetDir, companionName); err != nil {
		return err
	}
	o.networkdReload(ctx)
	return nil
}
