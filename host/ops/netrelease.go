package ops

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// Stop managing (net.release) and the one-shot of the package's prerm (ReleaseNetwork): the host puts back what it changed for the
// SPAN card. The first also forgets the card (spans empty, released recorded) and keeps the consent; the second keeps the intent,
// so a reinstall that keeps its data sets the card again.

// keepNetworkMarker is what install.sh --uninstall --keep-data leaves just before it removes the package; keepNetworkMaxAge bounds
// how long it counts (the package removal may wait for the package manager's lock).
const (
	keepNetworkMarker = "var/lib/vedette-install/keep-network"
	keepNetworkMaxAge = 30 * time.Minute
)

func (o *Ops) cmdNetRelease() server.Command {
	return server.Define(server.Spec[struct{}]{
		Name: api.CmdNetRelease, Write: true, Timeout: 60 * time.Second,
		Check: func(context.Context, struct{}) error {
			if o.spanByNetplan() {
				return refuse412(api.CodeSpanNetworkManaged, "Vedette manages this box's network: its SPAN port is set with the rest of the network.")
			}
			return nil
		},
		Run: o.runNetRelease,
	})
}

func (o *Ops) runNetRelease(ctx context.Context, rc *server.RunContext, _ struct{}) (any, error) {
	defer o.settleNetReads(ctx) // after the unlock: GET net serves the owner this run made
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	defer o.forgetOwners()
	in, st := o.readSpanIntent()
	own, ost := o.readNetOwn()
	if st != intentOK || len(in.Spans) == 0 {
		// no card is kept, but a stanza the host commented out earlier must still go back (the records may be gone)
		if err := o.releaseNoCard(ctx, &own); err != nil {
			o.log.WarnContext(ctx, "not everything the host changed in /etc/network could be put back", "error", err.Error())
			return nil, fail(api.CodeSpanNotApplied, "Some of the box's own settings for the SPAN card could not be removed; the details are in the box log. Nothing was forgotten: try again.")
		}
		rc.Log("The box keeps no SPAN card; nothing to release.")
		return api.NetApplyResult{}, nil
	}
	span := in.Spans[0]
	rc.Log("Putting the SPAN card's settings back.")
	if err := o.releaseOS(ctx, &own, span.MAC); err != nil {
		o.log.WarnContext(ctx, "not everything of the SPAN card's setting could be removed", "error", err.Error())
		return nil, fail(api.CodeSpanNotApplied, "Some of the box's own settings for the SPAN card could not be removed; the details are in the box log. Nothing was forgotten: try again.")
	}
	if err := o.writeSpanIntent(spanIntent{}); err != nil {
		return nil, fail(api.CodeSpanNotApplied, "The box could not record that it stopped managing the SPAN card.")
	}
	o.spanContested.Store(false)
	o.keepOwn(&own, ost, func(n *netOwn) {
		n.Owner = nil
		n.Released = &ownReleased{MAC: span.MAC, At: o.d.Now().UTC().Format(time.RFC3339)}
	})
	o.note(api.CmdNetRelease, "span_released", map[string]any{"mac": span.MAC})
	return api.NetApplyResult{Changed: true}, nil
}

// ReleaseNetwork is the one-shot of the package's prerm (vedette-host -release-network): the OS changes go, the intent and the
// consent stay. Best effort: it removes what it can and says what it could not.
//
// An installer update (install.sh --uninstall --keep-data) leaves the keep-network marker just before it removes the package: the
// host's own files (the networkd file, the NetworkManager profile and companion, the udev rule) then stay, so the card keeps its
// settings while the package is away and the reinstall finds them. The marker is read and removed here, whatever it holds. The
// stanzas of an ifupdown take-over are the customer's files: they are put back in every case, a reinstall takes them again. The
// files a change of the management card wrote (the ifupdown stanza, NetworkManager's profile) are given back only without the
// marker, by giveBackMgmt.
func (o *Ops) ReleaseNetwork(ctx context.Context) error {
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	// A change of the management card that still waits for confirmation is reverted first, whatever else happens: an unconfirmed
	// trial never outlives the host that would have reverted it.
	trial := o.revertPendingTool(ctx)
	kept := o.takeKeepNetworkMarker()
	in, _ := o.readSpanIntent()
	own, _ := o.readNetOwn()
	if kept {
		o.networkKept.Store(true)
		return errors.Join(trial, o.putBackIfupdown(context.WithValue(ctx, keepQuietKey{}, true), &own))
	}
	mac := ""
	if len(in.Spans) > 0 {
		mac = in.Spans[0].MAC
	} else if own.Owner != nil {
		mac = own.Owner.MAC
	}
	err := o.releaseOS(ctx, &own, mac)
	// The files a management change wrote go back as they were, after the SPAN release took its marker out of them (the comparison
	// ignores that marker either way): the box takes its own settings from its next restart. An installer update (the keep-network
	// marker, above) keeps them: Vedette stays in charge.
	return errors.Join(trial, err, o.giveBackMgmt(ctx))
}

// NetworkKept reports that the last ReleaseNetwork kept the host's own files for a reinstall.
func (o *Ops) NetworkKept() bool { return o.networkKept.Load() }

// takeKeepNetworkMarker removes the keep-network marker (a link is unlinked, never followed) and reports whether it was a regular
// file written within keepNetworkMaxAge and not in the future. A stale, future-dated or odd marker releases as before.
func (o *Ops) takeKeepNetworkMarker() bool {
	p := o.path(keepNetworkMarker)
	st, err := os.Lstat(p)
	if err != nil {
		return false
	}
	age := o.d.Now().Sub(st.ModTime())
	fresh := st.Mode().IsRegular() && age >= 0 && age <= keepNetworkMaxAge
	if err := os.Remove(p); err != nil {
		o.log.Warn("the keep-network marker could not be removed", "error", err.Error())
	}
	return fresh
}

// releaseOS removes every file the host wrote for the SPAN card, whatever the owner is now (the tool may have changed since the
// host wrote): systemd-networkd's file when it is the host's, NetworkManager's profile and companion file, the udev rule. It never
// reads the owner and never fails early: a step that fails is reported at the end. The one foreign edit, the commented stanzas of
// an ifupdown take-over, is put back from net-own.json's taken list and, whatever that says, wherever the host's marker is still in the files. mac is the card's permanent address ("" when unknown).
func (o *Ops) releaseOS(ctx context.Context, own *netOwn, mac string) error {
	rctx, cancel := context.WithTimeout(ctx, spanHealTimeout)
	defer cancel()
	var errs []error
	sf, st := o.readSpanNetwork()
	if st == fileOK {
		card := sf.Card
		if err := o.removeIn(spanNetDir, spanNetName); err != nil {
			errs = append(errs, err)
		} else if o.networkdRuns() { // best effort: networkd also reads the file when it next starts
			_, _, _ = o.exec(rctx, binNetworkctl, "reload")
			if card != "" && o.cardExists(card) {
				_, _, _ = o.exec(rctx, binNetworkctl, "reconfigure", card)
			}
		}
	}
	if mac == "" && own.Owner != nil {
		mac = own.Owner.MAC
	}
	fromFile := false
	if mac == "" {
		mac = o.nmKeyfileMAC() // the intent file may be lost: the host's own keyfile still names its card
		fromFile = mac != ""
	}
	if mac != "" && (fromFile || o.processRuns("NetworkManager") || (own.Owner != nil && (own.Owner.Kind == api.NetSpanOwnerNM || own.Owner.Prev == api.NetSpanOwnerNM))) {
		if err := o.removeNM(rctx, mac); err != nil {
			errs = append(errs, err)
		}
	} else if err := o.removeCompanion(rctx); err != nil {
		errs = append(errs, err)
	}
	if err := o.removeUdev(rctx); err != nil {
		errs = append(errs, err)
	}
	// The stanzas the host commented out (ifupdown) go back byte for byte, wherever they were recorded, then ifup on the card. A
	// file that changed since keeps its changes: only the marker is stripped; a file that is gone is skipped. The items leave
	// net-own.json as they are restored.
	if err := o.putBackIfupdown(rctx, own); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// nmKeyfileMAC is the permanent address in the host's own NetworkManager keyfile ("" when there is none, it is not the host's or
// the address is not one).
func (o *Ops) nmKeyfileMAC() string {
	cur, st := o.readNoFollowIn(nmDir, nmFile, maxNMKeyfile)
	if st != fileOK || !bytes.HasPrefix(cur, []byte(nmKeyHeader)) {
		return ""
	}
	for line := range strings.SplitSeq(string(cur), "\n") {
		if v, ok := strings.CutPrefix(line, "mac-address="); ok {
			v = strings.ToLower(strings.TrimSpace(v))
			if validMAC(v) {
				return v
			}
		}
	}
	return ""
}

// releaseNoCard is Stop managing when the box keeps no card: the records or the intent may be lost, so the stanzas go back by their
// marker too, and the host's udev rule goes.
func (o *Ops) releaseNoCard(ctx context.Context, own *netOwn) error {
	return errors.Join(o.putBackIfupdown(ctx, own), o.removeUdev(ctx))
}
