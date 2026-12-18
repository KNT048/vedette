package ops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The SPAN card no tool configures (spec 5.2): neither NetworkManager nor systemd-networkd nor a listed ifupdown stanza claims
// it, so nothing brings it up. One udev rule per card (max 4), matched by the card's current address, sets disable_ipv6 and
// brings the link up when the card appears; the host also applies it to the live card by udevadm.

const (
	udevDir       = "etc/udev/rules.d"
	udevName      = "60-vedette-span.rules"
	udevHeader    = "# Written by vedette-host. Do not edit: the host rewrites this file."
	maxUdevCards  = 4
	maxUdevFile   = 8 << 10
	argUdevAttr   = "--attr-match=address="
	udevLinkUpCmd = "/usr/sbin/ip link set dev %k up"
)

var (
	argsUdevReload      = []string{"control", "--reload"}
	argsUdevTriggerHead = []string{"trigger", "--action=add", "--subsystem-match=net"}

	// errRuleIneffective: the rule is written and applied but the card does not show the effect (its address changed, or
	// something else brings it down or gives it an address).
	errRuleIneffective = errors.New("ops: the udev rule did not take effect on the card")
)

// renderUdevRules is the whole file for the cards with these current addresses (each a validMAC, sorted, no repeat).
func renderUdevRules(macs []string) []byte {
	var b strings.Builder
	b.WriteString(udevHeader + "\n")
	for _, m := range macs {
		b.WriteString(`SUBSYSTEM=="net", ACTION=="add", DRIVERS=="?*", ATTR{type}=="1", ATTR{address}=="` + m +
			`", SYSCTL{net.ipv6.conf.%k.disable_ipv6}="1", RUN+="` + udevLinkUpCmd + `"` + "\n")
	}
	return []byte(b.String())
}

// applyUdev writes the rule file for the cards with these current addresses (at most four), reloads udev and applies the rule
// to each live card. The same rules already there are left alone and not reloaded. An empty list removes the file.
func (o *Ops) applyUdev(ctx context.Context, macs []string) error {
	macs = slices.Compact(slices.Sorted(slices.Values(macs)))
	if len(macs) == 0 {
		return o.removeUdev(ctx)
	}
	if len(macs) > maxUdevCards {
		return fmt.Errorf("ops: more than %d cards for the udev rule", maxUdevCards)
	}
	for _, m := range macs {
		if !validMAC(m) {
			return errNoHWAddress
		}
	}
	want := renderUdevRules(macs)
	if cur, st := o.readNoFollowIn(udevDir, udevName, maxUdevFile); st == fileOK && bytes.Equal(cur, want) {
		return nil
	} else if st == fileBroken {
		return errors.New("ops: the udev rule file is not a plain file")
	}
	if err := o.writeIn(udevDir, udevName, want, 0o644); err != nil {
		return err
	}
	if err := o.udevRun(ctx, argsUdevReload...); err != nil {
		return err
	}
	for _, m := range macs {
		if err := o.udevRun(ctx, append(slices.Clone(argsUdevTriggerHead), argUdevAttr+m)...); err != nil {
			return err
		}
	}
	return nil
}

// udevRun runs one udevadm command line; a non-zero exit is an error.
func (o *Ops) udevRun(ctx context.Context, args ...string) error {
	_, code, err := o.exec(ctx, binUdevadm, args...)
	if err != nil {
		return fmt.Errorf("ops: udevadm %s: %w", args[0], err)
	}
	if code != 0 {
		return fmt.Errorf("ops: udevadm %s exited %d", args[0], code)
	}
	return nil
}

// checkUdevEffect is nil when the rule shows on the card now: the link is UP, IPv6 is off on it and it holds no address at all.
// The rule matches the card's CURRENT address, so a card that changed it fails here with errRuleIneffective (rule_ineffective).
func (o *Ops) checkUdevEffect(card string) error {
	if q := o.cardEffectOf(card, true); !q.Up || !q.IPv6Off || q.Addrs != 0 {
		return errRuleIneffective
	}
	return nil
}

// removeUdev removes the rule file when it is the host's (it starts with the header) and reloads udev. The live state of the card
// stays; the next boot reverts it. A file a person put at that name is left alone.
func (o *Ops) removeUdev(ctx context.Context) error {
	cur, st := o.readNoFollowIn(udevDir, udevName, maxUdevFile)
	if st != fileOK || !bytes.HasPrefix(cur, []byte(udevHeader)) {
		return nil
	}
	if err := o.removeIn(udevDir, udevName); err != nil {
		return err
	}
	return o.udevRun(ctx, argsUdevReload...)
}
