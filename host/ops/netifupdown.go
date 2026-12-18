package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/knt048/vedette/host/api"
)

// The take-over of a card ifupdown lists (spec 10.2): the one place the host edits a file it did not write. A card whose only
// listings are its own plain stanzas (netscan.go says so: ifupListing.Plain) is made silent by commenting those stanzas out with a
// marker, giving the card the udev rule (netudev.go) and stopping what ifupdown had started on it. Stop managing, a failed
// change and the start after a crash put the stanzas back byte for byte and run ifup.
//
// Order: (0) preflight every file before anything runs; (1) write-ahead item in net-own.json (taken[], state pending); (2) ifdown
// <card>, bounded; (3) rewrite each file with the original mode and owner; (4) udev rule; (5) verify the card (UP, no address,
// IPv6 off); (6) the settle guard of every SPAN change; (7) the item becomes done. Any failure after (1) restores the files and
// runs ifup on the card, so the card is never left down and no pending item is left.

const (
	ifupdownTool    = "ifupdown"
	takenPending    = "pending"
	takenDone       = "done"
	ifupdownTimeout = 15 * time.Second // one ifdown: a dhclient release can hang
	// ifupTimeout bounds one ifup. An inet dhcp stanza runs dhclient in the foreground until it has a lease or gives up (60 s by
	// default), which is the normal case on a mirror port where no DHCP server answers; killed before that, dhclient is gone while
	// ifupdown records the card as configured, and only a reboot brings DHCP back. So ifup is let finish, whatever the caller's own
	// deadline, up to this bound.
	ifupTimeout   = 90 * time.Second
	maxTakenItems = 8
	ifupdownRoot  = "/etc/network/"
)

// takenItem is one file the host edited (net-own.json "taken"). File is absolute under /etc/network; ShaBefore and ShaAfter are the
// hashes of the bytes before and after the edit; Mode, UID and GID are the file's, kept by every rewrite.
type takenItem struct {
	ID        string `json:"id"`
	Tool      string `json:"tool"`
	File      string `json:"file"`
	Card      string `json:"card"`
	MAC       string `json:"mac"`
	ShaBefore string `json:"sha_before"`
	ShaAfter  string `json:"sha_after"`
	Mode      uint32 `json:"mode"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	State     string `json:"state"`
}

func (t takenItem) valid() bool {
	return t.Tool == ifupdownTool && t.ID != "" && validIfaceName(t.Card) && validMAC(t.MAC) &&
		strings.HasPrefix(t.File, ifupdownRoot) && path.Clean(t.File) == t.File && len(t.File) < 256 && !strings.ContainsAny(t.File, "\x00\n\r") &&
		(t.State == takenPending || t.State == takenDone)
}

// ifupItems are the take-over items of this host in net-own.json, in order; an item of another tool, or one this host cannot read,
// is left alone (and kept by every rewrite).
func (n *netOwn) ifupItems() []takenItem {
	var out []takenItem
	for _, raw := range n.Taken {
		var it takenItem
		if json.Unmarshal(raw, &it) == nil && it.valid() {
			out = append(out, it)
		}
	}
	return out
}

// putItem adds it, or replaces the item with its ID.
func (n *netOwn) putItem(it takenItem) {
	raw, err := json.Marshal(it)
	if err != nil {
		return
	}
	for i, r := range n.Taken {
		var cur takenItem
		if json.Unmarshal(r, &cur) == nil && cur.ID == it.ID {
			n.Taken[i] = raw
			return
		}
	}
	n.Taken = append(n.Taken, raw)
}

// dropItems removes the take-over items with these IDs.
func (n *netOwn) dropItems(ids ...string) {
	n.Taken = slices.DeleteFunc(n.Taken, func(r json.RawMessage) bool {
		var cur takenItem
		return json.Unmarshal(r, &cur) == nil && slices.Contains(ids, cur.ID)
	})
}

// ifupTakeText comments out the card's stanzas in one file: the auto/allow line naming only the card, each iface line of the card
// and every option line after it, up to the next stanza word (comments and blank lines stay). n is the number of lines; ok is false
// when the file holds something the scan would not have called a plain stanza of the card (it changed since).
func ifupTakeText(b []byte, card string) (out []byte, n int, ok bool) {
	lines, ok := ifupLines(string(b))
	if !ok {
		return nil, 0, false
	}
	phys := strings.Split(string(b), "\n")
	inOwn := false
	for _, l := range lines {
		if l.Comment {
			continue
		}
		role, next, _ := ifupStep(l.Spaced, card, inOwn)
		switch {
		case role == ifupNamesCard, role == ifupOwnOption && l.continued():
			return nil, 0, false
		case role == ifupOwnAuto, role == ifupOwnIface, role == ifupOwnOption:
			for k := l.Start; k <= l.End; k++ {
				phys[k] = ifupTakenPrefix + phys[k]
			}
			n++
		}
		inOwn = next
	}
	return []byte(strings.Join(phys, "\n")), n, true
}

// ifupRestoreText strips the marker from every line that has it; n is how many.
func ifupRestoreText(b []byte) (out []byte, n int) {
	phys := strings.Split(string(b), "\n")
	for i, l := range phys {
		if rest, ok := strings.CutPrefix(l, ifupTakenPrefix); ok {
			phys[i] = rest
			n++
		}
	}
	return []byte(strings.Join(phys, "\n")), n
}

// ifupFileRoot opens the directory of a take-over file as a checked root (netDir: a plain directory owned by the host's owner and
// closed to group and others) and returns the file's name in it.
func (o *Ops) ifupFileRoot(file string) (*os.Root, string, error) {
	if !strings.HasPrefix(file, ifupdownRoot) || path.Clean(file) != file {
		return nil, "", errors.New("ops: not a file of /etc/network")
	}
	r, err := o.netDir(path.Dir(strings.TrimPrefix(file, "/")), false)
	if err != nil {
		return nil, "", err
	}
	return r, path.Base(file), nil
}

// fileOwner is the mode, user and group of name in r (not following a link).
func fileOwner(r *os.Root, name string) (mode os.FileMode, uid, gid int, err error) {
	st, err := r.Lstat(name)
	if err != nil {
		return 0, 0, 0, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, errors.New("ops: no owner for " + name)
	}
	return st.Mode().Perm(), int(sys.Uid), int(sys.Gid), nil
}

// probeWritable makes and removes a temp file in r: the rewrite would be able to make its own.
func probeWritable(r *os.Root) error {
	id, err := randomHex(8)
	if err != nil {
		return err
	}
	tmp := ".tmp-" + id
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	return r.Remove(tmp)
}

// ifupPlan is what step 0 found for one file: the item to record and the text before and after.
type ifupPlan struct {
	Item   takenItem
	Before []byte
	After  []byte
}

// fault is the test hook of the steps: it fails the named step when a test says so. Production leaves it nil.
func (o *Ops) fault(step string) error {
	if o.ifupFault != nil {
		return o.ifupFault(step)
	}
	return nil
}

// takePrepare is step 0: every file read, hashed against the scan, parsed, checked for owner and mode, and proven writable in its
// directory, before anything runs. Any failure is an error and nothing has changed.
func (o *Ops) takePrepare(card, mac string, edits []ifupEdit) ([]ifupPlan, error) {
	if len(edits) == 0 || len(edits) > maxTakenItems {
		return nil, errors.New("ops: no stanza to take over, or too many files")
	}
	var plans []ifupPlan
	for _, e := range edits {
		file := ifupdownRoot + e.File
		r, name, err := o.ifupFileRoot(file)
		if err != nil {
			return nil, err
		}
		plan, err := func() (ifupPlan, error) {
			defer func() { _ = r.Close() }()
			before, st := readNoFollow(r, name, maxIfupFile)
			if st != fileOK {
				return ifupPlan{}, fmt.Errorf("ops: %s is not a plain readable file", file)
			}
			if shaHex(before) != e.SHA {
				return ifupPlan{}, fmt.Errorf("ops: %s changed since it was scanned", file)
			}
			after, n, ok := ifupTakeText(before, card)
			if !ok || n == 0 {
				return ifupPlan{}, fmt.Errorf("ops: %s does not hold a plain stanza of the card", file)
			}
			mode, uid, gid, err := fileOwner(r, name)
			if err != nil {
				return ifupPlan{}, err
			}
			if err := probeWritable(r); err != nil {
				return ifupPlan{}, fmt.Errorf("ops: %s cannot be rewritten: %w", file, err)
			}
			id, err := randomHex(8)
			if err != nil {
				return ifupPlan{}, err
			}
			return ifupPlan{Before: before, After: after, Item: takenItem{
				ID: id, Tool: ifupdownTool, File: file, Card: card, MAC: mac, ShaBefore: shaHex(before), ShaAfter: shaHex(after),
				Mode: uint32(mode), UID: uid, GID: gid, State: takenPending,
			}}, nil
		}()
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

// persistOwn stores own in net-own.json.
func (o *Ops) persistOwn(own *netOwn) error { return o.writeNetOwn(*own) }

// writeAhead is step 1: the items, pending, are in net-own.json before anything is changed. Items an earlier take-over left for the
// same files (their stanzas were put back by hand) are replaced.
func (o *Ops) writeAhead(own *netOwn, plans []ifupPlan) error {
	saved := slices.Clone(own.Taken)
	for _, old := range own.ifupItems() {
		if slices.ContainsFunc(plans, func(p ifupPlan) bool { return p.Item.File == old.File && p.Item.Card == old.Card }) {
			own.dropItems(old.ID)
		}
	}
	for _, p := range plans {
		own.putItem(p.Item)
	}
	if err := o.persistOwn(own); err != nil {
		own.Taken = saved
		return err
	}
	return nil
}

// ifdownCard is step 2: ifdown <card>, 15 s at most. A card ifupdown does not hold as configured is fine (the text, not the exit code
// alone, says so: other failures exit 1 too).
func (o *Ops) ifdownCard(ctx context.Context, card string) error {
	return o.ifupdownRun(ctx, binIfdown, card, "not configured")
}

// keepQuietKey marks a release for an update (the keep-network marker): the customer's stanza is put back in the file, but the card
// is not brought up by ifupdown, so it stays quiet under the host's udev rule until the reinstall takes the stanza again.
type keepQuietKey struct{}

// ifupCard puts the card back as ifupdown has it: IPv6 on again (the udev rule of the take-over switched it off, and the rule acts
// only when the card appears, so removing it does not undo that), then ifup <card>; a card already configured is fine.
func (o *Ops) ifupCard(ctx context.Context, card string) error {
	if ctx.Value(keepQuietKey{}) != nil {
		return nil // an update keeps the card quiet: the file is back, the card stays down until the reinstall takes it again
	}
	if err := o.enableIPv6(card); err != nil {
		o.log.WarnContext(ctx, "IPv6 could not be switched back on for the card", "card", card, "error", err.Error())
	}
	return o.ifupdownRun(ctx, binIfup, card, "already configured")
}

// enableIPv6 writes 0 (the kernel default) to the card's disable_ipv6, through a root on its /proc/sys directory so no link is
// followed. A card that is gone is fine.
func (o *Ops) enableIPv6(card string) error {
	if !validIfaceName(card) {
		return errNoHWAddress
	}
	r, err := os.OpenRoot(o.path("proc/sys/net/ipv6/conf/" + card))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	f, err := r.OpenFile("disable_ipv6", os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString("0")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (o *Ops) ifupdownRun(ctx context.Context, bin, card, fine string) error {
	if !validIfaceName(card) {
		return errNoHWAddress
	}
	parent, bound := ctx, ifupdownTimeout
	if bin == binIfup {
		parent, bound = context.WithoutCancel(ctx), ifupTimeout
	}
	rctx, cancel := context.WithTimeout(parent, bound)
	defer cancel()
	res, code, err := o.exec(rctx, bin, card)
	if err != nil {
		return fmt.Errorf("ops: %s: %w", bin, err)
	}
	if code == 0 || bytes.Contains(bytes.ToLower(append(slices.Clone(res.Stderr), res.Stdout...)), []byte(fine)) {
		return nil
	}
	return fmt.Errorf("ops: %s exited %d", bin, code)
}

// rewriteTaken is step 3: the new text at the file's own mode, user and group, atomically.
func (o *Ops) rewriteTaken(p ifupPlan) error {
	r, name, err := o.ifupFileRoot(p.Item.File)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	cur, st := readNoFollow(r, name, maxIfupFile)
	if st != fileOK || !bytes.Equal(cur, p.Before) {
		return fmt.Errorf("ops: %s changed while it was prepared", p.Item.File)
	}
	return o.writeIfupFile(p.Item.File, p.After, os.FileMode(p.Item.Mode), p.Item.UID, p.Item.GID)
}

// writeIfupFile is writeAtomicAs for a file of /etc/network: the temp file is made in /etc/network itself, not in the file's own
// directory, so a write cut short never leaves a copy of an include file where "source dir/*" reads it (that glob reads dotted
// names too). The caller has checked the file's own directory (ifupFileRoot).
func (o *Ops) writeIfupFile(file string, data []byte, mode os.FileMode, uid, gid int) error {
	id, err := randomHex(8)
	if err != nil {
		return err
	}
	top, err := o.netDir(path.Clean(ifupdownRoot)[1:], false)
	if err != nil {
		return err
	}
	defer func() { _ = top.Close() }()
	return writeAtomicVia(top, ".tmp-"+id, strings.TrimPrefix(file, ifupdownRoot), data, mode, uid, gid)
}

// ifupHostTemp is the name of a temp file the host's atomic writer makes (".tmp-" and 16 hex digits).
var ifupHostTemp = regexp.MustCompile(`^\.tmp-[0-9a-f]{16}$`)

// sweepIfupTemps removes the host's own leftover temp files (a plain 0600 file of that exact name pattern) in /etc/network and in
// each directory directly under it: a write cut short leaves one, and ifupdown must never read a copy of an interfaces file.
func (o *Ops) sweepIfupTemps() {
	top, err := o.netDir(path.Clean(ifupdownRoot)[1:], false)
	if err != nil {
		return
	}
	defer func() { _ = top.Close() }()
	dirs := []string{"."}
	if d, err := top.Open("."); err == nil {
		ents, _ := d.ReadDir(maxIfupFiles * 8)
		_ = d.Close()
		for _, e := range ents {
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				dirs = append(dirs, e.Name())
			}
		}
	}
	for _, dir := range dirs {
		d, err := top.Open(dir)
		if err != nil {
			continue
		}
		ents, _ := d.ReadDir(maxIfupFiles * 8)
		_ = d.Close()
		for _, e := range ents {
			if !ifupHostTemp.MatchString(e.Name()) {
				continue
			}
			name := ifupRel(dir, e.Name())
			if st, err := top.Lstat(name); err == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0o600 {
				_ = top.Remove(name)
			}
		}
	}
}

// takeOver is the whole change for one card, under the SPAN guard (the caller holds spanMu and checked every rule of INV-8b). own
// is the caller's copy of net-own.json: every step that changes it also stores it.
func (o *Ops) takeOver(ctx context.Context, card, mac string, edits []ifupEdit, own *netOwn) *spanFailure {
	var plans []ifupPlan
	f := o.guardedSpanWrite(ctx, spanWrite{
		Ref:  o.netFacts().mgmtReference(card),
		Tool: "ifupdown",
		Put: func() error {
			if err := o.fault("preflight"); err != nil {
				return err
			}
			p, err := o.takePrepare(card, mac, edits)
			if err != nil {
				return err
			}
			if err := o.fault("writeahead"); err != nil {
				return err
			}
			if err := o.writeAhead(own, p); err != nil {
				return err
			}
			plans = p
			return nil
		},
		Apply: func(ctx context.Context) error {
			if err := o.fault("ifdown"); err != nil {
				return err
			}
			if err := o.ifdownCard(ctx, card); err != nil {
				return err
			}
			for _, p := range plans {
				if err := o.fault("rewrite"); err != nil {
					return err
				}
				if err := o.rewriteTaken(p); err != nil {
					return err
				}
			}
			if err := o.fault("udev"); err != nil {
				return err
			}
			return o.applyUdev(ctx, []string{mac})
		},
		Verify: func(ctx context.Context) error {
			if err := o.fault("verify"); err != nil {
				return err
			}
			return o.waitEffect(ctx, card)
		},
		Undo: func(ctx context.Context) error { return o.untake(ctx, own, plans, card) },
	})
	if f != nil {
		return f
	}
	if err := o.markDone(own, plans); err != nil {
		o.log.ErrorContext(ctx, "could not record the take-over of the SPAN card", "error", err.Error())
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), netStepTimeout)
		defer cancel()
		undone := o.untake(uctx, own, plans, card) == nil
		return &spanFailure{Why: "the box could not record what it changed.", Undone: undone}
	}
	o.note(api.CmdNetSpan, "ifupdown_taken", map[string]any{"card": card, "files": len(plans)})
	return nil
}

// markDone is step 7.
func (o *Ops) markDone(own *netOwn, plans []ifupPlan) error {
	if err := o.fault("done"); err != nil {
		return err
	}
	saved := slices.Clone(own.Taken)
	for _, p := range plans {
		it := p.Item
		it.State = takenDone
		own.putItem(it)
	}
	if err := o.persistOwn(own); err != nil {
		own.Taken = saved
		return err
	}
	return nil
}

// untake is the undo of takeOver: the files back, the rule gone, ifup on the card. It reports a failure to put anything back.
func (o *Ops) untake(ctx context.Context, own *netOwn, plans []ifupPlan, card string) error {
	var errs []error
	for _, p := range plans {
		if err := o.restoreItem(own, p.Item); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := o.removeUdev(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := o.ifupCard(ctx, card); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// restoreItem puts one file back: the marker is stripped from every line that has it, in the recorded file even when its hash
// changed (the audit note says so); a file that is gone is skipped (noted). The item is dropped from net-own.json once the file is
// right. The file keeps its present mode and owner.
func (o *Ops) restoreItem(own *netOwn, it takenItem) error {
	r, name, err := o.ifupFileRoot(it.File)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return o.dropItem(own, it, "ifupdown_restore_skipped", "file_gone")
	case err != nil:
		return err
	}
	defer func() { _ = r.Close() }()
	cur, st := readNoFollow(r, name, maxIfupFile)
	switch st {
	case fileAbsent:
		return o.dropItem(own, it, "ifupdown_restore_skipped", "file_gone")
	case fileBroken:
		return fmt.Errorf("ops: %s is not a plain readable file", it.File)
	}
	n, err := o.stripFile(r, name, it.File, cur)
	if err != nil {
		return err
	}
	if shaHex(cur) != it.ShaAfter && it.State == takenDone {
		o.note(api.CmdNetSpan, "ifupdown_restore_file_changed", map[string]any{"card": it.Card, "lines": n})
	}
	return o.dropItem(own, it, "ifupdown_restored", "")
}

// stripFile writes cur back without the marker (when it has any) at the file's present mode and owner; n is how many lines.
func (o *Ops) stripFile(r *os.Root, name, file string, cur []byte) (n int, err error) {
	out, n := ifupRestoreText(cur)
	if n == 0 {
		return 0, nil
	}
	mode, uid, gid, err := fileOwner(r, name)
	if err != nil {
		return 0, err
	}
	return n, o.writeIfupFile(file, out, mode, uid, gid)
}

func (o *Ops) dropItem(own *netOwn, it takenItem, code, why string) error {
	saved := slices.Clone(own.Taken)
	own.dropItems(it.ID)
	if err := o.persistOwn(own); err != nil {
		own.Taken = saved
		return err
	}
	d := map[string]any{"card": it.Card}
	if why != "" {
		d["why"] = why
	}
	o.note(api.CmdNetSpan, code, d)
	return nil
}

// restoreTaken puts back every take-over item for which pick is true, then runs ifup on each of their cards (best effort: a card
// that does not come up is logged, the file is right). It returns the errors of the files, which stay recorded.
func (o *Ops) restoreTaken(ctx context.Context, own *netOwn, pick func(takenItem) bool) error {
	var errs []error
	var cards []string
	for _, it := range own.ifupItems() {
		if !pick(it) {
			continue
		}
		if err := o.restoreItem(own, it); err != nil {
			errs = append(errs, err)
			continue
		}
		if !slices.Contains(cards, it.Card) {
			cards = append(cards, it.Card)
		}
	}
	for _, c := range cards {
		if err := o.ifupCard(ctx, c); err != nil {
			o.log.WarnContext(ctx, "ifup did not bring the card back after its settings were put back", "card", c, "error", err.Error())
		}
	}
	return errors.Join(errs...)
}

// recoverTaken runs at host start, before the SPAN upkeep: a take-over the host died in the middle of (an item still pending) is put
// back, the card gets ifup, and the udev rule of that change goes. The upkeep then takes over again when the rules allow.
func (o *Ops) recoverTaken(ctx context.Context) {
	o.spanMu.Lock()
	defer o.spanMu.Unlock()
	o.sweepIfupTemps()
	own, st := o.readNetOwn()
	if st != intentOK {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, spanHealTimeout)
	defer cancel()
	var cards []string
	for _, it := range own.ifupItems() {
		if it.State == takenPending && !slices.Contains(cards, it.Card) {
			cards = append(cards, it.Card)
		}
	}
	if len(cards) == 0 {
		return
	}
	if err := o.restoreTaken(rctx, &own, func(it takenItem) bool { return it.State == takenPending }); err != nil {
		o.log.WarnContext(ctx, "a take-over the host was in the middle of could not be put back completely", "error", err.Error())
	}
	if !slices.ContainsFunc(own.ifupItems(), func(it takenItem) bool { return it.State == takenDone }) {
		if err := o.removeUdev(rctx); err != nil {
			o.log.WarnContext(ctx, "the udev rule of an unfinished take-over could not be removed", "error", err.Error())
		}
	}
	o.note(api.CmdNetSpan, "ifupdown_recovered", map[string]any{"cards": len(cards)})
}

// ifupMarkedFiles are the files of the scanned set (interfaces and what it includes inside /etc/network) with a line that starts
// with the host's marker, and the cards those lines name. The marker is the host's own, so a line-based strip is safe.
func (o *Ops) ifupMarkedFiles() (files, cards []string) {
	root, err := os.OpenRoot(o.path(ifupDir))
	if err != nil {
		return nil, nil
	}
	defer func() { _ = root.Close() }()
	s := &ifupScan{root: root, seen: map[string]bool{ifupMain: true}, queue: []string{ifupMain}}
	for len(s.queue) > 0 {
		name := s.queue[0]
		s.queue = s.queue[1:]
		b, st := readNoFollow(root, name, maxIfupFile)
		if st != fileOK {
			continue
		}
		hit := false
		for l := range strings.SplitSeq(string(b), "\n") {
			if rest, ok := strings.CutPrefix(l, ifupTakenPrefix); ok {
				hit = true
				if f := strings.Fields(rest); len(f) >= 2 && (f[0] == "auto" || f[0] == "iface" || strings.HasPrefix(f[0], "allow-")) &&
					validIfaceName(f[1]) && !slices.Contains(cards, f[1]) {
					cards = append(cards, f[1])
				}
			}
		}
		if hit {
			files = append(files, name)
		}
		lines, ok := ifupLines(string(b))
		if !ok {
			continue
		}
		for _, l := range lines {
			f := strings.Fields(l.Spaced)
			if l.Comment || len(f) == 0 {
				continue
			}
			switch f[0] {
			case "source":
				s.sources(name, "", f[1:])
			case "source-directory":
				s.sourceDirs(name, "", f[1:])
			}
		}
	}
	return files, cards
}

// restoreByMarker puts back every stanza the host commented out, found by its marker in the files, whatever net-own.json says (it may
// be wiped or unreadable), then runs ifup on the cards it found (best effort, as restoreTaken).
func (o *Ops) restoreByMarker(ctx context.Context) error {
	files, cards := o.ifupMarkedFiles()
	var errs []error
	for _, f := range files {
		file := ifupdownRoot + f
		r, name, err := o.ifupFileRoot(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cur, st := readNoFollow(r, name, maxIfupFile)
		switch st {
		case fileOK:
			var n int
			if n, err = o.stripFile(r, name, file, cur); err == nil {
				o.note(api.CmdNetSpan, "ifupdown_restored_by_marker", map[string]any{"lines": n})
			}
		case fileBroken:
			err = fmt.Errorf("ops: %s is not a plain readable file", file)
		}
		_ = r.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		for _, c := range cards {
			if err := o.ifupCard(ctx, c); err != nil {
				o.log.WarnContext(ctx, "ifup did not bring the card back after its settings were put back", "card", c, "error", err.Error())
			}
		}
	}
	return errors.Join(errs...)
}

// putBackIfupdown restores every recorded item and then whatever the marker still shows in the files.
func (o *Ops) putBackIfupdown(ctx context.Context, own *netOwn) error {
	err := o.restoreTaken(ctx, own, func(takenItem) bool { return true })
	return errors.Join(err, o.restoreByMarker(ctx))
}
