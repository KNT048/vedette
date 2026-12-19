package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/knt048/vedette/host/api"
)

// The files of the person's that a management change wrote (management state "tool"), and how the uninstall gives them back.
//
// Each file is one item in net-own.json taken (tool "mgmt"): its path, the hash of its bytes before the host's first change and
// after its last one, its mode and owner. The bytes before are kept in <state>/net/given/<sha> (0600) from before the first write.
// The uninstall (vedette-host -release-network, without the keep-network marker) writes every file whose bytes are still the host's
// last write back as it was (or removes one the change created), and leaves a file someone changed since as it is. An ifupdown file
// is compared and written without the SPAN take-over's marker (givenBack), so a SPAN stanza commented before or after the change, and
// put back before the uninstall (an installer update, then a full uninstall), does not hide the host's write. A person's edit between
// two changes of the host becomes the copy's base (rebase): the give-back keeps it. Nothing is applied and NetworkManager is not told
// (it does not watch its files): the box takes its own settings at its next restart, the running connection is not touched. The items
// also keep the record of the box's network files (NET-19) from calling the host's own change a person's.
//
// <state>/net/given/index is the same list for install.sh, which gives the files back by shell when the package is already gone:
// one line per item, "<sha after without the marker|-> <sha before|-> <mode, octal> <path>".

// givenItem is one file a management change wrote.
type givenItem struct {
	ID        string `json:"id"`
	Tool      string `json:"tool"` // givenTool
	Kind      string `json:"kind"` // toolIfupdown or toolNM: which tool's file it is
	File      string `json:"file"`
	Card      string `json:"card"`
	ShaBefore string `json:"sha_before"` // "" when the change created the file
	ShaAfter  string `json:"sha_after"`  // "" when the change removed it
	// AfterBare is the hash of the host's last write without the SPAN take-over's marker (ifupdown; the same as ShaAfter otherwise).
	AfterBare string `json:"after_bare,omitempty"`
	Prev      string `json:"prev,omitempty"`
	Mode      uint32 `json:"mode"`
	UID       int    `json:"uid"`
	GID       int    `json:"gid"`
	State     string `json:"state"`
	Run       string `json:"run"`
}

// givenRoots are the folders whose files a management change may write; nmKeepFile is the one other file it writes.
var givenRoots = []string{ifupdownRoot, "/" + nmEtcProfiles + "/", "/" + netplanEtcDir + "/"}

func validGivenFile(f string) bool {
	return f == nmKeepFile || (len(f) < 256 && path.Clean(f) == f && !strings.ContainsFunc(f, func(r rune) bool { return r < 0x20 || r == 0x7f }) &&
		slices.ContainsFunc(givenRoots, func(r string) bool { return strings.HasPrefix(f, r) && len(f) > len(r) }))
}

const (
	nmConfDir    = "etc/NetworkManager/conf.d"
	nmKeepName   = "90-vedette-mgmt.conf"
	nmKeepFile   = "/" + nmConfDir + "/" + nmKeepName
	maxNMKeepLen = 4 << 10
)

// nmKeepText is the host's NetworkManager setting for the management card it changed: at NetworkManager's start the card is set up
// from its profile, never kept as something before it left it (keep-configuration=no), for that card only (match-device by name).
// Ubuntu 26.04 Server's initrd (dracut-network) leases an address on every card before the root is mounted; NetworkManager then
// takes that lease as the card's configuration and leaves the confirmed static profile inactive.
func nmKeepText(card string) []byte {
	return []byte("# Written by vedette-host. Removed when Vedette is uninstalled.\n" +
		"# The management card is set up from its NetworkManager profile at every start, not kept as the start-up (initrd) left it.\n" +
		"[device-vedette-mgmt]\nmatch-device=interface-name:" + card + "\nkeep-configuration=no\n")
}

// keepNMProfileAtStart writes nmKeepFile for the card after a NetworkManager confirm that holds (nothing is reloaded: the setting acts
// at NetworkManager's next start), recorded as an item of the run for the give-back: a file the host created goes at the uninstall,
// one that was there gets its bytes back. A failed confirm never gets here. A failure is logged: the profile holds the change.
// The caller holds spanMu.
func (o *Ops) keepNMProfileAtStart(ctx context.Context, run, card string) {
	if err := o.writeNMKeep(run, card); err != nil {
		o.log.ErrorContext(ctx, "confirm: the NetworkManager setting for the management card could not be written", "error", err.Error())
	}
}

func (o *Ops) writeNMKeep(run, card string) error {
	if !validIfaceName(card) {
		return errors.New("ops: not a card name")
	}
	want := nmKeepText(card)
	r, err := o.netDir(nmConfDir, true)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	cur, fst := readNoFollow(r, nmKeepName, maxNMKeepLen)
	if fst == fileBroken {
		return errors.New("ops: " + nmKeepFile + " is not a plain file")
	}
	if fst == fileOK && bytes.Equal(cur, want) {
		return nil
	}
	own, st := o.readNetOwn()
	if st != intentOK {
		return errors.New("ops: net-own.json cannot be read")
	}
	it, had := own.givenFor(nmKeepFile)
	if !had {
		if len(own.givenItems()) >= maxGivenItems {
			return errors.New("ops: too many files recorded")
		}
		id, err := randomHex(8)
		if err != nil {
			return err
		}
		it = givenItem{ID: id, Tool: givenTool, Kind: toolNM, File: nmKeepFile, Card: card, Mode: 0o644, UID: -1, GID: -1} // owner as made
		if fst == fileOK {
			sha, err := o.keepCopy(cur)
			if err != nil {
				return err
			}
			mode, uid, gid, err := fileOwner(r, nmKeepName)
			if err != nil {
				return err
			}
			it.ShaBefore, it.Mode, it.UID, it.GID = sha, uint32(mode), uid, gid
		}
	}
	// Prev is the host's last write when the item was there (the card changed): a write that never lands leaves the item as it was,
	// so the uninstall still removes or restores the file the host wrote before. AfterBare is the hash itself (no marker in this
	// file), left empty so a settle back to Prev stays consistent.
	it.Prev = ""
	if had {
		it.Prev = it.ShaAfter
	}
	it.ShaAfter, it.AfterBare, it.State, it.Run = shaHex(want), "", takenPending, run
	own.putGiven(it)
	if err := o.storeGiven(&own); err != nil {
		return err
	}
	if err := o.fault("keep-write"); err != nil {
		return err
	}
	if err := writeAtomicAs(r, nmKeepName, want, fs.FileMode(it.Mode)&fs.ModePerm, it.UID, it.GID); err != nil {
		return err // the item stays pending: the start settles it by the file's bytes (settleGiven)
	}
	it.Prev = ""
	it.State = takenDone
	own.putGiven(it)
	return o.storeGiven(&own)
}

func (it givenItem) valid() bool {
	return it.Tool == givenTool && (it.Kind == toolIfupdown || it.Kind == toolNM) && it.ID != "" && validGivenFile(it.File) &&
		validIfaceName(it.Card) && (it.ShaBefore == "" || shaRE.MatchString(it.ShaBefore)) && (it.ShaAfter == "" || shaRE.MatchString(it.ShaAfter)) &&
		(it.Prev == "" || shaRE.MatchString(it.Prev)) && (it.AfterBare == "" || shaRE.MatchString(it.AfterBare)) && (it.State == takenPending || it.State == takenDone) && runIDRE.MatchString(it.Run)
}

func (n *netOwn) givenItems() []givenItem {
	var out []givenItem
	for _, raw := range n.Taken {
		var it givenItem
		if json.Unmarshal(raw, &it) == nil && it.valid() {
			out = append(out, it)
		}
	}
	return out
}

func (n *netOwn) putGiven(it givenItem) {
	raw, err := json.Marshal(it)
	if err != nil {
		return
	}
	for i, r := range n.Taken {
		var cur givenItem
		if json.Unmarshal(r, &cur) == nil && cur.Tool == givenTool && cur.ID == it.ID {
			n.Taken[i] = raw
			return
		}
	}
	n.Taken = append(n.Taken, raw)
}

func (n *netOwn) dropGiven(id string) {
	n.Taken = slices.DeleteFunc(n.Taken, func(r json.RawMessage) bool {
		var cur givenItem
		return json.Unmarshal(r, &cur) == nil && cur.Tool == givenTool && cur.ID == id
	})
}

// givenFor is the item of file, if there is one.
func (n *netOwn) givenFor(file string) (givenItem, bool) {
	for _, it := range n.givenItems() {
		if it.File == file {
			return it, true
		}
	}
	return givenItem{}, false
}

// storeGiven writes net-own.json and then the index install.sh reads. The caller holds spanMu.
func (o *Ops) storeGiven(own *netOwn) error {
	if err := o.writeNetOwn(*own); err != nil {
		return err
	}
	return o.writeGivenIndex(own.givenItems())
}

// writeGivenIndex is the shell's list of the items (done ones only: a pending item's file is not the host's yet).
func (o *Ops) writeGivenIndex(items []givenItem) error {
	dir, err := o.stateSubdir(givenDir)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	var b strings.Builder
	for _, it := range items {
		if it.State != takenDone {
			continue
		}
		fmt.Fprintf(&b, "%s %s %o %s\n", orDashSHA(it.afterBare()), orDashSHA(it.ShaBefore), it.Mode&0o7777, it.File)
	}
	return writeAtomicIn(r, givenIndex, []byte(b.String()), 0o600)
}

// afterBare is the hash the give-back compares an ifupdown file with (without the SPAN marker).
func (it givenItem) afterBare() string {
	if it.AfterBare != "" {
		return it.AfterBare
	}
	return it.ShaAfter
}

// bareAfter is AfterBare for the bytes a change writes.
func bareAfter(kind string, after []byte) string {
	if kind == toolIfupdown {
		return shaHex(givenBack(after))
	}
	return shaHex(after)
}

func orDashSHA(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// keepCopy stores b as <state>/net/given/<sha>.
func (o *Ops) keepCopy(b []byte) (string, error) {
	dir, err := o.stateSubdir(givenDir)
	if err != nil {
		return "", err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	sha := shaHex(b)
	if cur, st := readNoFollow(r, sha, maxGivenFile); st == fileOK && bytes.Equal(cur, b) {
		return sha, nil
	}
	return sha, writeAtomicIn(r, sha, b, 0o600)
}

// readCopy is the kept copy with that hash.
func (o *Ops) readCopy(sha string) ([]byte, bool) {
	r, err := os.OpenRoot(filepath.Join(o.pendingDir(), givenDir))
	if err != nil {
		return nil, false
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, sha, maxGivenFile)
	return b, st == fileOK && shaHex(b) == sha
}

// pruneCopies removes the copies no item names.
func (o *Ops) pruneCopies(items []givenItem) {
	keep := map[string]bool{}
	for _, it := range items {
		keep[it.ShaBefore] = true
	}
	if nb, ok := o.loadNMBefore(); ok { // a snapshot no confirm finished: its copies wait for a late write
		for _, f := range nb.Files {
			keep[f.SHA] = true
		}
	}
	r, err := os.OpenRoot(filepath.Join(o.pendingDir(), givenDir))
	if err != nil {
		return
	}
	defer func() { _ = r.Close() }()
	if ents, err := readDirIn(r); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() && shaRE.MatchString(e.Name()) && !keep[e.Name()] {
				_ = r.Remove(e.Name())
			}
		}
	}
}

// giveFile writes after over ifupdown's file (bytes before: before) for one confirm, write-ahead: the copy of the file's first bytes, a
// pending item, the file (same mode and owner), the item done. The caller holds spanMu. On an error nothing of the write stays.
func (o *Ops) giveFile(run, card, file string, before, after []byte) error {
	own, st := o.readNetOwn()
	if st != intentOK {
		return errors.New("ops: net-own.json cannot be read")
	}
	r, name, err := o.givenRoot(file)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	cur, fst := readNoFollow(r, name, maxGivenFile)
	if fst != fileOK || !bytes.Equal(cur, before) {
		return fmt.Errorf("ops: %s changed while the change was prepared", file)
	}
	mode, uid, gid, err := fileOwner(r, name)
	if err != nil {
		return err
	}
	if err := probeWritable(r); err != nil {
		return err
	}
	it, had := own.givenFor(file)
	saved := slices.Clone(own.Taken)
	if !had {
		if len(own.givenItems()) >= maxGivenItems {
			return errors.New("ops: too many files recorded")
		}
		id, err := randomHex(8)
		if err != nil {
			return err
		}
		sha, err := o.keepCopy(before)
		if err != nil {
			return err
		}
		it = givenItem{ID: id, Tool: givenTool, Kind: toolIfupdown, File: file, Card: card, ShaBefore: sha}
	} else if shaHex(before) != it.ShaAfter && shaHex(givenBack(before)) != it.afterBare() {
		// Someone changed the file since the host's last write: their bytes are the base the uninstall gives back, with the card's
		// stanza as it was before the host's first change.
		base := o.rebaseIfup(it, name, card, before)
		sha, err := o.keepCopy(base)
		if err != nil {
			return err
		}
		it.ShaBefore = sha
		o.note(api.CmdNetApply, "network_file_rebased", map[string]any{"file": file})
	}
	it.Prev, it.ShaAfter, it.AfterBare, it.State, it.Run = "", shaHex(after), bareAfter(toolIfupdown, after), takenPending, run
	if had {
		it.Prev = shaHex(before)
	}
	it.Mode, it.UID, it.GID = uint32(mode), uid, gid
	own.putGiven(it)
	if err := o.storeGiven(&own); err != nil {
		return err
	}
	undo := func(cause error) error {
		own.Taken = saved
		return errors.Join(cause, o.storeGiven(&own))
	}
	if err := o.fault("given-write"); err != nil {
		return undo(err)
	}
	if err := o.writeGivenFile(r, file, name, after, mode, uid, gid); err != nil {
		return undo(err)
	}
	it.State, it.Prev = takenDone, ""
	own.putGiven(it)
	if err := o.fault("given-done"); err != nil {
		return err // the file holds the change and the item stays pending: the start settles it (settleGiven)
	}
	return o.storeGiven(&own)
}

// rebaseIfup is the person's current bytes with the card's inet stanza as the host's first copy had it: what the uninstall gives
// back once someone edited the file between two changes of the host. When either cannot be read as a stanza of the card, the
// person's bytes as they are.
func (o *Ops) rebaseIfup(it givenItem, name, card string, cur []byte) []byte {
	orig, ok := o.readCopy(it.ShaBefore)
	if !ok {
		return cur
	}
	om, hasO, whyO := readIfupMgmtFile(name, givenBack(orig), card)
	cm, hasC, whyC := readIfupMgmtFile(name, cur, card)
	if !hasO || !hasC || whyO.Reason != "" || whyC.Reason != "" {
		return cur
	}
	phys := strings.Split(string(om.Raw), "\n")
	lines := slices.Clone(phys[om.iface.Start : om.iface.End+1])
	for _, l := range om.opts {
		lines = append(lines, phys[l.Start:l.End+1]...)
	}
	return cm.withInet(lines)
}

// givenRoot opens the folder of file as a checked root (netDir) and returns the name in it.
func (o *Ops) givenRoot(file string) (*os.Root, string, error) {
	if !validGivenFile(file) {
		return nil, "", errors.New("ops: not a file a management change writes")
	}
	if strings.HasPrefix(file, ifupdownRoot) {
		return o.ifupFileRoot(file)
	}
	r, err := o.netDir(strings.TrimPrefix(path.Dir(file), "/"), false)
	if err != nil {
		return nil, "", err
	}
	return r, path.Base(file), nil
}

// writeGivenFile writes data as file at its mode and owner: an ifupdown file through /etc/network's own temp file (writeIfupFile),
// any other in its folder under a dotted temp name, which neither NetworkManager nor netplan reads.
func (o *Ops) writeGivenFile(r *os.Root, file, name string, data []byte, mode os.FileMode, uid, gid int) error {
	if strings.HasPrefix(file, ifupdownRoot) {
		return o.writeIfupFile(file, data, mode, uid, gid)
	}
	return writeAtomicAs(r, name, data, mode, uid, gid)
}

// settleGiven ends the pending items pick chooses: done when the file holds the bytes they were to write, else back to what they
// were (dropped, or done with their earlier bytes). The caller holds spanMu.
func (o *Ops) settleGiven(pick func(givenItem) bool) {
	own, st := o.readNetOwn()
	if st != intentOK {
		return
	}
	changed := false
	for _, it := range own.givenItems() {
		if it.State != takenPending || !pick(it) {
			continue
		}
		changed = true
		if o.fileSHA(it.File) == it.ShaAfter {
			it.State, it.Prev = takenDone, ""
			own.putGiven(it)
			continue
		}
		if it.Prev == "" {
			own.dropGiven(it.ID)
			continue
		}
		it.State, it.ShaAfter, it.Prev = takenDone, it.Prev, ""
		own.putGiven(it)
	}
	if changed {
		if err := o.storeGiven(&own); err != nil {
			o.log.Error("the record of the files a network change wrote could not be updated", "error", err.Error())
		}
		o.pruneCopies(own.givenItems())
	}
}

// fileSHA is the hash of file's bytes now ("" when it is absent or not a plain readable file).
func (o *Ops) fileSHA(file string) string {
	r, name, err := o.givenRoot(file)
	if err != nil {
		return ""
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, name, maxGivenFile)
	if st != fileOK {
		return ""
	}
	return shaHex(b)
}

// --- NetworkManager: which files a profile change wrote ---------------------------------------------------------------------------

// snapFile is one file of NetworkManager's or netplan's folder as a snapshot saw it.
type snapFile struct {
	SHA  string `json:"sha"`
	Mode uint32 `json:"mode"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
}

// nmBefore is <state>/net/nm-before.json: the snapshot a profile change started from, kept until its files are recorded.
type nmBefore struct {
	Run   string              `json:"run"`
	Card  string              `json:"card"`
	Files map[string]snapFile `json:"files"`
}

// nmSnapshot hashes every profile NetworkManager or netplan may keep (the keyfiles of /etc/NetworkManager/system-connections and the
// netplan files of /etc/netplan, without the host's own); with keep it keeps a copy of each so a change can be given back. More than
// maxNMSnap files, a file over maxGivenFile or one that cannot be read is an error: the change then does not start.
func (o *Ops) nmSnapshot(keep bool) (map[string]snapFile, error) {
	out := map[string]snapFile{}
	for _, rel := range []string{nmEtcProfiles, netplanEtcDir} {
		r, err := o.netDir(rel, false)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		err = func() error {
			defer func() { _ = r.Close() }()
			ents, err := readDirIn(r)
			if err != nil {
				return err
			}
			for _, e := range ents {
				n := e.Name()
				if strings.HasPrefix(n, ".") || n == nmFile || n == netplanName || (rel == netplanEtcDir && !strings.HasSuffix(n, ".yaml")) {
					continue
				}
				if len(out) >= maxNMSnap {
					return errors.New("ops: too many profiles")
				}
				b, st := readNoFollow(r, n, maxGivenFile)
				if st != fileOK {
					return fmt.Errorf("ops: /%s/%s is not a plain readable file", rel, n)
				}
				if (rel == netplanEtcDir && o.isMovedSpanProfile(n, b)) || (rel == nmEtcProfiles && o.isVedetteNMProfile(b)) {
					continue
				}
				mode, uid, gid, err := fileOwner(r, n)
				if err != nil {
					return err
				}
				if keep {
					if _, err := o.keepCopy(b); err != nil {
						return err
					}
				}
				out["/"+rel+"/"+n] = snapFile{SHA: shaHex(b), Mode: uint32(mode), UID: uid, GID: gid}
			}
			return nil
		}()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (o *Ops) saveNMBefore(run, card string, files map[string]snapFile) error {
	b, err := json.Marshal(nmBefore{Run: run, Card: card, Files: files})
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicIn(r, nmBeforeName, b, 0o600)
}

func (o *Ops) loadNMBefore() (nmBefore, bool) {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return nmBefore{}, false
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, nmBeforeName, 1<<20)
	if st != fileOK {
		return nmBefore{}, false
	}
	var nb nmBefore
	if json.Unmarshal(b, &nb) != nil || !runIDRE.MatchString(nb.Run) || !validIfaceName(nb.Card) {
		return nmBefore{}, false
	}
	return nb, true
}

func (o *Ops) dropNMBefore() error {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := r.Remove(nmBeforeName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// recordNMChange compares the files now with before and records an item for every file the change created, edited or removed (an
// item already there keeps its first bytes, unless someone changed the file since the host's last write: then the bytes before this
// change are the base the uninstall gives back). The caller holds spanMu.
func (o *Ops) recordNMChange(run, card string, before map[string]snapFile) error {
	after, err := o.nmSnapshot(false)
	if err != nil {
		return err
	}
	own, st := o.readNetOwn()
	if st != intentOK {
		return errors.New("ops: net-own.json cannot be read")
	}
	names := make([]string, 0, len(before)+len(after))
	for f := range before {
		names = append(names, f)
	}
	for f := range after {
		if _, ok := before[f]; !ok {
			names = append(names, f)
		}
	}
	slices.Sort(names)
	for _, f := range names {
		b, a := before[f], after[f]
		if b.SHA == a.SHA {
			continue
		}
		it, had := own.givenFor(f)
		switch {
		case !had:
			if len(own.givenItems()) >= maxGivenItems {
				return errors.New("ops: too many files recorded")
			}
			id, err := randomHex(8)
			if err != nil {
				return err
			}
			it = givenItem{ID: id, Tool: givenTool, Kind: toolNM, File: f, Card: card, ShaBefore: b.SHA, Mode: b.Mode, UID: b.UID, GID: b.GID}
			if b.SHA == "" {
				it.Mode, it.UID, it.GID = a.Mode, a.UID, a.GID
			}
		case b.SHA != it.ShaAfter:
			// someone changed the profile since the host's last write: the give-back keeps their version
			it.ShaBefore, it.Mode, it.UID, it.GID = b.SHA, b.Mode, b.UID, b.GID
			o.note(api.CmdNetApply, "network_file_rebased", map[string]any{"file": f})
		}
		it.ShaAfter, it.AfterBare, it.State, it.Run, it.Prev = a.SHA, a.SHA, takenDone, run, ""
		if !validGivenFile(f) {
			continue
		}
		own.putGiven(it)
	}
	if err := o.storeGiven(&own); err != nil {
		return err
	}
	o.pruneCopies(own.givenItems())
	return o.dropNMBefore()
}

// --- the uninstall gives the files back -----------------------------------------------------------------------------------------

// giveBackMgmt puts back every file a management change wrote whose bytes are still the host's last write (removing one the change
// created) and drops each item. Nothing is applied and NetworkManager is not told: it does not watch its files (no
// monitor-connection-files), so the running connection stays as it is, even when its profile's file goes, and the box takes its own
// settings at its next restart. A file changed since is left as it is (audited). The caller holds spanMu.
func (o *Ops) giveBackMgmt(_ context.Context) error {
	o.recordLateNMWrite() // a write a cut-off nmcli asked for that landed after its confirm gave up: given back too
	own, st := o.readNetOwn()
	if st != intentOK {
		return nil
	}
	items := own.givenItems()
	if len(items) == 0 {
		return nil
	}
	var errs []error
	for _, it := range items {
		if it.State != takenDone && o.fileSHA(it.File) != it.ShaAfter {
			own.dropGiven(it.ID) // its write never reached the file
			continue
		}
		err := o.giveBackOne(it)
		switch {
		case errors.Is(err, errChangedSince):
			o.note(api.CmdNetApply, "network_file_not_given_back", map[string]any{"file": it.File, "why": "changed_since"})
		case err != nil:
			errs = append(errs, err)
			continue
		}
		own.dropGiven(it.ID)
	}
	if err := o.storeGiven(&own); err != nil {
		errs = append(errs, err)
	}
	o.pruneCopies(own.givenItems())
	return errors.Join(errs...)
}

// restoreNMBefore puts NetworkManager's and netplan's files back exactly as the snapshot before (taken with keep, so every file's
// bytes are in the copies): a file the change edited or removed gets its bytes, mode and owner back, a file it created goes. It
// undoes one confirm whose profile did not hold the settings, and only that confirm: an earlier change's files keep that change's
// bytes, and its record for the uninstall is left as it is. The caller holds spanMu and records afterwards (an empty diff when all
// went back).
func (o *Ops) restoreNMBefore(before map[string]snapFile) error {
	now, err := o.nmSnapshot(false)
	if err != nil {
		return err
	}
	var errs []error
	names := make([]string, 0, len(before)+len(now))
	for f := range before {
		names = append(names, f)
	}
	for f := range now {
		if _, ok := before[f]; !ok {
			names = append(names, f)
		}
	}
	slices.Sort(names)
	for _, f := range names {
		b, a := before[f], now[f]
		if b.SHA == a.SHA {
			continue
		}
		r, name, err := o.givenRoot(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if b.SHA == "" {
			if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		} else if data, ok := o.readCopy(b.SHA); !ok {
			errs = append(errs, fmt.Errorf("ops: no copy of %s", f))
		} else if err := o.writeGivenFile(r, f, name, data, fs.FileMode(b.Mode)&fs.ModePerm, b.UID, b.GID); err != nil {
			errs = append(errs, err)
		}
		_ = r.Close()
	}
	return errors.Join(errs...)
}

// errChangedSince: the file's bytes are not the host's last write (someone changed it since).
var errChangedSince = errors.New("ops: the file changed since the host wrote it")

// giveBackOne puts one file back.
func (o *Ops) giveBackOne(it givenItem) error {
	r, name, err := o.givenRoot(it.File)
	if errors.Is(err, os.ErrNotExist) {
		o.note(api.CmdNetApply, "network_file_not_given_back", map[string]any{"file": it.File, "why": "folder_gone"})
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	cur, st := readNoFollow(r, name, maxGivenFile)
	now, bare := "", ""
	if st == fileOK {
		now, bare = shaHex(cur), bareAfter(it.Kind, cur)
	}
	if st == fileBroken || (now != it.ShaAfter && (st != fileOK || bare != it.afterBare())) {
		return errChangedSince
	}
	if it.ShaBefore == "" {
		if err := r.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		o.note(api.CmdNetApply, "network_file_given_back", map[string]any{"file": it.File, "removed": true})
		return nil
	}
	b, ok := o.readCopy(it.ShaBefore)
	if !ok {
		o.note(api.CmdNetApply, "network_file_not_given_back", map[string]any{"file": it.File, "why": "no_copy"})
		return nil
	}
	if it.Kind == toolIfupdown {
		b = givenBack(b) // the SPAN release has taken its marker out of the file: the copy goes back the same way
	}
	if err := o.writeGivenFile(r, it.File, name, b, fs.FileMode(it.Mode)&fs.ModePerm, it.UID, it.GID); err != nil {
		return err
	}
	o.note(api.CmdNetApply, "network_file_given_back", map[string]any{"file": it.File})
	return nil
}
