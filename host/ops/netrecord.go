package ops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The record of the last confirmed write of the host's network file, and Restore.
//
// <state>/net/confirmed.json holds the sha and the text of every write of /etc/netplan/90-vedette.yaml that a person confirmed (or
// that the effect check passed), so that a file that later goes missing or is edited is seen (GET state/net net_drift) and can be
// written back by a person's command. The host never writes the management file by itself: a record is made inside a write
// command, under the write lock, and the one place the file is written without a confirm window is net.restore, for bytes the box
// already runs with the runtime proven equal.
//
// Order of a recorded write: (1) save the record unchanged plus next=sha(new), (2) write the file, (3) save sha=new, next="".
// A crash in between never leaves a record that restores an older file over a newer one: sha and next are both accepted as "no
// drift", and a next of a confirmed write is promoted only where the host knows the write finished (recovery at start, or the
// next write's step 1). Reading (GET state/net) writes nothing and takes no lock.

const (
	recordName     = "confirmed.json"
	maxRecordLen   = 4 * maxNetplan
	recordVersion  = 1
	editedKeep     = 3
	recViaConfirm  = "confirm"
	recViaApply    = "apply"
	recViaHandover = "handover"
	recViaAdopted  = "adopted"
)

var editedRE = regexp.MustCompile(`^edited-[0-9a-f]{12}\.yaml$`)

type netRecord struct {
	V      int    `json:"v"`
	SHA    string `json:"sha"` // "" while no write was ever confirmed (then Text is empty too)
	Text   string `json:"text"`
	MAC    string `json:"mgmt_mac"`
	At     string `json:"at"`
	Via    string `json:"via"`
	Next   string `json:"next,omitempty"`
	NextVi string `json:"next_via,omitempty"`
}

type recState int

const (
	recNone  recState = iota
	recOK             // a record this release understands
	recBad            // there is an entry and it is not a record the host wrote
	recNewer          // a record of a later release: left as it is
)

func (r netRecord) valid() bool {
	if r.V != recordVersion {
		return false
	}
	if r.SHA == "" {
		if r.Text != "" || r.Via != "" {
			return false
		}
	} else if !shaRE.MatchString(r.SHA) || shaHex([]byte(r.Text)) != r.SHA || !slices.Contains([]string{recViaConfirm, recViaApply, recViaHandover, recViaAdopted}, r.Via) {
		return false
	}
	if r.Next == "" {
		return r.NextVi == ""
	}
	return shaRE.MatchString(r.Next) && (r.NextVi == recViaConfirm || r.NextVi == recViaApply)
}

// handoverMarker reports whether the installer's hand-over marker is a regular file: the record is used on a handed-over box only.
func (o *Ops) handoverMarker() bool {
	st, err := os.Lstat(o.path(netplanHandoverMarker))
	return err == nil && st.Mode().IsRegular()
}

// loadRecord reads net/confirmed.json under the rules of loadPending (no link, 0600, the host's owner, no unknown field, size cap).
func (o *Ops) loadRecord() (netRecord, recState) {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return netRecord{}, recNone
	}
	defer func() { _ = r.Close() }()
	if st, err := r.Lstat(recordName); err == nil {
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || int(sys.Uid) != o.cfg.OwnerUID || st.Mode().Perm()&0o077 != 0 {
			return netRecord{}, recBad
		}
	}
	b, st := readNoFollow(r, recordName, maxRecordLen)
	switch st {
	case fileAbsent:
		return netRecord{}, recNone
	case fileBroken:
		return netRecord{}, recBad
	}
	var ver struct {
		V int `json:"v"`
	}
	if json.Unmarshal(b, &ver) != nil {
		return netRecord{}, recBad
	}
	if ver.V > recordVersion {
		return netRecord{}, recNewer
	}
	var rec netRecord
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil || !rec.valid() {
		return netRecord{}, recBad
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return netRecord{}, recBad
	}
	return rec, recOK
}

func (o *Ops) saveRecord(rec netRecord) error {
	rec.V = recordVersion
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicIn(r, recordName, b, 0o600)
}

func (o *Ops) deleteRecord() error {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return nil //nolint:nilerr // no state directory: no record
	}
	defer func() { _ = r.Close() }()
	if err := r.Remove(recordName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// cardMAC is the address of the card now, "" when the card is not there.
func cardMAC(ifaces []HostIface, name string) string {
	for _, h := range ifaces {
		if h.Name == name && !h.Loopback {
			return strings.ToLower(h.MAC)
		}
	}
	return ""
}

func (o *Ops) mgmtMACFor(text []byte) string {
	cfg, err := parseNetplan(text)
	if err != nil {
		return ""
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return ""
	}
	return cardMAC(ifaces, cfg.Mgmt.Iface)
}

// baselineFromDisk is the record of the bytes at the file's name when they are a file the host rendered.
func (o *Ops) baselineFromDisk(disk []byte, via string) netRecord {
	if _, err := parseNetplan(disk); err != nil {
		return netRecord{V: recordVersion}
	}
	return netRecord{V: recordVersion, SHA: shaHex(disk), Text: string(disk), MAC: o.mgmtMACFor(disk), At: o.d.Now().UTC().Format(time.RFC3339), Via: via}
}

// recordBegin is step 1 of a recorded write: next=sha(text) beside the record as it stands. A leftover next that is the file on disk
// is promoted first, and a box with no usable record takes the bytes on disk as the baseline (never the
// record's text: the file on disk is what ran). A box that was not handed over has no record and nothing happens.
func (o *Ops) recordBegin(text []byte, via string) error {
	if !o.handoverMarker() {
		return nil
	}
	rec, rs := o.loadRecord()
	if rs == recNewer {
		return nil
	}
	disk, dst := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan)
	switch {
	case rs != recOK:
		rec = netRecord{V: recordVersion}
		if dst == fileOK {
			rec = o.baselineFromDisk(disk, recViaAdopted)
		}
	case rec.Next != "" && dst == fileOK && shaHex(disk) == rec.Next:
		if b := o.baselineFromDisk(disk, rec.NextVi); b.SHA != "" {
			rec = b
		}
	}
	rec.Next, rec.NextVi = shaHex(text), via
	return o.saveRecord(rec)
}

// recordCommit is step 3: the file now holds text.
func (o *Ops) recordCommit(text []byte, via string) error {
	if !o.handoverMarker() {
		return nil
	}
	if _, rs := o.loadRecord(); rs == recNewer {
		return nil
	}
	return o.saveRecord(netRecord{V: recordVersion, SHA: shaHex(text), Text: string(text), MAC: o.mgmtMACFor(text), At: o.d.Now().UTC().Format(time.RFC3339), Via: via})
}

// recordClearNext forgets a write that did not happen or was put back.
func (o *Ops) recordClearNext() {
	rec, rs := o.loadRecord()
	if rs != recOK || rec.Next == "" {
		return
	}
	rec.Next, rec.NextVi = "", ""
	if err := o.saveRecord(rec); err != nil {
		o.log.Warn("could not clear the pending entry of the network record", "error", err.Error())
	}
}

// recordConfirmedBytes makes the bytes on disk the confirmed baseline: a recovery found that a window's write reached /etc.
func (o *Ops) recordConfirmedBytes(disk []byte) {
	if !o.handoverMarker() {
		return
	}
	if _, rs := o.loadRecord(); rs == recNewer {
		return
	}
	if b := o.baselineFromDisk(disk, recViaConfirm); b.SHA != "" {
		if err := o.saveRecord(b); err != nil {
			o.log.Warn("could not promote the network record", "error", err.Error())
		}
	}
}

// recordAtStart runs once in Start after recoverNet, before the server listens: a record without the marker goes, a handed-over box
// with no record adopts the file the old installer wrote, an unknown version is reported once. It writes nothing while a change waits.
func (o *Ops) recordAtStart(ctx context.Context) {
	_, rs := o.loadRecord()
	if !o.handoverMarker() {
		if rs != recNone {
			if err := o.deleteRecord(); err != nil {
				o.log.WarnContext(ctx, "could not remove the network record of a box that is not handed over", "error", err.Error())
			}
		}
		return
	}
	switch rs {
	case recNewer:
		o.log.WarnContext(ctx, "the network record was written by a later release; drift is not reported")
		o.note("net.record", "unknown_version", map[string]any{})
	case recBad:
		o.log.WarnContext(ctx, "the network record cannot be read; drift is not reported until the next confirmed change")
		o.note("net.record", "unreadable", map[string]any{})
	case recOK:
		o.settleRecord(ctx)
	case recNone:
		if o.netPending() {
			return
		}
		if _, ps := o.loadPending(); ps != pendNone {
			return
		}
		disk, dst := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan)
		if dst != fileOK {
			return
		}
		if b := o.baselineFromDisk(disk, recViaAdopted); b.SHA != "" {
			if err := o.saveRecord(b); err != nil {
				o.log.WarnContext(ctx, "could not record the network file of this box", "error", err.Error())
				return
			}
			o.note("net.record", "adopted", map[string]any{"sha": b.SHA})
		}
	}
}

// settleRecord runs at Start while no change waits. A write that started (next is set) and whose end the record never saw (a crash, or
// a commit that failed) is settled from the bytes on disk: the file is next -> those bytes are the baseline (they are what the box
// boots with, and a Restore may only compare them with what runs); the file is still the recorded one -> the write never happened,
// next is forgotten. Any other state (gone, edited) keeps next, and the drift is then reported as not restorable (netDrift): the
// record's text may be older than a write that did reach /etc.
func (o *Ops) settleRecord(ctx context.Context) {
	if o.netPending() {
		return
	}
	if _, ps := o.loadPending(); ps != pendNone {
		return
	}
	rec, rs := o.loadRecord()
	if rs != recOK || rec.Next == "" {
		return
	}
	disk, dst := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan)
	if dst != fileOK {
		return
	}
	switch shaHex(disk) {
	case rec.Next:
		if b := o.baselineFromDisk(disk, rec.NextVi); b.SHA != "" {
			if err := o.saveRecord(b); err != nil {
				o.log.WarnContext(ctx, "could not settle the network record", "error", err.Error())
			}
		}
	case rec.SHA:
		rec.Next, rec.NextVi = "", ""
		if err := o.saveRecord(rec); err != nil {
			o.log.WarnContext(ctx, "could not settle the network record", "error", err.Error())
		}
	}
}

// --- drift ----------------------------------------------------------------------------------------

func mgmtView(m NetplanMgmt) api.NetMgmt {
	v := api.NetMgmt{Iface: m.Iface, Mode: m.Mode, DNS: addrStrings(m.DNS), Search: slices.Clone(m.Search)}
	if v.Search == nil {
		v.Search = []string{}
	}
	if m.Address.IsValid() {
		v.Address = m.Address.String()
	}
	if m.Gateway.IsValid() {
		v.Gateway = m.Gateway.String()
	}
	return v
}

// netDrift is the drift of the host's network file against the record, or nil. It only reads.
func (o *Ops) netDrift(ifaces []HostIface) *api.NetDrift {
	if !o.handoverMarker() || o.netPending() {
		return nil
	}
	if p, ps := o.loadPending(); ps == pendOK && p.RebootAt != nil {
		return nil
	}
	rec, rs := o.loadRecord()
	if rs != recOK || rec.SHA == "" {
		return nil
	}
	disk, dst := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan)
	d := &api.NetDrift{ExpectedSHA: rec.SHA, Foreign: []string{}}
	switch dst {
	case fileAbsent:
		d.State = api.NetDriftMissing
	case fileBroken:
		d.State = api.NetDriftNotPlain
	default:
		d.FoundSHA = shaHex(disk)
		if d.FoundSHA == rec.SHA || d.FoundSHA == rec.Next {
			return nil
		}
		d.State = api.NetDriftEdited
		d.EditedCopy = filepath.Join(o.pendingDir(), "edited-"+d.FoundSHA[:12]+".yaml")
	}
	cfg, perr := parseNetplan([]byte(rec.Text))
	if perr == nil {
		e := &api.NetDriftExpected{Mgmt: mgmtView(cfg.Mgmt)}
		if cfg.SPAN != "" {
			s := cfg.SPAN
			e.SPAN = &s
		}
		d.Expected = e
	}
	u, _ := o.netBackend()
	if u != nil && u.Reason == api.NetUnmanagedForeignNetplan {
		d.Foreign = slices.Clone(u.Files)
	}
	switch {
	case perr != nil:
		d.Reason = api.NetDriftUnreadableRec
	case d.State == api.NetDriftNotPlain:
		d.Reason = api.NetDriftNotPlainFile
	case u != nil && u.Reason == api.NetUnmanagedForeignNetplan:
		d.Reason = api.NetDriftForeignFile
	case u != nil:
		d.Reason = api.NetDriftBackend
	case rec.Next != "":
		d.Reason = api.NetDriftUnsettled
	default:
		mac := cardMAC(ifaces, cfg.Mgmt.Iface)
		switch {
		case !slices.ContainsFunc(ifaces, func(h HostIface) bool { return h.Name == cfg.Mgmt.Iface && !h.Loopback }):
			d.Reason = api.NetDriftCardGone
		case mac == "" || mac != strings.ToLower(rec.MAC):
			d.Reason = api.NetDriftCardChanged
		case !runsMgmt(ifaces, cfg.Mgmt):
			d.Reason = api.NetDriftRuntimeDiffers
		}
	}
	d.Restorable = d.Reason == ""
	return d
}

// --- net.restore ----------------------------------------------------------------------------------

func (o *Ops) cmdNetRestore() server.Command {
	return server.Define(server.Spec[api.NetRestoreArgs]{
		Name: api.CmdNetRestore, Write: true, Timeout: 60 * time.Second,
		Validate: func(a *api.NetRestoreArgs) error {
			if !shaRE.MatchString(a.ExpectedSHA) {
				return server.Invalid("expected_sha", "must be a sha256")
			}
			if a.FoundSHA != "" && !shaRE.MatchString(a.FoundSHA) {
				return server.Invalid("found_sha", "must be a sha256 or empty")
			}
			return nil
		},
		Check: o.checkNetRestore,
		Run:   o.runNetRestore,
	})
}

func (o *Ops) foundSHA() string {
	if b, st := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan); st == fileOK {
		return shaHex(b)
	}
	return ""
}

// rebootScheduledAfterRevert reports a revert that could not be applied: the box restarts by itself soon.
func (o *Ops) rebootScheduledAfterRevert() bool {
	p, ps := o.loadPending()
	return ps == pendOK && p.RebootAt != nil
}

// checkNetRestore is the read-only Check of net.restore: every refusal is decided before anything is written. The gateway's answer is
// asked in Run (a Check has five seconds); the address on the card is part of netDrift (Restorable).
func (o *Ops) checkNetRestore(_ context.Context, a api.NetRestoreArgs) error {
	if o.netPending() || o.rebootScheduledAfterRevert() {
		return refuse409(api.CodePendingConfirm, "A network change is waiting for confirmation or the box is about to restart.")
	}
	rec, rs := o.loadRecord()
	if !o.handoverMarker() || rs != recOK || rec.SHA == "" || rec.SHA != a.ExpectedSHA {
		return refuse412(api.CodeNetRecordChanged, "The settings Vedette recorded for this box changed since you opened this page. Reload the page and look again.")
	}
	if o.foundSHA() != a.FoundSHA {
		return refuse412(api.CodeNetFileChanged, "The network file changed since you opened this page. Reload the page and look again.")
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return errors.New("ops: list the interfaces: " + err.Error())
	}
	d := o.netDrift(ifaces)
	if d == nil {
		return nil // Run answers "nothing to restore"
	}
	switch d.Reason {
	case "":
	case api.NetDriftCardGone, api.NetDriftCardChanged:
		return refuse412(api.CodeNetRestoreCardChanged, "The network card in the record is not in this box any more, or it is a different card. Vedette will not write the file back.")
	case api.NetDriftForeignFile:
		return refuse412(api.CodeNetBackendUnsupported, "Another network file is present. Vedette will not write its file next to it.")
	case api.NetDriftBackend:
		// The reason netBackend gives (no netplan, a folder that is not plain, ifupdown), in its own words.
		msg := "Vedette cannot manage this box's network now."
		if u, m := o.netBackend(); u != nil {
			msg = m
		}
		return refuse412(api.CodeNetBackendUnsupported, msg+" Vedette will not write its file back.")
	case api.NetDriftNotPlainFile:
		return refuse412(api.CodeNetBackendUnsupported, "The Vedette network file is a link or a folder, which Vedette will not replace. Remove it, then restore.")
	case api.NetDriftRuntimeDiffers, api.NetDriftUnsettled:
		return refuse412(api.CodeNetRestoreRuntimeDiffers, errRuntimeDiffers)
	default:
		return refuse412(api.CodeNetRecordChanged, "The record of this box's network file cannot be read by this release.")
	}
	return nil
}

// runsMgmt reports whether the card holds exactly what a management configuration says: static = the address with its prefix length;
// DHCP = an IPv4 unicast address that has a lease (a hand-set permanent address does not count). It only reads.
func runsMgmt(ifaces []HostIface, m NetplanMgmt) bool {
	for _, h := range ifaces {
		if h.Name != m.Iface || h.Loopback {
			continue
		}
		if m.Mode == api.NetModeStatic {
			return slices.ContainsFunc(h.Addrs, func(p netip.Prefix) bool {
				return p.Addr() == m.Address.Addr() && p.Bits() == m.Address.Bits()
			})
		}
		return slices.ContainsFunc(h.Dynamic, func(p netip.Prefix) bool { return p.Addr().Is4() && unicast4(p.Addr()) })
	}
	return false
}

const errRuntimeDiffers = "The box is not running these settings now, so Vedette will not write them back. Set the address below."

func (o *Ops) runNetRestore(ctx context.Context, rc *server.RunContext, a api.NetRestoreArgs) (any, error) {
	rec, rs := o.loadRecord()
	if !o.handoverMarker() || rs != recOK || rec.SHA != a.ExpectedSHA {
		return nil, fail(api.CodeNetRecordChanged, "The settings Vedette recorded for this box changed; nothing was written.")
	}
	if o.foundSHA() != a.FoundSHA {
		return nil, fail(api.CodeNetFileChanged, "The network file changed; nothing was written.")
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return nil, errors.New("ops: list the interfaces: " + err.Error())
	}
	d := o.netDrift(ifaces)
	if d == nil {
		rc.Log("The network file is what Vedette recorded; nothing to restore.")
		return api.NetRestoreResult{}, nil
	}
	if !d.Restorable {
		return nil, fail(api.CodeNetRecordChanged, "The file can no longer be restored; nothing was written.")
	}
	cfg, err := parseNetplan([]byte(rec.Text))
	if err != nil {
		return nil, fail(api.CodeNetRecordChanged, "The record of this box's network file cannot be read by this release.")
	}
	rc.Log("Checking that the box runs the recorded settings.")
	if err := o.effectCheck(ctx, rc, cfg); err != nil {
		return nil, fail(api.CodeNetRestoreRuntimeDiffers, errRuntimeDiffers)
	}
	copyPath := ""
	if d.State == api.NetDriftEdited {
		disk, st := o.readNoFollowIn(netplanEtcDir, netplanName, maxNetplan)
		if st != fileOK || shaHex(disk) != a.FoundSHA {
			return nil, fail(api.CodeNetFileChanged, "The network file changed; nothing was written.")
		}
		if copyPath, err = o.keepEdited(disk, a.FoundSHA); err != nil {
			o.log.ErrorContext(ctx, "could not keep a copy of the edited network file", "error", err.Error())
			return nil, fail(api.CodeNetplanApplyFailed, "A copy of the edited file could not be kept, so nothing was written.")
		}
	}
	text := []byte(rec.Text)
	recorded := rec.Via == recViaAdopted
	if recorded {
		if err := o.recordBegin(text, recViaApply); err != nil {
			return nil, fail(api.CodeNetplanApplyFailed, "The box could not save its record, so nothing was written.")
		}
	}
	rc.Log("Writing the recorded network file back. Nothing is applied or restarted.")
	if err := o.writeIn(netplanEtcDir, netplanName, text, 0o600); err != nil {
		o.log.ErrorContext(ctx, "could not write the netplan file back", "error", err.Error())
		if recorded {
			o.recordClearNext()
		}
		return nil, fail(api.CodeNetplanApplyFailed, "The network file could not be written.")
	}
	if recorded {
		if err := o.recordCommit(text, recViaApply); err != nil {
			o.log.WarnContext(ctx, "could not update the network record after a restore", "error", err.Error())
		}
	}
	o.note(api.CmdNetRestore, "restored", map[string]any{"state": d.State, "old_sha": a.FoundSHA, "new_sha": rec.SHA, "edited_copy": copyPath})
	return api.NetRestoreResult{Changed: true}, nil
}

// keepEdited keeps the bytes of an edited file in <state>/net/edited-<12 of sha>.yaml (0600) and removes the oldest copies beyond
// three; the copy is written before anything is replaced.
func (o *Ops) keepEdited(b []byte, sha string) (string, error) {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return "", err
	}
	defer func() { _ = r.Close() }()
	name := "edited-" + sha[:12] + ".yaml"
	if err := writeAtomicIn(r, name, b, 0o600); err != nil {
		return "", err
	}
	d, err := r.Open(".")
	if err != nil {
		return "", err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return "", err
	}
	type kept struct {
		name string
		at   time.Time
	}
	var all []kept
	for _, e := range entries {
		if !editedRE.MatchString(e.Name()) || e.Name() == name {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
			all = append(all, kept{e.Name(), fi.ModTime()})
		}
	}
	slices.SortFunc(all, func(a, b kept) int { return b.at.Compare(a.at) })
	for i := editedKeep - 1; i < len(all); i++ {
		if err := r.Remove(all[i].name); err != nil && !errors.Is(err, os.ErrNotExist) {
			o.log.Warn("could not remove an old copy of an edited network file", "error", err.Error())
		}
	}
	return filepath.Join(o.pendingDir(), name), nil
}
