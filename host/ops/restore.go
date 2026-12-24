package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// cmdBackupRestore is backup.restore (spec 6.12).
func (o *Ops) cmdBackupRestore() server.Command {
	return server.Define(server.Spec[api.BackupRestoreArgs]{
		Name: api.CmdBackupRestore, Write: true, Timeout: 30 * time.Minute,
		Validate: func(a *api.BackupRestoreArgs) error {
			if !hexIDRE.MatchString(a.BackupID) {
				return server.Invalid("backup_id", "must be 32 lowercase hex characters")
			}
			if !hexIDRE.MatchString(a.Snapshot) {
				return server.Invalid("snapshot", "must be the 32 lowercase hex characters of a snapshot core wrote")
			}
			return nil
		},
		Check: func(_ context.Context, a api.BackupRestoreArgs) error {
			if err := o.coreFreeForRestore(); err != nil {
				return err
			}
			if o.restoreMarked() {
				return refuse412(api.CodeTransitionPending, "An earlier restore is still to be put back or finished; the host does that at its start. Try again later.")
			}
			if _, ok, err := o.lookupBackup(a.BackupID); err != nil {
				return refuse412(api.CodeRestoreFailed, "The backup index cannot be read.")
			} else if !ok {
				return server.Refuse(404, api.CodeBackupUnknown, "There is no such backup.")
			}
			if o.cfg.CoreUnit == "" {
				return refuse412(api.CodeRestoreFailed, "The host does not know core's unit.")
			}
			return o.backupPreflight(a.Snapshot, true, true)
		},
		Run: func(ctx context.Context, rc *server.RunContext, a api.BackupRestoreArgs) (any, error) {
			return o.restore(ctx, rc, a.BackupID, a.Snapshot)
		},
	})
}

// extracted is a backup unpacked into a private temp directory.
type extracted struct {
	Dir      string
	Manifest Manifest
	HasKey   bool
}

func (e extracted) db() string  { return filepath.Join(e.Dir, memberDB) }
func (e extracted) key() string { return filepath.Join(e.Dir, memberKey) }

// What extract says of an archive that is there but is not the backup the index describes. No retry
// cures these (the file does not change by itself): they wrap errBadArchive, so errors.Is tells them from
// I/O errors and a full disk. The wrapped refusal or failure is still what the client sees (errors.As).
var errBadArchive = errors.New("ops: the backup archive is not the backup the index describes")

func badArchive(inner error) error { return fmt.Errorf("%w: %w", errBadArchive, inner) }

// extract verifies the archive against the index (size and SHA-256 of the file, so a file that
// changed on disk is refused) and unpacks it into dir. Members are written by this function under
// fixed names, never under names from the archive.
func (o *Ops) extract(rec backupRecord, dir string) (extracted, error) {
	path := o.archivePath(rec.ID)
	sum, size, err := fileSHA256(path)
	if err != nil {
		return extracted{}, refuse412(api.CodeChecksumMismatch, "The backup file cannot be read.")
	}
	if sum != rec.SHA256 || size != rec.Size {
		return extracted{}, badArchive(refuse412(api.CodeChecksumMismatch, "The backup file does not match its recorded checksum."))
	}
	f, err := os.Open(path) //nolint:gosec // archive path built from a validated hex id
	if err != nil {
		return extracted{}, refuse412(api.CodeChecksumMismatch, "The backup file cannot be read.")
	}
	defer func() { _ = f.Close() }()
	// The space the members will take is what their headers declare; read those first (the stream
	// is discarded), so a disk too small for the archive is refused before a byte is written.
	if need, err := o.declaredSize(f); err != nil {
		return extracted{}, badArchive(fail(api.CodeRestoreFailed, "The backup archive is not a valid Vedette backup."))
	} else if err := o.checkRestoreSpace(dir, need); err != nil {
		return extracted{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return extracted{}, fail(api.CodeRestoreFailed, "The backup file cannot be read.")
	}
	var ex extracted
	ex.Dir = dir
	var manifestSeen, dbSeen bool
	err = readArchive(f, func(name string, r io.Reader, n int64) error {
		switch name {
		case memberManifest:
			b, err := io.ReadAll(r)
			if err != nil || int64(len(b)) != n {
				return fmt.Errorf("%w: manifest is cut short", ErrArchive)
			}
			m, err := parseManifest(b)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrArchive, err.Error())
			}
			ex.Manifest, manifestSeen = m, true
		case memberDB:
			if !manifestSeen {
				return fmt.Errorf("%w: manifest must come first", ErrArchive)
			}
			if err := writeNew(filepath.Join(dir, name), r, n); err != nil {
				return err
			}
			dbSeen = true
		case memberKey:
			if !manifestSeen || !ex.Manifest.IncludesSecrets {
				return fmt.Errorf("%w: a key that the manifest does not declare", ErrArchive)
			}
			if err := writeNew(filepath.Join(dir, name), r, n); err != nil {
				return err
			}
			ex.HasKey = true
		}
		return nil
	})
	if errors.Is(err, ErrArchive) {
		return extracted{}, badArchive(fail(api.CodeRestoreFailed, "The backup archive is not a valid Vedette backup."))
	}
	if err != nil { // writing a member failed (disk, I/O): not the archive's fault
		return extracted{}, fail(api.CodeRestoreFailed, "The backup could not be unpacked.")
	}
	if !manifestSeen || !dbSeen || ex.Manifest.IncludesSecrets != ex.HasKey {
		return extracted{}, badArchive(fail(api.CodeRestoreFailed, "The backup archive is incomplete."))
	}
	return ex, nil
}

// writeNew creates path (it must not exist, never through a symlink) and copies exactly n bytes.
func writeNew(path string, r io.Reader, n int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // fixed member name inside a fresh private temp dir
	if err != nil {
		return fail(api.CodeRestoreFailed, "The backup could not be unpacked.")
	}
	copied, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || copied != n {
		return fail(api.CodeRestoreFailed, "The backup archive is cut short.")
	}
	return nil
}

// restore.json says how far a restore got, so that a host that dies in the middle finishes it at its next start.
// The phases, in order:
//   - stopping: written before core is stopped; nothing of core's data has been touched.
//   - swapping: Aside lists exactly the names about to be renamed to <name>.pre-restore (written before the first
//     rename); from here the backup may be (partly) installed. Not seen through, so it is undone: those files come back.
//   - packing: core is healthy on the restored data; the files set aside become the pre_restore backup.
//   - back: a put-back is done (or nothing was moved); the live files are core's own again and nothing treats them
//     as the restore's (no file is removed for this phase); only core's start is left.
type restoreMarker struct {
	BackupID  string    `json:"backup_id"`
	StartedAt time.Time `json:"started_at"`
	Phase     string    `json:"phase"`
	Aside     []string  `json:"aside,omitempty"`
	KeyIn     bool      `json:"key_in,omitempty"`    // the backup brings a key, installed at vedette.key
	Schema    string    `json:"db_schema,omitempty"` // of the state set aside, as core's snapshot said, for the pre_restore manifest
	RunID     string    `json:"run_id,omitempty"`
}

const (
	restoreStopping = "stopping"
	restoreSwapping = "swapping"
	restorePacking  = "packing"
	restoreBack     = "back" // the files core was stopped with are in place again; core is still to be started
)

// valid checks a marker read back from the state directory: the names it lists are acted on by rename.
func (m restoreMarker) valid() bool {
	return (m.Phase == restoreStopping || m.Phase == restoreSwapping || m.Phase == restorePacking || m.Phase == restoreBack) && hexIDRE.MatchString(m.BackupID) &&
		len(m.Aside) <= 8 && !slices.ContainsFunc(m.Aside, func(n string) bool { return !isAsideName(n) }) &&
		(m.Schema == "" || validSchema(m.Schema)) && (m.RunID == "" || runIDRE.MatchString(m.RunID))
}

func (o *Ops) markerPath() string { return o.stateFile("restore.json") }

func (o *Ops) saveMarker(m restoreMarker) error { return writeJSONAtomic(o.markerPath(), m) }

func (o *Ops) removeMarker() {
	_ = removeIfThere(o.markerPath())
	syncDir(o.stateFile())
}

// loadMarker reads restore.json. ok is false when there is none to act on. It is the only record of a restore that did not
// finish, so it is never thrown away: one that cannot be read now stays where it is (the write commands stay refused and the
// next start reads it again), and one that says nothing usable is set aside as restore.json.invalid.
func (o *Ops) loadMarker(ctx context.Context) (restoreMarker, bool) {
	var m restoreMarker
	if err := readJSONFile(o.markerPath(), &m); err != nil {
		var sys *os.PathError
		switch {
		case errors.Is(err, os.ErrNotExist):
		case errors.As(err, &sys):
			o.log.ErrorContext(ctx, "the record of an unfinished restore cannot be read; it is kept and read again at the next start", "error", err.Error())
		default:
			o.setMarkerAside(ctx)
		}
		return m, false
	}
	if !m.valid() {
		o.setMarkerAside(ctx)
		return m, false
	}
	return m, true
}

// setMarkerAside keeps a marker that says nothing usable under another name, so that the box is not refused for ever.
func (o *Ops) setMarkerAside(ctx context.Context) {
	o.log.ErrorContext(ctx, "the record of an unfinished restore is not valid; it is kept as restore.json.invalid. Check the box's data and the backups")
	if err := os.Rename(o.markerPath(), o.markerPath()+".invalid"); err != nil {
		o.log.ErrorContext(ctx, "the record of an unfinished restore could not be set aside", "error", err.Error())
		return
	}
	syncDir(o.stateFile())
}

// restoreMarked says whether a restore is still to be finished or put back (restore.json exists).
func (o *Ops) restoreMarked() bool {
	_, err := os.Lstat(o.markerPath())
	return err == nil
}

// restoreGate refuses every write command while restore.json exists: a restore runs, or its files still wait to be
// put back or packed. Nothing else may change core, its data or the box under a half-done restore (a core update
// meanwhile would run on data the recovery then replaces).
func (o *Ops) restoreGate() *server.Refusal {
	if o.restoreRunning.Load() || !o.restoreMarked() {
		return nil // a restore that runs holds the write lock: a second write gets busy with its run id (INV-3)
	}
	return refuse409(api.CodeTransitionPending, "A restore of core's data is still being finished or put back; the host does that by itself. Try again later.")
}

// declaredSize is the sum of the member sizes the archive headers declare (already capped per
// member by readArchive). The members are read and thrown away.
func (o *Ops) declaredSize(r io.Reader) (int64, error) {
	var sum int64
	err := readArchive(r, func(_ string, mr io.Reader, n int64) error {
		sum += n
		if _, err := io.Copy(io.Discard, mr); err != nil {
			return fmt.Errorf("%w: cut short", ErrArchive)
		}
		return nil
	})
	return sum, err
}

// checkRestoreSpace refuses (low_disk) when the filesystem of dir has less free than the declared
// sizes times restoreSpaceFactor.
func (o *Ops) checkRestoreSpace(dir string, declared int64) error {
	free, err := o.d.FreeBytes(dir)
	if err != nil {
		return err
	}
	return lowSpace(free, declared)
}

func lowSpace(free uint64, declared int64) error {
	if float64(free) < float64(declared)*restoreSpaceFactor {
		return refuse412(api.CodeLowDisk, "There is not enough free space to unpack this backup.")
	}
	return nil
}

// restore is backup.restore: check everything, stop core, set its files aside (rename), install the backup, start,
// health. On failure the files set aside are renamed back (status reverted): what comes back is exactly what core
// was stopped with, whatever it wrote after the snapshot it handed over. On success they become the pre_restore
// backup, packed while core already runs again (no downtime for it). snapshot is core's snapshot of its state right
// now: its schema is the early warning below, and it is the pre_restore backup's source when the files core was
// stopped with cannot be packed as they are (packPreRestore).
func (o *Ops) restore(ctx context.Context, rc *server.RunContext, id, snapshot string) (any, error) {
	o.restoreRunning.Store(true)
	defer o.restoreRunning.Store(false)
	rec, ok, err := o.lookupBackup(id)
	if err != nil {
		return nil, fail(api.CodeRestoreFailed, "The backup index cannot be read.")
	}
	if !ok {
		return nil, server.Refuse(404, api.CodeBackupUnknown, "There is no such backup.")
	}
	tmp, err := os.MkdirTemp(o.stateFile("tmp"), "rs-")
	if err != nil {
		return nil, fail(api.CodeRestoreFailed, "The restore could not be started.")
	}
	dropUnpacked := func() { _ = os.RemoveAll(tmp) }
	defer dropUnpacked()

	recovering := o.coreUnrecoverable() // asked again here: it is the state the swap acts on
	rc.Log("Checking the backup")
	ex, err := o.extract(rec, tmp)
	if err != nil {
		return nil, err
	}
	return o.restoreExtracted(ctx, rc, rec, ex, snapshot, recovering, dropUnpacked)
}

// restoreExtracted is the part of restore that works on core's tree, once the backup is unpacked and checked in the
// host's private temp directory (ex). dropUnpacked removes that copy: it is called as soon as the swap is over, so
// its space is free again before the pre_restore backup is packed (the backup directory, the temp directory and
// core's data are one filesystem on a default install, and restoreRoom counts that space once).
func (o *Ops) restoreExtracted(ctx context.Context, rc *server.RunContext, rec backupRecord, ex extracted, snapshot string, recovering bool, dropUnpacked func()) (any, error) {
	id := rec.ID
	// The host never opens the database inside the archive or core's live one: it only compares
	// the schema strings (the manifest the host wrote, and what core reported in its snapshot) as an
	// early warning. Core validates the database when it starts; a refusal there fails the health
	// check below and the previous state is put back. The snapshot stays open for the whole run.
	tree, err := o.openCore()
	if err != nil {
		return nil, err
	}
	defer tree.close()
	snap, err := o.openSnapshot(tree, snapshot, true)
	if err != nil {
		return nil, err
	}
	defer snap.close()
	cur := snap.meta
	if schemaNewer(ex.Manifest.DBSchema, cur.DBSchema) {
		return nil, refuse409(api.CodeSchemaNewer, "The backup comes from a newer version of Vedette than the one running.")
	}
	if !ex.HasKey && !cur.IncludesKey {
		// The host cannot tell whether the database holds secrets, so it refuses when neither the
		// archive nor this box has the key that would open them.
		return nil, refuse412(api.CodeSecretsMissing, "The backup has no key and this box has none either.")
	}
	if err := o.restoreRoom(tree, ex, snap); err != nil {
		return nil, err
	}
	rc.Progress(30)

	m := restoreMarker{BackupID: id, StartedAt: o.d.Now().UTC(), Phase: restoreStopping, KeyIn: ex.HasKey, Schema: cur.DBSchema, RunID: rc.RunID}
	if err := o.saveMarker(m); err != nil {
		return nil, fail(api.CodeRestoreFailed, "The restore could not record that it started, so core was not touched.")
	}
	o.step("restore marked")

	// From here core is stopped, which is the only place the host does that (spec 6.9, 6.12). The
	// context of the run may end meanwhile; the put-back below must still happen, so it gets its own.
	rc.Log("Stopping core")
	if err := o.stopCore(ctx); err != nil {
		o.startCoreBestEffort(ctx)
		o.removeMarker()
		return nil, fail(api.CodeRestoreFailed, "Core could not be stopped; nothing was changed.")
	}
	o.step("restore stopped core")
	rc.Progress(45)
	rc.Log("Setting the current database aside and putting the backup in place")
	swapErr := o.setAsideAndSwap(tree, &m, ex)
	dropUnpacked()
	if swapErr == nil {
		o.step("restore swapped")
		rc.Log("Starting core")
		swapErr = o.startCoreHealthy(ctx)
	}
	health := []api.Health{{Name: unitName(o.cfg.CoreUnit), OK: swapErr == nil}}
	if swapErr != nil {
		o.log.WarnContext(ctx, "restore failed; putting the previous state back", "error", swapErr.Error())
		rc.Log("The restore did not work: putting the previous state back")
		if back, err := o.putBack(ctx, m); err != nil {
			o.log.ErrorContext(ctx, "could not put the previous state back", "error", err.Error())
			if back { // the files are back (the marker is gone); only core did not start on them
				return nil, &server.Failure{Code: "restore_revert_failed", Message: "The restore failed; the previous state was put back but core did not start on it."}
			}
			o.afterFailedPutBack(ctx, m, err)
			return nil, &server.Failure{Code: "restore_revert_failed", Message: "The restore failed and the previous state could not be put back yet. It is in core's data directory as <name>" + preRestoreSuffix + "; the host keeps trying, and refuses other changes until it is back."}
		}
		return nil, &server.Reverted{
			Code: api.CodeRestoreHealthFailed, Message: "The restored database did not work; the previous state was put back.",
			Result: api.BackupRestoreResult{RestoredBackupID: id, Version: rec.Version, Health: health},
		}
	}
	o.step("restore started core")
	// Core runs on the restored data. A host that dies from here packs at its next start; nothing is undone. A
	// marker that cannot say so goes (an unlink works on a full disk): a marker left at swapping would undo a restore
	// that worked; without one, a crash only loses the pre_restore backup (the files set aside stay).
	m.Phase = restorePacking
	if err := o.saveMarker(m); err != nil {
		o.log.WarnContext(ctx, "could not record that the restore took effect; packing without a marker", "error", err.Error())
		o.removeMarker()
	}
	o.step("restore marked packing")
	rc.Progress(70)
	rc.Log("Saving the state from before the restore as a backup")
	preID := o.packPreRestore(ctx, rc, m, snap)
	o.removeMarker()
	if recovering {
		// The way out of core_data_unrecoverable: core's data is now a backup's and core is
		// healthy on it, so the journal that kept core's commands refused has nothing left to guard, provided the
		// versions the host recorded agree with the unit core runs (the interrupted change may have left the new
		// unit in place): else the journal stays and core's commands keep being refused.
		if o.reconcileCoreVersion() {
			o.removeJournal(api.ServiceCore)
			o.forgetRecoveryNotes(api.ServiceCore)
			o.note(api.CmdBackupRestore, "core_data_recovered", map[string]any{"run_id": rc.RunID, "restored_backup_id": id, "pre_restore_backup_id": preID})
			rc.Log("The journal of the unrecoverable change was removed")
		} else {
			rc.Log("The unit of core pins a release that the recorded versions do not explain; the journal was kept")
		}
	}
	rc.Progress(100)
	return api.BackupRestoreResult{RestoredBackupID: id, PreRestoreBackupID: preID, Version: ex.Manifest.Version, Health: health}, nil
}

// restoreRoom is every space and shape check of a restore that can refuse, made before core is stopped: the
// installed backup needs its size (times restoreSpaceFactor) next to the files set aside in core's tree, the
// pre_restore backup needs twice the database in the backup directory (as backup.create), and a leftover at a
// <name>.pre-restore name that is not a regular file is not cleared by the host (core_data_invalid).
func (o *Ops) restoreRoom(tree *coreTree, ex extracted, snap *coreSnapshot) error {
	if err := tree.checkAsideNames(preRestoreSuffix); err != nil {
		return refuse412(api.CodeCoreDataInvalid, "Core's data directory holds something that is not a regular file where a leftover of an earlier restore belongs. An operator must look at it; nothing was changed.")
	}
	free, err := tree.freeBytes()
	if err != nil {
		return err
	}
	if err := lowSpace(free, dirSize(ex)); err != nil {
		return err
	}
	db := max(snap.dbSize, tree.sizeOf([]string{coreDBFile}))
	bfree, err := o.d.FreeBytes(o.backupDir())
	if err != nil {
		return err
	}
	if bfree < 2*uint64(db) { //nolint:gosec // a file size, never negative
		return refuse412(api.CodeLowDisk, "There is less free space than twice the size of the database.")
	}
	return nil
}

// setAsideAndSwap is the file work of a restore, core stopped: what is not a regular file at a name the restore
// replaces is cleared as the swap always did (a link removed, anything else renamed *.quarantine-*); the names
// that are regular files are recorded in the marker and only then renamed to <name>.pre-restore; the backup is
// installed. m.Phase says afterwards whether anything was moved (swapping) or not (stopping).
func (o *Ops) setAsideAndSwap(t *coreTree, m *restoreMarker, ex extracted) error {
	for _, name := range asideCandidates(ex.HasKey) {
		if st, err := t.root.Lstat(name); err == nil && !st.Mode().IsRegular() {
			if err := t.removeOrQuarantine(name); err != nil {
				return err
			}
		}
	}
	names, err := t.planAside(ex.HasKey, preRestoreSuffix)
	if err != nil {
		return err
	}
	next := *m
	next.Phase, next.Aside = restoreSwapping, names
	if err := o.saveMarker(next); err != nil {
		return fmt.Errorf("ops: record the names set aside: %w", err)
	}
	*m = next
	o.step("restore marked swapping")
	if err := t.moveAside(names, preRestoreSuffix); err != nil {
		return err
	}
	return o.swap(ex)
}

// coreFreeForRestore is coreFree for backup.restore: the one journal it lets through is core's own when it
// says the host gave up putting core's data back (Unrecoverable). Nothing retries then, core is left as
// it is, and restoring a backup is how a person gets out. A journal still being worked on, an
// invalid one or an unreadable one keeps refusing: a restore must not run on a half-swapped core.
func (o *Ops) coreFreeForRestore() error {
	if o.coreUnrecoverable() {
		return nil
	}
	return o.coreFree()
}

// reconcileCoreVersion makes the recorded versions of core agree with the unit that is installed, and says
// whether they do. The unit is the truth of what runs: if current already is its digest, nothing to
// do; if it is previous (the interrupted change was a switch that stayed half done) they swap, as a rollback
// would; if the host holds the pulled record of that digest, it becomes current, as the bootstrap's adoption
// does. A unit that is not ours, or a release the host knows nothing about while another is recorded as
// current, is not reconciled. With no current recorded there is nothing to contradict.
func (o *Ops) reconcileCoreVersion() bool {
	save, ok := o.coreVersionPlan()
	if save == nil {
		return ok
	}
	return o.saveVersions(*save) == nil
}

// coreVersionPlan is reconcileCoreVersion without the write: ok says the versions agree with the unit or can be
// made to, and save, when not nil, is the record that makes them agree. It changes nothing (the recovery command
// asks it before it moves a file).
func (o *Ops) coreVersionPlan() (save *versionState, ok bool) {
	text, st := o.readUnit(api.ServiceCore)
	if st != fileOK {
		return nil, false
	}
	digest, _, err := o.ourUnit(api.ServiceCore, text)
	if err != nil {
		return nil, false
	}
	vs := o.loadVersions(api.ServiceCore)
	switch {
	case vs.Current != nil && vs.Current.Digest == digest:
		return nil, true
	case vs.Current != nil && vs.Previous != nil && vs.Previous.Digest == digest:
		now := *vs.Previous
		now.BackupID = "" // the backup of another point in time is not carried over
		return &versionState{Service: api.ServiceCore, Current: &now, Previous: vs.Current}, true
	}
	if rec, ok := o.loadPulled(api.ServiceCore); ok && rec.Digest == digest {
		// The release that was recorded as current stays as previous, so a rollback has somewhere to go.
		return &versionState{Service: api.ServiceCore, Current: &versionRecord{pulledRecord: rec}, Previous: vs.Current}, true
	}
	return nil, vs.Current == nil // nothing recorded contradicts the unit: the running version is simply unknown
}

// coreUnrecoverable says core's journal is valid and marked unrecoverable.
func (o *Ops) coreUnrecoverable() bool {
	t, st, _ := o.loadJournal(api.ServiceCore)
	return st == jOK && t.Unrecoverable
}

// swap puts the extracted database (and key, when the backup has one) in core's data directory,
// through the root handle: files go in as core_uid:core_gid mode 0600, stale sidecars go out.
// Core is stopped while this runs.
func (o *Ops) swap(ex extracted) error {
	t, err := o.openCore()
	if err != nil {
		return fmt.Errorf("ops: %w", err)
	}
	defer t.close()
	free, err := t.freeBytes() // on the handle's descriptor, never on core_data by path
	if err != nil {
		return err
	}
	if err := lowSpace(free, dirSize(ex)); err != nil {
		return err
	}
	if err := t.removeSidecars(); err != nil {
		return err
	}
	if err := installMember(t, ex.db(), coreDBFile); err != nil {
		return err
	}
	o.step("installed " + coreDBFile)
	if ex.HasKey {
		return installMember(t, ex.key(), coreKeyFile)
	}
	return nil
}

// installMember puts one extracted file of the host's private temp directory into core's tree.
func installMember(t *coreTree, src, name string) error {
	in, _, err := openRegularNoFollow(src)
	if err != nil {
		return fmt.Errorf("ops: open %s: %w", name, err)
	}
	defer func() { _ = in.Close() }()
	return t.install(in, name)
}

// dirSize is the size of the extracted members (the space the install needs next to the old files).
func dirSize(ex extracted) int64 {
	var n int64
	for _, p := range []string{ex.db(), ex.key()} {
		if f, err := os.Open(p); err == nil { //nolint:gosec // files this run extracted
			if st, err := f.Stat(); err == nil {
				n += st.Size()
			}
			_ = f.Close()
		}
	}
	return n
}

// putBack brings back the state core was stopped in and starts core; back says the files are in place (the error
// is then only core's start). It uses its own context: the run's may already be over.
//
// The marker says back as soon as the files are back and before core starts: from then on the live files are core's
// own again and nothing may treat them as the restore's (a marker still at swapping would make the next start delete
// the WAL core writes), while a host that dies before core runs still starts it. The marker goes after the start.
func (o *Ops) putBack(ctx context.Context, m restoreMarker) (back bool, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.d.CoreWait*2+time.Minute)
	defer cancel()
	if err := o.stopCore(ctx); err != nil {
		return false, err
	}
	o.step("put-back stopped core")
	if err := o.putAsideFilesBack(m); err != nil {
		return false, err
	}
	o.markBack(m)
	o.step("put-back marked back")
	err = o.startCoreHealthy(ctx)
	o.removeMarker()
	return true, err
}

// markBack records that the files core was stopped with are in place again and only core's start is left. A marker
// that cannot say so goes (an unlink works on a full disk): a marker left at swapping would make a later put-back
// treat core's own files as the restore's.
func (o *Ops) markBack(m restoreMarker) {
	m.Phase, m.Aside = restoreBack, nil
	if err := o.saveMarker(m); err != nil {
		o.removeMarker()
	}
}

// putAsideFilesBack is the file work of a put-back, core stopped. Nothing to do before anything was set aside
// (phase stopping). Else every name the restore may have installed that was not there when core stopped goes
// (the backup's key on a box that had none, the restored database's WAL), and each file set aside is renamed
// back (putAsideBack). Every step can be repeated: a put-back cut short is finished by the next one.
func (o *Ops) putAsideFilesBack(m restoreMarker) error {
	if m.Phase != restoreSwapping {
		return nil
	}
	t, err := o.openCore()
	if err != nil {
		return err
	}
	defer t.close()
	// What the restore installed goes only while the database it set aside is still aside: once that is renamed back
	// the live names are core's own, so a repeated put-back never deletes a file of the database it brought back.
	if _, err := t.root.Lstat(coreDBFile + preRestoreSuffix); err == nil && slices.Contains(m.Aside, coreDBFile) {
		for _, name := range asideCandidates(m.KeyIn) {
			if !slices.Contains(m.Aside, name) {
				if err := t.removeOrQuarantine(name); err != nil {
					return err
				}
			}
		}
		t.stepDone("removed what the restore installed")
	}
	return t.putAsideBack(m.Aside, preRestoreSuffix)
}

// afterFailedPutBack keeps the marker and starts the retry loop (it waits for the write lock this run holds, then
// stops core and puts the files back until that works; the write gate refuses every write command meanwhile), unless
// no retry can cure the failure (a file set aside is gone or was swapped for something else): then the marker goes
// and an audit line names the files, so that a restore (the way out) is not refused for ever.
func (o *Ops) afterFailedPutBack(ctx context.Context, m restoreMarker, err error) {
	detail := map[string]any{"backup_id": m.BackupID, "run_id": m.RunID, "aside": m.Aside}
	if errors.Is(err, errUnrecoverable) {
		o.removeMarker()
		detail["action"] = "given_up"
		o.note(api.CmdBackupRestore, "restore_revert_failed", detail)
		return
	}
	detail["action"] = "retrying"
	o.note(api.CmdBackupRestore, "restore_revert_failed", detail)
	o.kickRestore(ctx)
}

// restorePutBackPending says a restore's files still wait to be put back (restore.json at swapping).
func (o *Ops) restorePutBackPending() bool {
	var m restoreMarker
	return readJSONFile(o.markerPath(), &m) == nil && m.valid() && m.Phase == restoreSwapping
}

// retryRestorePutBack is one try of the retry loop for a restore whose files were not put back: stop core, put the
// files back, remove the marker, start core. Under the write lock.
func (o *Ops) retryRestorePutBack(ctx context.Context) {
	m, ok := o.loadMarker(ctx)
	if !ok || m.Phase != restoreSwapping {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, o.d.CoreWait*2+time.Minute)
	defer cancel()
	err := o.stopCore(rctx)
	if err == nil {
		err = o.putAsideFilesBack(m)
	}
	detail := map[string]any{"backup_id": m.BackupID, "run_id": m.RunID, "phase": m.Phase}
	if err != nil {
		o.log.ErrorContext(ctx, "could not put back the files of a restore yet", "error", err.Error())
		if errors.Is(err, errUnrecoverable) {
			o.removeMarker()
			detail["action"], detail["aside"] = "given_up", m.Aside
			o.note(api.CmdBackupRestore, "restore_recovery_failed", detail)
			return
		}
		o.noteLimited("restore", api.CmdBackupRestore, "restore_recovery_failed", detail)
		return
	}
	o.markBack(m)
	detail["action"] = "reverted"
	o.note(api.CmdBackupRestore, "restore_interrupted", detail)
	if err := o.startCoreHealthy(rctx); err != nil {
		o.log.ErrorContext(ctx, "core did not start again after the files of a restore were put back", "error", err.Error())
	}
	o.removeMarker()
}

// packPreRestore turns the files the restore set aside into the pre_restore backup and then drops them. They are
// the bytes core was stopped with; when core left a write-ahead log with content (it was killed rather than closed),
// the database file alone is not that state, and the host never opens SQLite to merge them, so the backup is packed
// from core's snapshot of this restore instead (snap; nil after a crash, when there is none: no backup then). Any
// failure leaves the files where they are (the next restore clears them), is logged and audited, and gives no id:
// the restore itself worked.
func (o *Ops) packPreRestore(ctx context.Context, rc *server.RunContext, m restoreMarker, snap *coreSnapshot) string {
	t, err := o.openCore()
	if err != nil {
		o.notPacked(ctx, m, err)
		return ""
	}
	defer t.close()
	src, closeSrc, exact, err := asideSource(t, m)
	if err != nil {
		o.notPacked(ctx, m, err)
		return ""
	}
	defer closeSrc()
	if !exact {
		if snap == nil {
			o.notPacked(ctx, m, errors.New("core left a write-ahead log with content and no snapshot of the restore is at hand"))
			return ""
		}
		o.log.WarnContext(ctx, "core left a write-ahead log with content when it stopped; the pre_restore backup is packed from its snapshot of the restore")
		rcLog(rc, "Core was not closed cleanly, so the backup of the previous state is made from its snapshot of the restore")
		src = snap.source()
	}
	bk, err := o.packBackup(ctx, rc, "pre_restore", true, "before restore", src)
	if err != nil {
		o.notPacked(ctx, m, err)
		return ""
	}
	o.step("restore packed")
	if err := t.dropAside(m.Aside, preRestoreSuffix); err != nil {
		o.log.WarnContext(ctx, "could not drop the files a restore set aside; they are left", "error", err.Error())
	}
	o.step("restore dropped the files set aside")
	return bk.BackupID
}

func (o *Ops) notPacked(ctx context.Context, m restoreMarker, err error) {
	o.log.ErrorContext(ctx, "the pre_restore backup could not be made; the files set aside are kept in core's data directory", "error", err.Error())
	o.note(api.CmdBackupRestore, "pre_restore_not_saved", map[string]any{"backup_id": m.BackupID, "run_id": m.RunID, "aside": m.Aside})
}

// asideSource opens the files a restore set aside as a backup source: the database, and the key it was used with
// (the one set aside when the backup brought its own, else the live one, which the restore did not touch). exact is
// false, and nothing is opened, when the database was not set aside or a write-ahead log with content was.
func asideSource(t *coreTree, m restoreMarker) (src backupSource, closeSrc func(), exact bool, err error) {
	closeSrc = func() {}
	if !slices.Contains(m.Aside, coreDBFile) {
		return src, closeSrc, false, nil
	}
	if slices.Contains(m.Aside, coreDBFile+"-wal") {
		if st, err := t.root.Lstat(coreDBFile + "-wal" + preRestoreSuffix); err != nil || st.Size() > 0 {
			return src, closeSrc, false, nil
		}
	}
	db, size, err := t.openFile(coreDBFile+preRestoreSuffix, maxDBBytes)
	if err != nil {
		return src, closeSrc, false, err
	}
	src = backupSource{schema: m.Schema, db: db, dbSize: size}
	closeSrc = func() { _ = db.Close() }
	keyName := coreKeyFile
	if m.KeyIn {
		keyName = ""
		if slices.Contains(m.Aside, coreKeyFile) {
			keyName = coreKeyFile + preRestoreSuffix
		}
	}
	if keyName != "" {
		key, ksize, err := t.openFile(keyName, maxKeyBytes)
		switch {
		case err == nil:
			src.key, src.keySize = key, ksize
			closeSrc = func() { _ = db.Close(); _ = key.Close() }
		case !errors.Is(err, errNotFound):
			closeSrc()
			return backupSource{}, func() {}, false, err
		}
	}
	return src, closeSrc, true, nil
}

// stopCore stops core's unit and waits until it is not active.
func (o *Ops) stopCore(ctx context.Context) error {
	if _, code, err := o.exec(ctx, binSystemctl, "stop", o.cfg.CoreUnit); err != nil {
		return fmt.Errorf("ops: systemctl stop: %w", err)
	} else if code != 0 {
		return fmt.Errorf("ops: systemctl stop exited %d", code)
	}
	// Real time, not Deps.Now: the injected clock only stamps records and may stand still in tests.
	wait, cancel := context.WithTimeout(ctx, o.d.CoreWait)
	defer cancel()
	for o.coreActive(wait) {
		if !sleepCtx(wait, o.d.CorePoll) {
			return errors.New("ops: core did not stop")
		}
	}
	if wait.Err() != nil { // the last probe failed because time ran out, not because core stopped
		return errors.New("ops: core did not stop")
	}
	return nil
}

// startCoreHealthy starts core's unit and waits until it is active and stays active for the settle time.
func (o *Ops) startCoreHealthy(ctx context.Context) error {
	o.clearStartLimit(ctx, o.cfg.CoreUnit)
	if _, code, err := o.exec(ctx, binSystemctl, "start", o.cfg.CoreUnit); err != nil {
		return fmt.Errorf("ops: systemctl start: %w", err)
	} else if code != 0 {
		return fmt.Errorf("ops: systemctl start exited %d", code)
	}
	wait, cancel := context.WithTimeout(ctx, o.d.CoreWait)
	defer cancel()
	for !o.coreActive(wait) {
		if !sleepCtx(wait, o.d.CorePoll) {
			return errors.New("ops: core did not become active")
		}
	}
	if !sleepCtx(ctx, o.d.HealthSettle) || !o.coreActive(ctx) {
		return errors.New("ops: core did not stay active")
	}
	return nil
}

func (o *Ops) startCoreBestEffort(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	o.clearStartLimit(ctx, o.cfg.CoreUnit)
	_, _, _ = o.exec(ctx, binSystemctl, "start", o.cfg.CoreUnit)
}

// recoverRestore runs at host start-up, before READY. restore.json means a restore was cut short (the host died):
//   - stopping: nothing of core's data was touched; core is started after READY.
//   - swapping: the restore was not seen through, so it is undone: core is stopped and the files set aside are
//     renamed back now (file work only; a failure keeps the marker and the retry loop goes on after READY), core is
//     started after READY.
//   - back: the files are in place; core is started after READY.
//   - packing: core runs (or will run) on the restored data; the pre_restore backup is packed after READY.
//
// Until core is started the marker says back, so a host that dies again still starts it.
//
// Core's unit is After=vedette-host, so it is never started from here (a synchronous start would wait for this very
// start); stopping it does not wait. Every outcome is audited.
func (o *Ops) recoverRestore(ctx context.Context) {
	m, ok := o.loadMarker(ctx)
	if !ok {
		return
	}
	if o.cfg.CoreUnit == "" {
		o.removeMarker()
		return
	}
	detail := map[string]any{"backup_id": m.BackupID, "run_id": m.RunID, "phase": m.Phase}
	switch m.Phase {
	case restorePacking:
		o.setRestoreAfterReady(&m, false)
		return
	case restoreSwapping:
		rctx, cancel := context.WithTimeout(ctx, o.d.CoreWait+time.Minute)
		err := o.stopCore(rctx)
		cancel()
		if err == nil {
			err = o.putAsideFilesBack(m)
		}
		if err != nil {
			o.log.ErrorContext(ctx, "could not recover an interrupted restore", "error", err.Error())
			detail["aside"] = m.Aside
			o.note(api.CmdBackupRestore, "restore_recovery_failed", detail)
			if errors.Is(err, errUnrecoverable) {
				o.removeMarker()
			}
			return
		}
		detail["action"] = "reverted"
	case restoreBack:
		detail["action"] = "start_core"
	default:
		detail["action"] = "none"
	}
	// The files are core's own: the marker says back until core is started after READY (a host that dies before
	// that starts it at its next start).
	o.markBack(m)
	o.setRestoreAfterReady(nil, true)
	o.note(api.CmdBackupRestore, "restore_interrupted", detail)
}

// setRestoreAfterReady leaves to AfterReady what a restore the host died in still needs: core started, or the
// pre_restore backup packed (the marker stays until it is).
func (o *Ops) setRestoreAfterReady(pack *restoreMarker, start bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.restorePack, o.restoreStart = pack, start
}

// finishRestoreAfterReady is the part of recoverRestore that needs the host READY, under the write lock like a run
// (retried while a command holds it): start core, or pack the pre_restore backup and remove the marker.
func (o *Ops) finishRestoreAfterReady(ctx context.Context, l Locker) {
	o.mu.Lock()
	pack, start := o.restorePack, o.restoreStart
	o.restorePack, o.restoreStart = nil, false
	o.mu.Unlock()
	if pack == nil && !start {
		return
	}
	give := time.Now().Add(afterReadyGiveUp)
	for ctx.Err() == nil {
		err := l.WithWriteLock(ctx, func(ctx context.Context) {
			if start {
				sctx, cancel := context.WithTimeout(ctx, o.d.CoreWait+o.d.HealthSettle+time.Minute)
				if err := o.startCoreHealthy(sctx); err != nil {
					o.log.ErrorContext(ctx, "core did not start again after an interrupted restore", "error", err.Error())
					o.note(api.CmdBackupRestore, "restore_recovery_failed", map[string]any{"action": "start_core"})
				}
				cancel()
				if m, ok := o.loadMarker(ctx); ok && m.Phase == restoreBack {
					o.removeMarker()
				}
			}
			if pack != nil {
				id := o.packPreRestore(ctx, nil, *pack, nil)
				o.removeMarker()
				o.note(api.CmdBackupRestore, "restore_interrupted", map[string]any{"backup_id": pack.BackupID, "run_id": pack.RunID, "phase": pack.Phase, "action": "packed", "pre_restore_backup_id": id})
			}
		})
		if !errors.Is(err, server.ErrWriteBusy) {
			if err != nil {
				o.log.ErrorContext(ctx, "could not take the write lock to finish an interrupted restore", "error", err.Error())
			}
			return
		}
		if time.Now().After(give) || !o.d.Sleep(ctx, afterReadyRetry) {
			return
		}
	}
}
