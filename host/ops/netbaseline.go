package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The record of the box's network files (the baseline). Once the box has agreed that Vedette manages its network (consent version
// netConsentMgmtV), the first host start records every network file of every tool, byte for byte, with a copy kept in the host's
// state: <state>/net/baseline.json and <state>/net/baseline/<sha>. It is only read from the box: nothing is written outside the host's
// state, nothing runs. GET state/net compares the files with it (management.changed); a person may write the recorded files back
// (net.recorded_restore, keeping a copy of what it replaces) or record the files as they are now (net.recorded_keep).
//
// The copies may hold secrets (a Wi-Fi or 802.1X password in a NetworkManager profile): they are 0600 in the host's state, and no
// byte of them goes into an API body, a log line or an audit row (paths, change kinds and set digests only).

const (
	baselineName      = "baseline.json"
	baselineCopies    = "baseline"          // <state>/net/baseline/<sha>
	baselineReplaced  = "baseline/replaced" // <state>/net/baseline/replaced/<run>/<sha> + index.json: what each Restore replaced
	baselineMax       = 256 << 10
	baselineMaxFiles  = 64
	baselineMaxFile   = 64 << 10
	baselineMaxTotal  = 1 << 20
	baselineHashLimit = 16 << 20 // a file larger than this is recorded without a hash: the record is truncated
	baselineKeepRepl  = 10       // Restore runs whose copies are kept (each keeps a copy of every file it replaced or removed)
	// netConsentMgmtV is the consent version that covers the management of the box's own connection: the baseline, Restore and Keep.
	// The SPAN behaviours need only netConsentV.
	netConsentMgmtV = 2
)

// baselineSource is a place the record reads: a folder (every regular file in it, or those with Suffix) or one file.
type baselineSource struct {
	Dir         string // relative to the root
	File        string // one file of Dir; "" = every file
	Suffix      string
	RuntimeOnly bool // in /run: recorded and reported, never restored
	Cloud       bool // cloud-init config: only files that set network:, never restored
}

func (o *Ops) baselineSources() []baselineSource {
	var out []baselineSource
	for _, d := range append([]string{netplanEtcDir}, o.netplanLibDirs()...) {
		out = append(out, baselineSource{Dir: d, Suffix: ".yaml", RuntimeOnly: d == netplanRunDir})
	}
	return append(out,
		baselineSource{Dir: "etc/NetworkManager", File: "NetworkManager.conf"},
		baselineSource{Dir: "etc/NetworkManager/conf.d"},
		baselineSource{Dir: "etc/NetworkManager/system-connections"},
		baselineSource{Dir: nmRuntimeDir, RuntimeOnly: true},
		baselineSource{Dir: "etc/network", File: "interfaces"},
		baselineSource{Dir: "etc/network/interfaces.d"},
		baselineSource{Dir: spanNetDir},
		baselineSource{Dir: cloudDirRel, Suffix: ".cfg", Cloud: true},
	)
}

// hostOwnNetFiles are the files the host writes itself (INV-8): never part of the record.
var hostOwnNetFiles = []string{
	"/" + netplanEtcDir + "/" + netplanName, "/" + netplanRunDir + "/" + netplanName,
	"/" + spanNetDir + "/" + spanNetName, "/" + spanNetDir + "/" + companionName,
	"/etc/NetworkManager/system-connections/vedette-span.nmconnection", nmKeepFile, "/" + nmConfDir + "/" + nmSpanKeepName,
	"/" + cloudDirRel + "/" + cloudFileName,
}

var (
	hostHeaderRE = regexp.MustCompile(`\A# Written by vedette-host\.`)
	// nmSpanNameRE is the connection name NetworkManager keeps when Ubuntu's NetworkManager moves the host's SPAN profile into
	// /etc/netplan/90-NM-<uuid>.yaml (it writes no header there).
	nmSpanNameRE = regexp.MustCompile(`(?m)^\s*name:\s*"?vedette-span"?\s*$`)
)

// baselineFile is one recorded file. SHA is "" for an entry that is not a regular file (a link, a folder) or too large to hash;
// Copied says whether its bytes are in <state>/net/baseline/<sha>.
type baselineFile struct {
	Path        string `json:"path"`
	SHA         string `json:"sha"`
	Size        int64  `json:"size"`
	Mode        uint32 `json:"mode"`
	UID         int    `json:"uid"`
	GID         int    `json:"gid"`
	RuntimeOnly bool   `json:"runtime_only,omitempty"`
	Cloud       bool   `json:"cloud,omitempty"`
	Copied      bool   `json:"copied"`
}

// baselineMgmt is the box's own connection when the record was made (or first had one): what Restore needs the box to run still.
type baselineMgmt struct {
	MAC     string `json:"mac"`
	Iface   string `json:"iface"`
	Addr    string `json:"addr"` // IPv4 address/prefix
	Dynamic bool   `json:"dynamic"`
	Gateway string `json:"gateway"`
}

type netBaseline struct {
	V         int            `json:"v"`
	ConsentV  int            `json:"consent_v"`
	At        string         `json:"at"`
	Via       string         `json:"via"` // start or keep
	Files     []baselineFile `json:"files"`
	Truncated bool           `json:"truncated"`
	Mgmt      *baselineMgmt  `json:"mgmt"`
}

const (
	baselineViaStart = "start"
	baselineViaKeep  = "keep"
)

// --- reading the box ------------------------------------------------------------------------------

// scannedFile is a file as the box has it now, with its bytes when they are small enough to copy.
type scannedFile struct {
	baselineFile
	data []byte
}

// hashMemo keeps the sha of a file by (size, modification time, inode), so a look every few seconds does not read every file again.
type hashMemo struct {
	mu sync.Mutex
	m  map[string]hashMemoEntry
}

type hashMemoEntry struct {
	size, mtime int64
	ino         uint64
	sha         string
}

// scanNetFiles reads every network file the record covers, sorted by path. withData keeps the bytes of the files that fit the caps.
// It reports truncated when there are more files than the cap or a file could not be hashed. It never follows a link.
func (o *Ops) scanNetFiles(withData bool) ([]scannedFile, bool) {
	var out []scannedFile
	truncated := false
	excluded := o.baselineExcluded()
	var defs map[string]bool // netplan's definitions, read once the runtime folder holds a twin
	for _, src := range o.baselineSources() {
		r, err := os.OpenRoot(o.path(src.Dir))
		if err != nil {
			continue
		}
		ents, err := readDirIn(r)
		if err != nil {
			_ = r.Close()
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if (src.File != "" && n != src.File) || !strings.HasSuffix(n, src.Suffix) || strings.HasPrefix(n, ".tmp-") {
				continue
			}
			p := "/" + src.Dir + "/" + n
			if slices.Contains(hostOwnNetFiles, p) || (excluded[p] && !withData) {
				continue
			}
			if src.Dir == nmRuntimeDir && strings.HasPrefix(n, netplanTwinPrefix) {
				if defs == nil {
					defs = o.netplanDefs()
				}
				if isNetplanTwin(n, defs) {
					continue
				}
			}
			if e.IsDir() {
				continue
			}
			f, ok := o.scanOne(r, src, p, n, withData)
			if !ok {
				continue
			}
			if excluded[p] && f.data != nil {
				// A file of an ifupdown take-over is recorded as the host gives it back (the marker stripped, byte for byte what its
				// release writes): the compare leaves it out while the host holds it, and matches it again after the release.
				f.data = givenBack(f.data)
				f.SHA = shaHex(f.data)
			}
			if len(out) >= baselineMaxFiles {
				truncated = true
				break
			}
			if f.SHA == "" && f.Mode&uint32(fs.ModeType) == 0 {
				truncated = true
			}
			out = append(out, f)
		}
		_ = r.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, truncated
}

// scanOne reads one entry. ok is false for an entry the record skips: a file of the host's own (its header), a cloud-init file that
// does not set the network, the host's SPAN profile that NetworkManager moved into netplan.
func (o *Ops) scanOne(r *os.Root, src baselineSource, p, name string, withData bool) (scannedFile, bool) {
	st, err := r.Lstat(name)
	if err != nil {
		return scannedFile{}, false
	}
	f := scannedFile{baselineFile: baselineFile{Path: p, Size: st.Size(), Mode: uint32(st.Mode()), RuntimeOnly: src.RuntimeOnly, Cloud: src.Cloud}}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		f.UID, f.GID = int(sys.Uid), int(sys.Gid)
	}
	if !st.Mode().IsRegular() {
		return f, !src.Cloud // a link or another entry is recorded as such (no hash, never restored)
	}
	// A file read before with the same size, time and inode was a file of the record then (the exclusions were decided on its bytes):
	// its hash is reused. Its bytes are read again only when the caller keeps them.
	if sha, ok := o.memoSHA(p, st); ok && !withData {
		f.SHA = sha
	} else {
		b, fst := readNoFollow(r, name, baselineHashLimit)
		if fst != fileOK {
			return f, true // too large or gone in between: recorded without a hash
		}
		if hostHeaderRE.Match(b) || (src.Cloud && !cloudNetworkKeyRE.Match(b)) || o.isMovedSpanProfile(name, b) ||
			(strings.HasSuffix(src.Dir, "/system-connections") && o.isVedetteNMProfile(b)) || (src.Dir == nmRuntimeDir && nmGeneratedProfile(b)) {
			return scannedFile{}, false
		}
		f.SHA = shaHex(b)
		o.memoPut(p, st, f.SHA)
		if withData {
			f.data = b
		}
	}
	return f, true
}

func (o *Ops) memoSHA(p string, st os.FileInfo) (string, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	o.hashes.mu.Lock()
	defer o.hashes.mu.Unlock()
	e, ok := o.hashes.m[p]
	if !ok || e.size != st.Size() || e.mtime != st.ModTime().UnixNano() || e.ino != sys.Ino {
		return "", false
	}
	return e.sha, true
}

func (o *Ops) memoPut(p string, st os.FileInfo, sha string) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	o.hashes.mu.Lock()
	defer o.hashes.mu.Unlock()
	if o.hashes.m == nil || len(o.hashes.m) > 4*baselineMaxFiles {
		o.hashes.m = map[string]hashMemoEntry{}
	}
	o.hashes.m[p] = hashMemoEntry{size: st.Size(), mtime: st.ModTime().UnixNano(), ino: sys.Ino, sha: sha}
}

// isMovedSpanProfile says whether a netplan file is the host's own SPAN profile that Ubuntu's NetworkManager moved into netplan
// (90-NM-<uuid>.yaml, no header): the connection name is vedette-span and it matches a card the host keeps as the SPAN card.
func (o *Ops) isMovedSpanProfile(name string, b []byte) bool {
	if !strings.HasPrefix(name, "90-NM-") || !nmSpanNameRE.Match(b) {
		return false
	}
	in, st := o.readSpanIntent()
	if st != intentOK {
		return false
	}
	text := strings.ToLower(string(b))
	return slices.ContainsFunc(in.Spans, func(s intentSpan) bool { return validMAC(s.MAC) && strings.Contains(text, strings.ToLower(s.MAC)) })
}

// vedetteLinkRE is a link Vedette creates on the box: the containers' bridge, a decoy's link.
var vedetteLinkRE = regexp.MustCompile(`^(` + fwdBridge + `|` + linkNamePre + `[0-9a-f]{8})$`)

// isVedetteNMProfile says whether a NetworkManager keyfile (in /etc or /run) is a profile of an object Vedette created, never a
// person's setting: the one NetworkManager keeps for a link of Vedette's (interface-name vedette0, the podman bridge install.sh
// names, or a decoy's vdh<8 hex>), or the host's SPAN profile wherever it is kept (connection id vedette-span on a card the host
// keeps as the SPAN card: the keyfile the host writes, or the runtime twin netplan generates once NetworkManager moved it into
// /etc/netplan/90-NM-<uuid>.yaml). A profile called vedette-span on another card is the person's.
func (o *Ops) isVedetteNMProfile(b []byte) bool {
	section, id, iface, mac := "", "", "", ""
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch section + "." + strings.TrimSpace(k) {
		case "connection.id":
			id = strings.TrimSpace(v)
		case "connection.interface-name":
			iface = strings.TrimSpace(v)
		case "ethernet.mac-address":
			mac = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if iface != "" && vedetteLinkRE.MatchString(iface) {
		return true
	}
	if id != nmProfile || !validMAC(mac) {
		return false
	}
	in, st := o.readSpanIntent()
	return st == intentOK && slices.ContainsFunc(in.Spans, func(s intentSpan) bool { return strings.ToLower(s.MAC) == mac })
}

// nmRuntimeDir is where NetworkManager keeps the profiles it holds in memory, and where netplan writes the profiles it generates.
const nmRuntimeDir = "run/NetworkManager/system-connections"

// netplanTwinPrefix starts the name of a profile netplan generates for NetworkManager: netplan-<id>.nmconnection, or
// netplan-<id>-<SSID>.nmconnection for a Wi-Fi network, <id> being the definition in the netplan file.
const netplanTwinPrefix = "netplan-"

// nmGeneratedProfile says whether a profile in NetworkManager's runtime folder is one NetworkManager makes up itself, never a
// person's setting: the loopback profile it generates at every start (with a new uuid each time), or one it marks as its own
// ([.nmmeta] nm-generated: the "Wired connection 1" it makes for a card no profile covers; external: one that only describes what
// another program set up). A person's change to such a profile is saved in /etc/NetworkManager/system-connections, which the record
// covers.
func nmGeneratedProfile(b []byte) bool {
	section := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case section == "connection" && k == "type" && v == "loopback":
			return true
		case section == ".nmmeta" && (k == "nm-generated" || k == "external") && v == "true":
			return true
		}
	}
	return false
}

// isNetplanTwin says whether a file of NetworkManager's runtime folder is the profile netplan generated from a definition (defs) of
// a netplan file the record covers: it is made from that file, so a change of the setting shows on the file (the twin of a file the
// host wrote or took over changes with it, and is never the person's change).
func isNetplanTwin(name string, defs map[string]bool) bool {
	stem, ok := strings.CutSuffix(strings.TrimPrefix(name, netplanTwinPrefix), ".nmconnection")
	if !ok || !strings.HasPrefix(name, netplanTwinPrefix) {
		return false
	}
	for id := range defs {
		if stem == id || strings.HasPrefix(stem, id+"-") {
			return true
		}
	}
	return false
}

// netplanDefs are the ids of the definitions (network: <kind>: <id>:) in the netplan files of every folder the record covers,
// the host's own file included. A file that cannot be read adds none.
func (o *Ops) netplanDefs() map[string]bool {
	out := map[string]bool{}
	for _, rel := range append([]string{netplanEtcDir}, o.netplanLibDirs()...) {
		names, _ := o.netplanYAMLs(rel)
		for _, n := range names {
			b, st := o.readNoFollowIn(rel, n, maxNetplan)
			if st != fileOK {
				continue
			}
			var doc struct {
				Network map[string]yaml.Node `yaml:"network"`
			}
			if yaml.Unmarshal(b, &doc) != nil {
				continue
			}
			for _, kind := range doc.Network {
				if kind.Kind != yaml.MappingNode {
					continue
				}
				for i := 0; i+1 < len(kind.Content); i += 2 {
					if id := kind.Content[i].Value; id != "" {
						out[id] = true
					}
				}
			}
		}
	}
	return out
}

// derivedRecorded says whether a file of the record is one the compare leaves out now (nmGeneratedProfile, isNetplanTwin): a
// record made before this rule holds them, and they never count as a change either way.
func (o *Ops) derivedRecorded(f baselineFile, defs func() map[string]bool) bool {
	dir, name := path.Split(f.Path)
	if dir != "/"+nmRuntimeDir+"/" {
		return false
	}
	if strings.HasPrefix(name, netplanTwinPrefix) && isNetplanTwin(name, defs()) {
		return true
	}
	if !f.Copied || f.SHA == "" {
		return false
	}
	r, err := os.OpenRoot(o.baselineDir())
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, f.SHA, baselineMaxFile)
	return st == fileOK && nmGeneratedProfile(b)
}

// baselineExcluded are the files of an ifupdown take-over (net-own.json taken): the host's own edit, put back by its own path.
func (o *Ops) baselineExcluded() map[string]bool {
	out := map[string]bool{}
	n, st := o.readNetOwn()
	if st != intentOK {
		return out
	}
	for _, raw := range n.Taken {
		var it takenItem
		if json.Unmarshal(raw, &it) == nil && strings.HasPrefix(it.File, "/") {
			out[path.Clean(it.File)] = true
		}
	}
	return out
}

// recordedFiles are the files of the record the compare uses: without the files the host has taken over since (net-own.json
// taken), which the current scan leaves out too. Once the host gives such a file back it is compared with the record again.
func (o *Ops) recordedFiles(bl netBaseline) []baselineFile {
	excluded := o.baselineExcluded()
	var defs map[string]bool
	lazyDefs := func() map[string]bool {
		if defs == nil {
			defs = o.netplanDefs()
		}
		return defs
	}
	out := make([]baselineFile, 0, len(bl.Files))
	for _, f := range bl.Files {
		if !excluded[f.Path] && !o.derivedRecorded(f, lazyDefs) {
			out = append(out, f)
		}
	}
	return out
}

// givenBack is a file of an ifupdown take-over as the host's release puts it back: the marker stripped from every line.
func givenBack(b []byte) []byte {
	lines := strings.SplitAfter(string(b), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, ifupTakenPrefix)
	}
	return []byte(strings.Join(lines, ""))
}

// setDigest is the digest of a set of files: their paths and hashes, sorted. It names the set without a byte of any file.
// The type bits of the mode are part of it: a regular file that became a link changes the digest even when neither has a hash.
func setDigest(files []baselineFile) string {
	h := sha256.New()
	for _, f := range files {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%o\n", f.Path, f.SHA, f.Mode&uint32(fs.ModeType)) // a hash never fails to write
	}
	return hex.EncodeToString(h.Sum(nil))
}

// --- the record -----------------------------------------------------------------------------------

func (o *Ops) baselineDir() string { return filepath.Join(o.pendingDir(), baselineCopies) }

// loadBaseline reads <state>/net/baseline.json: a link, a file that is not the host's, an unknown version or broken JSON is "none".
func (o *Ops) loadBaseline() (netBaseline, bool) {
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return netBaseline{}, false
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, baselineName, baselineMax)
	if st != fileOK {
		return netBaseline{}, false
	}
	var bl netBaseline
	if json.Unmarshal(b, &bl) != nil || bl.V != 1 || len(bl.Files) > baselineMaxFiles {
		return netBaseline{}, false
	}
	for _, f := range bl.Files {
		if !strings.HasPrefix(f.Path, "/") || path.Clean(f.Path) != f.Path || (f.SHA != "" && !shaRE.MatchString(f.SHA)) {
			return netBaseline{}, false
		}
	}
	return bl, true
}

// readDirIn lists the folder r is open on, through its descriptor.
func readDirIn(r *os.Root) ([]os.DirEntry, error) {
	d, err := r.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.ReadDir(-1)
}

// stateSubdir makes <state>/net/<rel> (0700) when absent and returns its path.
func (o *Ops) stateSubdir(rel string) (string, error) {
	p := filepath.Join(o.pendingDir(), rel)
	return p, os.MkdirAll(p, 0o700)
}

// saveBaseline writes the copies first, then the record (0600, atomic), then drops copies no record names.
func (o *Ops) saveBaseline(bl netBaseline, files []scannedFile) error {
	dir, err := o.stateSubdir(baselineCopies)
	if err != nil {
		return err
	}
	return o.saveBaselineIn(dir, bl, files)
}

func (o *Ops) saveBaselineIn(dir string, bl netBaseline, files []scannedFile) error {
	cr, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = cr.Close() }()
	total := 0
	keep := map[string]bool{}
	for i, f := range files {
		bl.Files[i].Copied = false
		if f.SHA == "" || f.data == nil || len(f.data) > baselineMaxFile || total+len(f.data) > baselineMaxTotal {
			if f.SHA != "" && f.Mode&uint32(fs.ModeType) == 0 {
				bl.Truncated = true
			}
			continue
		}
		total += len(f.data)
		if _, err := cr.Lstat(f.SHA); err != nil {
			if err := writeAtomicIn(cr, f.SHA, f.data, 0o600); err != nil {
				return err
			}
		}
		bl.Files[i].Copied = true
		keep[f.SHA] = true
	}
	b, err := json.Marshal(bl)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(o.pendingDir())
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := writeAtomicIn(r, baselineName, b, 0o600); err != nil {
		return err
	}
	if ents, err := readDirIn(cr); err == nil {
		for _, e := range ents {
			if e.Type().IsRegular() && shaRE.MatchString(e.Name()) && !keep[e.Name()] {
				_ = cr.Remove(e.Name())
			}
		}
	}
	return nil
}

// newBaseline records the files as they are now.
func (o *Ops) newBaseline(via string, consentV int) (netBaseline, []scannedFile) {
	files, truncated := o.scanNetFiles(true)
	bl := netBaseline{V: 1, ConsentV: consentV, At: o.d.Now().UTC().Format(time.RFC3339), Via: via, Truncated: truncated, Files: make([]baselineFile, len(files))}
	for i, f := range files {
		bl.Files[i] = f.baselineFile
	}
	bl.Mgmt = o.connectionNow()
	return bl, files
}

// recordBaselineAtStart is the step of Start after the consent step: the first start with the consent of version netConsentMgmtV
// records the files. It only reads the box; a failure or a panic is logged and skipped, and the host starts as ever.
func (o *Ops) recordBaselineAtStart(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			o.log.ErrorContext(ctx, "the record of the network files failed; the host starts without it", "panic", fmt.Sprint(p))
		}
	}()
	n, st := o.readNetOwn()
	if st != intentOK || n.Consent == nil || n.Consent.V < netConsentMgmtV {
		return
	}
	if _, ok := o.loadBaseline(); ok {
		return
	}
	if _, err := os.Lstat(filepath.Join(o.pendingDir(), baselineName)); err == nil {
		o.log.WarnContext(ctx, "net/baseline.json is not a record this host reads; it is left as it is")
		return
	}
	bl, files := o.newBaseline(baselineViaStart, n.Consent.V)
	if err := o.saveBaseline(bl, files); err != nil {
		o.log.WarnContext(ctx, "could not record the network files", "error", err.Error())
		return
	}
	o.log.InfoContext(ctx, "recorded the network files", "files", len(bl.Files), "truncated", bl.Truncated)
}

// fillBaselineMgmt gives a record made before the box had its connection (a slow lease at boot) the connection, once: the SPAN
// upkeep calls it at every look.
func (o *Ops) fillBaselineMgmt() {
	bl, ok := o.loadBaseline()
	if !ok || bl.Mgmt != nil {
		return
	}
	if m := o.connectionNow(); m != nil {
		o.recMu.Lock()
		defer o.recMu.Unlock()
		cur, ok := o.loadBaseline()
		if !ok || cur.At != bl.At || cur.Mgmt != nil {
			return
		}
		cur.Mgmt = m
		b, err := json.Marshal(cur)
		if err != nil {
			return
		}
		if r, err := os.OpenRoot(o.pendingDir()); err == nil {
			_ = writeAtomicIn(r, baselineName, b, 0o600)
			_ = r.Close()
		}
	}
}

// connectionNow is the card of the IPv4 default route with its IPv4 address and gateway; nil without a default route.
func (o *Ops) connectionNow() *baselineMgmt {
	route := o.defaultRoute()
	if route == nil || route.Iface == "" {
		return nil
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return nil
	}
	i := slices.IndexFunc(ifaces, func(h HostIface) bool { return h.Name == route.Iface })
	if i < 0 {
		return nil
	}
	h := ifaces[i]
	m := &baselineMgmt{MAC: cardMAC(ifaces, h.Name), Iface: h.Name, Gateway: route.Gateway}
	for _, p := range h.Addrs {
		if p.Addr().Is4() && unicast4(p.Addr()) {
			m.Addr = p.String()
			m.Dynamic = slices.Contains(h.Dynamic, p)
			break
		}
	}
	if m.Addr == "" || !validMAC(m.MAC) {
		return nil
	}
	return m
}

// runsBaselineMgmt says whether the box still runs the recorded connection: the same card (by address) with the same IPv4 address,
// lease or not, and the same gateway.
func (o *Ops) runsBaselineMgmt(m *baselineMgmt) bool {
	now := o.connectionNow()
	return m != nil && now != nil && *now == *m
}

// --- the comparison (GET state/net) -----------------------------------------------------------------

// Why Restore is not offered (NetChanged.Why).
const (
	changedWhyTruncated = "truncated"       // the record holds files without a copy: it cannot write them back
	changedWhyRuntime   = "runtime_differs" // the box already runs other settings than the recorded ones
	changedWhyNoMgmt    = "no_connection"   // the record has no connection to compare with yet
	changedWhyKeepOnly  = "keep_only"       // only files Restore never writes changed (cloud-init, /run)
	changedWhyLeft      = "left"            // the leave marker
	changedWhyPending   = "pending"         // a network change waits for confirmation
	changedWhyState     = "state"           // the host's own file sets the network: its own drift and Restore apply
)

// netChanged compares the network files with the record. Null without a record, or when nothing changed.
func (o *Ops) netChanged(state string) *api.NetChanged {
	bl, ok := o.loadBaseline()
	if !ok {
		return nil
	}
	now, truncatedNow := o.scanNetFiles(false)
	cur := make([]baselineFile, len(now))
	for i, f := range now {
		cur[i] = f.baselineFile
	}
	recorded := o.recordedFiles(bl)
	expected, found := setDigest(recorded), setDigest(cur)
	if expected == found && (!truncatedNow || bl.Truncated) {
		return nil
	}
	c := &api.NetChanged{Files: []api.NetChangedFile{}, Expected: expected, Found: found}
	byPath := map[string]baselineFile{}
	for _, f := range cur {
		byPath[f.Path] = f
	}
	writable := 0
	for _, f := range recorded {
		n, there := byPath[f.Path]
		delete(byPath, f.Path)
		switch {
		case !there:
			c.Files = append(c.Files, api.NetChangedFile{Path: f.Path, Change: api.NetChangedMissing, Restore: restoreAction(f, api.NetRestoreWriteBack)})
		case n.SHA != f.SHA || n.Mode&uint32(fs.ModeType) != f.Mode&uint32(fs.ModeType):
			c.Files = append(c.Files, api.NetChangedFile{Path: f.Path, Change: api.NetChangedEdited, Restore: restoreAction(f, api.NetRestoreWriteBack)})
		}
	}
	for _, n := range cur {
		if _, ok := byPath[n.Path]; ok {
			c.Files = append(c.Files, api.NetChangedFile{Path: n.Path, Change: api.NetChangedNew, Restore: restoreAction(n, api.NetRestoreRemove)})
		}
	}
	sort.Slice(c.Files, func(i, j int) bool { return c.Files[i].Path < c.Files[j].Path })
	for _, f := range c.Files {
		if f.Restore != api.NetRestoreKeep {
			writable++
		}
	}
	switch {
	case state == api.NetManagementLeft:
		c.Why = changedWhyLeft
	case state != api.NetManagementRecorded && state != api.NetManagementTool:
		c.Why = changedWhyState
	case o.netPending():
		c.Why = changedWhyPending
	case bl.Truncated || truncatedNow:
		c.Why = changedWhyTruncated
	case writable == 0:
		c.Why = changedWhyKeepOnly
	case bl.Mgmt == nil:
		c.Why = changedWhyNoMgmt
	case !o.runsBaselineMgmt(bl.Mgmt):
		c.Why = changedWhyRuntime
	}
	c.Restorable = c.Why == ""
	return c
}

// restoreAction is what Restore does to a changed file: never anything to a cloud-init file, a file in /run or an entry that is not
// a regular file with a copy.
func restoreAction(f baselineFile, want string) string {
	switch {
	case f.Cloud || f.RuntimeOnly || f.Mode&uint32(fs.ModeType) != 0:
		return api.NetRestoreKeep
	case want == api.NetRestoreWriteBack && (!f.Copied || f.SHA == ""):
		return api.NetRestoreKeep
	}
	return want
}

// netRecordView is NetManagement.Record: null without a record.
func (o *Ops) netRecordView() *api.NetRecord {
	bl, ok := o.loadBaseline()
	if !ok {
		return nil
	}
	return &api.NetRecord{At: bl.At, Files: len(bl.Files), Truncated: bl.Truncated, Connection: bl.Mgmt != nil}
}

// --- net.recorded_restore and net.recorded_keep -------------------------------------------------------

func (o *Ops) cmdNetRecordedRestore() server.Command {
	return server.Define(server.Spec[api.NetRecordedArgs]{
		Name: api.CmdNetRecordedRestore, Write: true, Timeout: 60 * time.Second,
		Validate: validRecordedArgs(true),
		Check:    o.checkRecordedRestore,
		Run:      o.runRecordedRestore,
	})
}

func (o *Ops) cmdNetRecordedKeep() server.Command {
	return server.Define(server.Spec[api.NetRecordedArgs]{
		Name: api.CmdNetRecordedKeep, Write: true, Timeout: 60 * time.Second,
		Validate: validRecordedArgs(false),
		Check:    o.checkRecordedKeep,
		Run:      o.runRecordedKeep,
	})
}

func validRecordedArgs(needExpected bool) func(*api.NetRecordedArgs) error {
	return func(a *api.NetRecordedArgs) error {
		if (needExpected || a.Expected != "") && !shaRE.MatchString(a.Expected) {
			return server.Invalid("expected", "must be a sha256")
		}
		if !shaRE.MatchString(a.Found) {
			return server.Invalid("found", "must be a sha256")
		}
		return nil
	}
}

// recordedCheck is what both commands need: consent, no change waiting, the record and the files as the caller saw them.
func (o *Ops) recordedCheck(a api.NetRecordedArgs) (*api.NetChanged, error) {
	if o.netPending() || o.rebootScheduledAfterRevert() {
		return nil, refuse409(api.CodePendingConfirm, "A network change is waiting for confirmation or the box is about to restart.")
	}
	if o.leaveMarked() {
		return nil, refuse412(api.CodeNetBackendUnsupported, "This machine carries /"+leaveMarker+" (a test machine): Vedette does not change its network files.")
	}
	n, st := o.readNetOwn()
	if st != intentOK || n.Consent == nil || n.Consent.V < netConsentMgmtV {
		return nil, refuse412(api.CodeNetRecordChanged, "This box has not agreed that Vedette manages its network. Run install.sh to let it.")
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		return nil, errors.New("ops: list the interfaces: " + err.Error())
	}
	u, _ := o.netBackend()
	state := o.netManagement(ifaces, u).State
	if state != api.NetManagementRecorded && state != api.NetManagementTool {
		return nil, refuse412(api.CodeNetBackendUnsupported, "Vedette's own network file sets this box's network: its own record applies.")
	}
	c := o.netChanged(state)
	if bl, ok := o.loadBaseline(); !ok || (a.Expected != "" && setDigest(o.recordedFiles(bl)) != a.Expected) {
		return nil, refuse412(api.CodeNetRecordChanged, "The settings Vedette recorded for this box changed since you opened this page. Reload the page and look again.")
	}
	if c == nil || c.Found != a.Found {
		return nil, refuse412(api.CodeNetFileChanged, "The network files changed since you opened this page. Reload the page and look again.")
	}
	return c, nil
}

func (o *Ops) checkRecordedRestore(_ context.Context, a api.NetRecordedArgs) error {
	c, err := o.recordedCheck(a)
	if err != nil {
		return err
	}
	if !c.Restorable {
		return refuse412(api.CodeNetRestoreRuntimeDiffers, restoreRefusal(c.Why))
	}
	return nil
}

func restoreRefusal(why string) string {
	switch why {
	case changedWhyTruncated:
		return "Vedette did not keep a copy of every recorded file, so it cannot write them back. Keep the files as they are, or change them on the box."
	case changedWhyKeepOnly:
		return "Only files Vedette never writes back changed (cloud-init settings, files in /run). Keep them as they are."
	case changedWhyNoMgmt:
		return "Vedette has not seen this box's connection since it recorded the files, so it will not write them back."
	}
	return "The box already runs the changed settings, so Vedette will not write the old ones back."
}

func (o *Ops) checkRecordedKeep(_ context.Context, a api.NetRecordedArgs) error {
	_, err := o.recordedCheck(a)
	return err
}

// runRecordedRestore writes the recorded files back and removes the files that are new since the record, each after a copy of what
// is there now went to <state>/net/baseline/replaced/<sha>. Files Restore never writes (cloud-init, /run, links) are left as they are.
// Nothing is applied or restarted: the box uses the files from its next start.
func (o *Ops) runRecordedRestore(ctx context.Context, rc *server.RunContext, a api.NetRecordedArgs) (any, error) {
	o.recMu.Lock()
	defer o.recMu.Unlock()
	c, err := o.recordedCheck(a)
	if err != nil {
		return nil, err
	}
	bl, _ := o.loadBaseline()
	rec := map[string]baselineFile{}
	for _, f := range bl.Files {
		rec[f.Path] = f
	}
	res := api.NetRecordedResult{Files: []api.NetChangedFile{}}
	run, err := o.newReplacedRun()
	if err != nil {
		o.log.ErrorContext(ctx, "recorded restore: could not make the folder for the copies", "error", err.Error())
		return nil, fail(api.CodeNetplanApplyFailed, "Vedette could not make a place for the copies of the current files, so it changed nothing.")
	}
	defer o.pruneReplacedRuns(run.name) // the older runs past the newest baselineKeepRepl; never this one
	for _, f := range c.Files {
		if f.Restore == api.NetRestoreKeep {
			res.Files = append(res.Files, f)
			continue
		}
		dir, name := path.Split(strings.TrimPrefix(f.Path, "/"))
		dir = strings.TrimSuffix(dir, "/")
		if err := o.keepReplaced(run, dir, name, f); err != nil {
			o.log.ErrorContext(ctx, "recorded restore: could not keep a copy of the current file", "path", f.Path, "error", err.Error())
			return nil, fail(api.CodeNetplanApplyFailed, "Vedette could not keep a copy of "+f.Path+", so it changed nothing more. "+restoredSoFar(res))
		}
		switch f.Restore {
		case api.NetRestoreRemove:
			rc.Log("Removing " + f.Path + " (new since Vedette recorded the files; a copy stays on the box).")
			err = o.removeIn(dir, name)
		default:
			rc.Log("Writing back " + f.Path + ".")
			err = o.writeRecorded(dir, name, rec[f.Path])
		}
		if err != nil {
			o.log.ErrorContext(ctx, "recorded restore: a file could not be written back", "path", f.Path, "error", err.Error())
			return nil, fail(api.CodeNetplanApplyFailed, "Vedette could not write "+f.Path+" back. "+restoredSoFar(res))
		}
		res.Files = append(res.Files, f)
	}
	res.Changed = true
	o.note(api.CmdNetRecordedRestore, "network_files_restored", map[string]any{"files": len(res.Files)})
	return res, nil
}

func restoredSoFar(res api.NetRecordedResult) string {
	if len(res.Files) == 0 {
		return "Nothing was changed."
	}
	var ps []string
	for _, f := range res.Files {
		if f.Restore != api.NetRestoreKeep {
			ps = append(ps, f.Path)
		}
	}
	if len(ps) == 0 {
		return "Nothing was changed."
	}
	return "Already put back: " + strings.Join(ps, ", ") + "."
}

// writeRecorded writes the recorded copy of f at dir/name with its recorded mode, user and group.
func (o *Ops) writeRecorded(dir, name string, f baselineFile) error {
	cr, err := os.OpenRoot(o.baselineDir())
	if err != nil {
		return err
	}
	b, st := readNoFollow(cr, f.SHA, baselineMaxFile)
	_ = cr.Close()
	if st != fileOK || shaHex(b) != f.SHA {
		return errors.New("ops: the recorded copy is gone or changed")
	}
	r, err := o.netDir(dir, true)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return writeAtomicAs(r, name, b, fs.FileMode(f.Mode).Perm(), f.UID, f.GID)
}

// replacedRun is the folder of one Restore's copies, <state>/net/baseline/replaced/<UTC time>-<random>, and its index: which file each
// copy was. The uninstall carries these folders off the host's state (install.sh).
type replacedRun struct {
	name, dir string
	index     []replacedEntry
}

type replacedEntry struct {
	Path   string `json:"path"`
	SHA    string `json:"sha"`
	Change string `json:"change"` // what the file was to Restore: edited, missing (none: no copy), new
	At     string `json:"at"`
}

func (o *Ops) newReplacedRun() (*replacedRun, error) {
	id, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	name := o.d.Now().UTC().Format("20060102T150405.000000000Z") + "-" + id
	dir, err := o.stateSubdir(filepath.Join(baselineReplaced, name))
	if err != nil {
		return nil, err
	}
	return &replacedRun{name: name, dir: dir}, nil
}

// keepReplaced copies the current bytes of dir/name (when it is a regular file) into the run's folder and names it in the run's index,
// before Restore writes or removes the file.
func (o *Ops) keepReplaced(run *replacedRun, dir, name string, f api.NetChangedFile) error {
	b, there, err := o.currentBytes(dir, name)
	if err != nil || !there {
		return err
	}
	run.index = append(run.index, replacedEntry{Path: f.Path, SHA: shaHex(b), Change: f.Change, At: o.d.Now().UTC().Format(time.RFC3339)})
	return storeReplaced(run.dir, b, run.index)
}

// currentBytes reads dir/name without following a link: absent (the file or its folder) is not an error, anything that is not a
// plain file is.
func (o *Ops) currentBytes(dir, name string) ([]byte, bool, error) {
	r, err := os.OpenRoot(o.path(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = r.Close() }()
	b, st := readNoFollow(r, name, baselineHashLimit)
	switch st {
	case fileOK:
		return b, true, nil
	case fileAbsent:
		return nil, false, nil
	}
	if _, err := r.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, errors.New("ops: not a plain file")
}

// storeReplaced writes b into the run's folder by its hash, then the index (both 0600, atomic).
func storeReplaced(dir string, b []byte, index []replacedEntry) error {
	rr, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = rr.Close() }()
	if err := writeAtomicIn(rr, shaHex(b), b, 0o600); err != nil {
		return err
	}
	ib, err := json.Marshal(index)
	if err != nil {
		return err
	}
	return writeAtomicIn(rr, "index.json", ib, 0o600)
}

// pruneReplacedRuns removes the folders of all but the newest baselineKeepRepl Restore runs, never the run keep.
func (o *Ops) pruneReplacedRuns(keep string) {
	parent := filepath.Join(o.pendingDir(), baselineReplaced)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	var runs []string
	for _, e := range ents {
		if e.IsDir() && e.Name() != keep {
			runs = append(runs, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(runs))) // names start with the UTC time: newest first
	for _, n := range runs[min(len(runs), baselineKeepRepl-1):] {
		_ = os.RemoveAll(filepath.Join(parent, n))
	}
}

// runRecordedKeep records the files as they are now (host state only; no file of the box is written).
func (o *Ops) runRecordedKeep(ctx context.Context, _ *server.RunContext, a api.NetRecordedArgs) (any, error) {
	o.recMu.Lock()
	defer o.recMu.Unlock()
	if _, err := o.recordedCheck(a); err != nil {
		return nil, err
	}
	n, _ := o.readNetOwn()
	bl, files := o.newBaseline(baselineViaKeep, n.Consent.V)
	if err := o.saveBaseline(bl, files); err != nil {
		o.log.ErrorContext(ctx, "recorded keep: could not record the network files", "error", err.Error())
		return nil, fail(api.CodeNetplanApplyFailed, "Vedette could not record the files as they are now.")
	}
	o.note(api.CmdNetRecordedKeep, "network_files_kept", map[string]any{"files": len(bl.Files)})
	return api.NetRecordedResult{Changed: true, Files: []api.NetChangedFile{}}, nil
}
