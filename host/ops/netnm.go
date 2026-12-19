package ops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// The SPAN card on a box NetworkManager runs (spec 5.1). The host owns exactly one NetworkManager profile, "vedette-span", a
// keyfile that matches the card by its permanent address and sets no IPv4 and no IPv6 at all; it outranks the profile netplan
// or the installer made for the card (autoconnect-priority 999), so the card comes up and listens with no address. The host
// never modifies a profile of a person's: it creates its own, takes it up, and on release deletes it, and the profile the card
// had before returns by itself.

const (
	nmDir       = "etc/NetworkManager/system-connections"
	nmFile      = "vedette-span.nmconnection"
	nmProfile   = "vedette-span"
	nmKeyHeader = "# vedette-span format=1 owner=nm"
	// nmSpanKeepName is the host's NetworkManager setting for the SPAN card (in nmConfDir), written and removed with its profile.
	nmSpanKeepName   = "91-vedette-span.conf"
	nmSpanKeepHeader = "# vedette-span-keep format=1"
	maxNMKeyfile     = 16 << 10
	maxNMLines       = 4096 // devices or profiles of one box: far more than any real one
	nmStateUnmgd     = "unmanaged"
	nmStateConn      = "connected"
	nmStateDisc      = "disconnected"
	iffUp            = 1 // IFF_UP in /sys/class/net/<card>/flags
)

var (
	// errNMForeignProfile: a profile or keyfile called vedette-span exists that is not the host's (another IP setting or
	// address): never taken up, changed or deleted. The caller reports the card as configured.
	errNMForeignProfile = errors.New("ops: the NetworkManager profile vedette-span is not the host's")
	// errNoHWAddress: no permanent address to match the card by.
	errNoHWAddress = errors.New("ops: the card has no readable permanent address")
	// errNMNotApplied: the change was made but the card does not show the effect.
	errNMNotApplied = errors.New("ops: NetworkManager did not take the SPAN profile")
)

var (
	nmArgvDevices  = []string{"-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"}
	nmArgvProfiles = []string{"-t", "-f", "NAME", "connection", "show"}
	nmArgvOwn      = []string{"-t", "-g", "ipv4.method,ipv6.method,802-3-ethernet.mac-address", "connection", "show", nmProfile}
)

// nmcliArgv are the seven command lines the host's nmcli may run (validateNmcli): no variable part.
var nmcliArgv = [][]string{
	nmArgvDevices,
	{"-t", "-f", "NAME,DEVICE", "connection", "show", "--active"},
	nmArgvProfiles,
	nmArgvOwn,
	{"connection", "reload"},
	{"connection", "up", nmProfile},
	{"connection", "delete", nmProfile},
}

// nmDevice is one line of "nmcli device": the card, its type, its state ("connected", "unmanaged", "connecting (...)") and the
// name of the profile that holds it ("" for "--").
type nmDevice struct {
	Name, Type, State, Connection string
}

// nmState is what one look at NetworkManager read: the devices it lists.
type nmState struct {
	Devices []nmDevice
}

// device is the entry of the card, if NetworkManager lists it.
func (s nmState) device(card string) (nmDevice, bool) {
	for _, d := range s.Devices {
		if d.Name == card {
			return d, true
		}
	}
	return nmDevice{}, false
}

// managed says whether NetworkManager lists the card with a state other than unmanaged.
func (s nmState) managed(card string) bool {
	d, ok := s.device(card)
	return ok && d.State != nmStateUnmgd
}

// onSpanProfile says whether the card is connected through the host's profile.
func (s nmState) onSpanProfile(card string) bool {
	d, ok := s.device(card)
	return ok && strings.HasPrefix(d.State, nmStateConn) && d.Connection == nmProfile
}

// splitTerse splits one line of nmcli's terse output on ":" and unescapes "\:" and "\\". A backslash before any other character,
// or at the end, is a line it cannot read: fail closed.
func splitTerse(line string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch c {
		case '\\':
			i++
			if i >= len(line) || (line[i] != ':' && line[i] != '\\') {
				return nil, errors.New("ops: nmcli output has an escape it does not know")
			}
			cur.WriteByte(line[i])
		case ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(fields, cur.String()), nil
}

// nmOut runs one read-only nmcli command line and returns its lines. A failure to run, a deadline, an output cut at the limit or
// a non-zero exit is an error: the caller never reads that as "not listed" (a card NetworkManager does hold would look free).
func (o *Ops) nmOut(ctx context.Context, args []string) ([]string, error) {
	res, code, err := o.exec(ctx, binNmcli, args...)
	switch {
	case err != nil:
		return nil, fmt.Errorf("ops: nmcli: %w", err)
	case res.Truncated:
		return nil, errors.New("ops: nmcli output was cut")
	case code != 0:
		return nil, fmt.Errorf("ops: nmcli exited %d", code)
	}
	text := strings.TrimRight(string(res.Stdout), "\n")
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxNMLines {
		return nil, errors.New("ops: nmcli output is too long")
	}
	return lines, nil
}

// readNM is the one look at NetworkManager each tick: "nmcli device". An error, a deadline, a cut output or a line that does not
// read is an error, never an empty list.
func (o *Ops) readNM(ctx context.Context) (nmState, error) {
	lines, err := o.nmOut(ctx, nmArgvDevices)
	if err != nil {
		return nmState{}, err
	}
	var st nmState
	for _, l := range lines {
		f, err := splitTerse(l)
		if err != nil {
			return nmState{}, err
		}
		if len(f) != 4 {
			return nmState{}, errors.New("ops: nmcli device line has an unexpected shape")
		}
		conn := f[3]
		if conn == "--" {
			conn = ""
		}
		st.Devices = append(st.Devices, nmDevice{Name: f[0], Type: f[1], State: f[2], Connection: conn})
	}
	return st, nil
}

// nmProfileExists says whether a profile of that name is loaded ("nmcli connection show", names only).
func (o *Ops) nmProfileExists(ctx context.Context, name string) (bool, error) {
	lines, err := o.nmOut(ctx, nmArgvProfiles)
	if err != nil {
		return false, err
	}
	for _, l := range lines {
		f, err := splitTerse(l)
		if err != nil || len(f) != 1 {
			return false, errors.New("ops: nmcli profile line has an unexpected shape")
		}
		if f[0] == name {
			return true, nil
		}
	}
	return false, nil
}

type nmOwnership int

const (
	nmProfileAbsent nmOwnership = iota
	nmProfileOurs
	nmProfileForeign
)

// nmOwnership reads the profile called vedette-span: ours only when NetworkManager reads back IPv4 and IPv6 disabled and our
// address (M3: a person's profile that happens to carry the name is never touched). Absent is told by the list of names, not by
// an error of the show command.
func (o *Ops) nmOwnership(ctx context.Context, mac string) (nmOwnership, error) {
	if !validMAC(mac) {
		return nmProfileAbsent, errNoHWAddress
	}
	there, err := o.nmProfileExists(ctx, nmProfile)
	if err != nil || !there {
		return nmProfileAbsent, err
	}
	lines, err := o.nmOut(ctx, nmArgvOwn)
	if err != nil {
		return nmProfileAbsent, err
	}
	if len(lines) != 3 {
		return nmProfileForeign, nil
	}
	vals := make([]string, 3)
	for i, l := range lines {
		f, err := splitTerse(l)
		if err != nil || len(f) != 1 {
			return nmProfileForeign, nil //nolint:nilerr // a profile that does not read as ours is not ours
		}
		vals[i] = f[0]
	}
	if vals[0] == "disabled" && vals[1] == "disabled" && strings.EqualFold(vals[2], mac) {
		return nmProfileOurs, nil
	}
	return nmProfileForeign, nil
}

// ownsNMProfile says whether the profile vedette-span is there and the host's.
func (o *Ops) ownsNMProfile(ctx context.Context, mac string) (bool, error) {
	w, err := o.nmOwnership(ctx, mac)
	return w == nmProfileOurs, err
}

// renderNMKeyfile is the whole keyfile for the card with the permanent address mac (a validMAC): no uuid, no interface-name.
func renderNMKeyfile(mac string) []byte {
	return []byte(nmKeyHeader + "\n" +
		"[connection]\nid=" + nmProfile + "\ntype=ethernet\nautoconnect=true\nautoconnect-priority=999\n\n" +
		"[ethernet]\nmac-address=" + strings.ToUpper(mac) + "\n\n" +
		"[ipv4]\nmethod=disabled\n\n[ipv6]\nmethod=disabled\n")
}

// renderNMSpanKeep is the host's NetworkManager setting for the SPAN card (by its permanent address): at NetworkManager's start the
// card is set up from the host's profile (no address), never kept as the start-up left it. Ubuntu 26.04 Server's initrd
// (dracut-network) leases an address on every card that hears a DHCP server before the root is mounted; NetworkManager would keep
// that lease on the SPAN card as an external connection and leave vedette-span down.
func renderNMSpanKeep(mac string) []byte {
	return []byte(nmSpanKeepHeader + "\n# Written by vedette-host with the SPAN card's profile and removed with it.\n" +
		"[device-vedette-span]\nmatch-device=mac:" + strings.ToLower(mac) + "\nkeep-configuration=no\n")
}

// writeNMSpanKeep writes renderNMSpanKeep for mac unless a file of that name that is not the host's is there (left as it is). It
// is not reloaded: the setting acts at NetworkManager's next start.
func (o *Ops) writeNMSpanKeep(mac string) error {
	cur, st := o.readNoFollowIn(nmConfDir, nmSpanKeepName, maxNMKeyfile)
	want := renderNMSpanKeep(mac)
	switch {
	case st == fileOK && bytes.Equal(cur, want):
		return nil
	case st != fileAbsent && (st != fileOK || !bytes.HasPrefix(cur, []byte(nmSpanKeepHeader))):
		return errors.New("ops: /" + nmConfDir + "/" + nmSpanKeepName + " is not the host's")
	}
	return o.writeIn(nmConfDir, nmSpanKeepName, want, 0o644)
}

// keepNMSpanSetting is the tick's upkeep of the SPAN card's setting while the host's profile holds the card: a box that set its SPAN
// card before the setting existed, or whose write failed once, gets it. Only when the keyfile is the host's for this card (a file
// read, no nmcli); an identical file is not written; NetworkManager is never reloaded (the setting acts at its next start).
func (o *Ops) keepNMSpanSetting(ctx context.Context, mac string) {
	if !validMAC(mac) || o.nmKeyfileMAC() != strings.ToLower(mac) {
		return
	}
	if err := o.writeNMSpanKeep(mac); err != nil {
		o.log.WarnContext(ctx, "the NetworkManager setting for the SPAN card could not be written", "error", err.Error())
	}
}

// removeNMSpanKeep removes the host's setting for the SPAN card (only its own text).
func (o *Ops) removeNMSpanKeep() error {
	if cur, st := o.readNoFollowIn(nmConfDir, nmSpanKeepName, maxNMKeyfile); st == fileOK && bytes.HasPrefix(cur, []byte(nmSpanKeepHeader)) {
		return o.removeIn(nmConfDir, nmSpanKeepName)
	}
	return nil
}

// nmRun runs one nmcli command that changes something; a non-zero exit is an error.
func (o *Ops) nmRun(ctx context.Context, args ...string) error {
	_, code, err := o.exec(ctx, binNmcli, args...)
	if err != nil {
		return fmt.Errorf("ops: nmcli %s: %w", args[0], err)
	}
	if code != 0 {
		return fmt.Errorf("ops: nmcli %s exited %d", strings.Join(args, " "), code)
	}
	return nil
}

// applyNM makes the card (name, with the permanent address mac) listen with no address through the host's own profile: the
// companion file first when networkd runs, then the keyfile, "connection reload", "connection up vedette-span", and the check
// that NetworkManager and the kernel show the effect. A profile or keyfile of that name that is not the host's is
// errNMForeignProfile and nothing is touched. It runs under the SPAN write guard; the management-side check and the undo are
// the caller's.
func (o *Ops) applyNM(ctx context.Context, card, mac string) error {
	if !validIfaceName(card) {
		return errors.New("ops: not a card name")
	}
	if !validMAC(mac) {
		return errNoHWAddress
	}
	w, err := o.nmOwnership(ctx, mac)
	switch {
	case err != nil:
		return err
	case w == nmProfileForeign:
		return errNMForeignProfile
	}
	cur, st := o.readNoFollowIn(nmDir, nmFile, maxNMKeyfile)
	if st != fileAbsent && (st != fileOK || !bytes.HasPrefix(cur, []byte(nmKeyHeader))) {
		return errNMForeignProfile // a file at our name that is not ours (or not a plain file): never overwritten
	}
	if o.networkdRuns() {
		if err := o.applyCompanion(ctx, mac); err != nil {
			return err
		}
	}
	// An own profile whose keyfile is gone is NetworkManager's migration of it (spec 5.1): it only needs to be up.
	want := renderNMKeyfile(mac)
	if w == nmProfileAbsent || (st == fileOK && !bytes.Equal(cur, want)) {
		if err := o.writeIn(nmDir, nmFile, want, 0o600); err != nil {
			return err
		}
		if err := o.nmRun(ctx, "connection", "reload"); err != nil {
			return err
		}
	}
	if err := o.writeNMSpanKeep(mac); err != nil {
		o.log.WarnContext(ctx, "the NetworkManager setting for the SPAN card could not be written", "error", err.Error())
	}
	return o.upNM(ctx, card)
}

// upNM takes the host's profile up and checks the effect. The tick uses it alone when another profile holds the card.
func (o *Ops) upNM(ctx context.Context, card string) error {
	if !validIfaceName(card) {
		return errors.New("ops: not a card name")
	}
	if err := o.nmRun(ctx, "connection", "up", nmProfile); err != nil {
		return err
	}
	return o.verifyNM(ctx, card)
}

// verifyNM checks by NetworkManager and the kernel (the keyfile may be migrated away after any change through NetworkManager's
// API, so the file proves nothing): the card is connected through vedette-span, IPv6 is off on it and it holds no address but a
// link-local one.
func (o *Ops) verifyNM(ctx context.Context, card string) error {
	st, err := o.readNM(ctx)
	if err != nil {
		return err
	}
	if !st.onSpanProfile(card) {
		return errNMNotApplied
	}
	if q := o.cardEffect(card); !q.IPv6Off || q.Addrs != 0 {
		return errNMNotApplied
	}
	return nil
}

// cardState is what the kernel shows of a card: the admin UP flag, IPv6 disabled on it, and how many addresses it holds
// (link-local IPv6 addresses do not count unless strict; -1 when the addresses cannot be read, never "none").
type cardState struct {
	Up      bool
	IPv6Off bool
	Addrs   int
}

// cardEffect reads the card's flags (sysfs), disable_ipv6 (/proc/sys) and addresses. A value it cannot read is "not so".
func (o *Ops) cardEffect(card string) cardState { return o.cardEffectOf(card, false) }

func (o *Ops) cardEffectOf(card string, strict bool) cardState {
	var q cardState
	if !validIfaceName(card) {
		return q
	}
	sys := openSysfs(o.d.Root)
	if f, ok := sys.read(card, "flags"); ok {
		if v, err := strconv.ParseUint(strings.TrimPrefix(f, "0x"), 16, 32); err == nil {
			q.Up = v&iffUp != 0
		}
	}
	sys.close()
	if b, err := os.ReadFile(o.path("proc/sys/net/ipv6/conf/" + card + "/disable_ipv6")); err == nil {
		q.IPv6Off = strings.TrimSpace(string(b)) == "1"
	}
	ifaces, err := o.d.Interfaces()
	if err != nil {
		q.Addrs = -1
		return q
	}
	for _, h := range ifaces {
		if h.Name != card {
			continue
		}
		for _, p := range h.Addrs {
			if strict || p.Addr().Is4() || !p.Addr().IsLinkLocalUnicast() {
				q.Addrs++
			}
		}
	}
	return q
}

// removeNM takes the host's profile away: "connection delete vedette-span" only when it is the host's, the keyfile when it is
// the host's text, then the companion file. It never runs "connection modify". The profile the card had before returns by
// itself. A profile it cannot read as the host's is left, and the files go on being removed; the error says so.
func (o *Ops) removeNM(ctx context.Context, mac string) error {
	var errs []error
	// With NetworkManager stopped nothing is loaded that could be left: the files alone are the host's, and no nmcli is needed.
	var owned bool
	if o.processRuns("NetworkManager") {
		var err error
		if owned, err = o.ownsNMProfile(ctx, mac); err != nil {
			errs = append(errs, err)
		}
	}
	if owned {
		if err := o.nmRun(ctx, "connection", "delete", nmProfile); err != nil {
			errs = append(errs, err)
		}
	}
	if cur, st := o.readNoFollowIn(nmDir, nmFile, maxNMKeyfile); st == fileOK && bytes.HasPrefix(cur, []byte(nmKeyHeader)) {
		if err := o.removeIn(nmDir, nmFile); err != nil {
			errs = append(errs, err)
		}
	}
	if err := o.removeNMSpanKeep(); err != nil {
		errs = append(errs, err)
	}
	if err := o.removeCompanion(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// nmTick is what one tick of the NetworkManager applier does about a card.
type nmTick int

const (
	nmTickNothing   nmTick = iota
	nmTickReapply          // the profile is missing: applyNM (keyfile, reload, up)
	nmTickUp               // another profile holds the card: upNM only (counted by the flap guard)
	nmTickCompanion        // only the companion file is missing: applyCompanion
)

// tickNM decides what to do for one tick from st (one readNM). With the card connected through the host's profile it asks
// nmcli nothing more (one command per tick); otherwise it reads the profile names. A keyfile that is gone while the profile
// stays (NetworkManager migrated it) is nothing to do.
func (o *Ops) tickNM(ctx context.Context, st nmState, card, mac string) (nmTick, error) {
	if st.onSpanProfile(card) {
		o.keepNMSpanSetting(ctx, mac)
		if o.networkdRuns() && !o.companionRight(mac) {
			return nmTickCompanion, nil
		}
		return nmTickNothing, nil
	}
	if !st.managed(card) {
		return nmTickNothing, nil
	}
	there, err := o.nmProfileExists(ctx, nmProfile)
	switch {
	case err != nil:
		return nmTickNothing, err
	case !there:
		return nmTickReapply, nil
	}
	// The profile is there and autoconnects. A card with no carrier (state unavailable, or disconnected with the cable out)
	// or one NetworkManager is already activating needs nothing: "up" would fail or wait, and the profile comes up by itself.
	// Only a card another profile holds, or one that is disconnected with a carrier, is taken up.
	d, _ := st.device(card)
	switch {
	case strings.HasPrefix(d.State, nmStateConn):
		return nmTickUp, nil
	case d.State == nmStateDisc && o.cardCarrier(card):
		return nmTickUp, nil
	}
	return nmTickNothing, nil
}

// cardCarrier says whether the kernel shows a carrier on the card (sysfs "carrier" is 1). Unreadable is "no carrier".
func (o *Ops) cardCarrier(card string) bool {
	sys := openSysfs(o.d.Root)
	defer sys.close()
	v, ok := sys.read(card, "carrier")
	return ok && strings.TrimSpace(v) == "1"
}

// companionRight says whether the companion file is there with the right text.
func (o *Ops) companionRight(mac string) bool {
	cur, st := o.readNoFollowIn(spanNetDir, companionName, maxNetworkFile)
	return st == fileOK && bytes.Equal(cur, renderCompanion(mac))
}
