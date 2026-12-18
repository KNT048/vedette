package ops

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The ifupdown scanner (spec 10.1). Read-only and fail-closed: it answers whether /etc/network names the card, and every file
// or line it cannot read with certainty counts as "the card is configured" (Unscannable), never as "unlisted": an unlisted card
// is one the host may give a udev rule, so a wrong "unlisted" would change a card a person configured. The scan writes nothing. It
// also finds the one shape the host may take over (spec 10): the card named only by its own plain stanza (netifupdown.go).

const (
	ifupDir         = "etc/network"
	ifupMain        = "interfaces"
	ifupdown2Marker = "usr/share/ifupdown2"
	maxIfupFile     = 256 << 10
	maxIfupFiles    = 32
)

// ifupSourceDirName is the file names run-parts reads from a source-directory.
var ifupSourceDirName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ifupListing is the result of one scan for one card.
type ifupListing struct {
	// Listed is true when the card is named anywhere in the configuration, or when the configuration cannot be read with
	// certainty (Unscannable). Only a clean scan that finds no whole-word use of the card gives false.
	Listed      bool
	Unscannable bool
	// Reason names why (a file, a line, a rule), for the audit note; "" when not listed.
	Reason string
	// Plain is true when the card is named only by its own auto/allow line and its plain inet dhcp|manual or inet6 auto|manual|dhcp
	// stanzas, in readable files the scan understood fully; Edits are those files, in scan order. Only then may the host take it over.
	Plain bool
	Edits []ifupEdit
	// Marked is true (with Listed false) when the files hold the host's own comment marker on a stanza of the card: the card was taken
	// over earlier. MarkedFiles are those files (relative to /etc/network).
	Marked      bool
	MarkedFiles []string
}

// ifupEdit is one file the take-over rewrites: its name relative to /etc/network and the hash of the bytes the scan read.
type ifupEdit struct {
	File string
	SHA  string
}

// ifupTakenPrefix is put in front of every line the take-over comments out.
const ifupTakenPrefix = "#vedette-taken# "

func listed(reason string) ifupListing { return ifupListing{Listed: true, Reason: reason} }

func unscannable(reason string) ifupListing {
	return ifupListing{Listed: true, Unscannable: true, Reason: reason}
}

// scanIfupdown reads /etc/network/interfaces and every file it includes. The error is only for a card name that is not one.
func (o *Ops) scanIfupdown(card string) (ifupListing, error) {
	if !validIfaceName(card) {
		return ifupListing{}, errors.New("ops: not a card name")
	}
	if l, done := o.ifupPreflight(); done {
		return l, nil
	}
	return o.scanIfupRoot(card), nil
}

// ifupPreflight answers before any file is read: ifupdown2 present, or no plain /etc/network. done is false when the scan
// must read the files.
func (o *Ops) ifupPreflight() (ifupListing, bool) {
	if _, err := os.Lstat(o.path(ifupdown2Marker)); err == nil {
		return unscannable("ifupdown2 is installed"), true // its tools rewrite the file: never touched
	}
	lst, err := os.Lstat(o.path(ifupDir))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ifupListing{}, true // no /etc/network: ifupdown does not configure anything
	case err != nil || !lst.IsDir():
		return unscannable("/etc/network is not a plain directory"), true
	}
	return ifupListing{}, false
}

// ifupRel joins a name to a directory relative to /etc/network, as the scan's own names (the files are then opened only
// through the scan's os.Root).
func ifupRel(dir, name string) string { return path.Join(dir, name) }

// scanIfupRoot opens /etc/network as a root and scans the main file and every file it includes.
func (o *Ops) scanIfupRoot(card string) ifupListing {
	root, err := os.OpenRoot(o.path(ifupDir))
	if err != nil {
		return unscannable("/etc/network cannot be opened") // unreadable is "configured", not an error
	}
	defer func() { _ = root.Close() }()
	s := &ifupScan{root: root, card: card, seen: map[string]bool{}}
	return s.run()
}

type ifupScan struct {
	root   *os.Root
	card   string
	seen   map[string]bool
	queue  []string
	edits  []ifupEdit
	ifaces int
	marked []string
}

// run scans the main file and everything it includes, breadth first, and returns at the first listing or unscannable thing.
func (s *ifupScan) run() ifupListing {
	s.queue = []string{ifupMain}
	s.seen[ifupMain] = true
	for first := true; len(s.queue) > 0; first = false {
		name := s.queue[0]
		s.queue = s.queue[1:]
		b, st := readNoFollow(s.root, name, maxIfupFile)
		switch {
		case st == fileAbsent && first:
			return ifupListing{} // no interfaces file: nothing lists the card
		case st == fileAbsent:
			continue // a glob or source-directory entry that vanished while scanning: nothing there
		case st != fileOK:
			return unscannable("/etc/network/" + name + " is not a plain readable file under 256 KiB")
		}
		if r := s.file(name, b); r.Listed {
			return r
		}
	}
	switch {
	case len(s.edits) > 0 && s.ifaces == 0:
		return listed("an auto line names the card but no stanza of it is in the files")
	case len(s.edits) > 0:
		return ifupListing{Listed: true, Plain: true, Reason: "a plain stanza of the card", Edits: s.edits, Marked: len(s.marked) > 0, MarkedFiles: s.marked}
	}
	return ifupListing{Marked: len(s.marked) > 0, MarkedFiles: s.marked}
}

// add queues one file; more than maxIfupFiles in all is unscannable.
func (s *ifupScan) add(rel string) bool {
	if s.seen[rel] {
		return true
	}
	if len(s.seen) >= maxIfupFiles {
		return false
	}
	s.seen[rel] = true
	s.queue = append(s.queue, rel)
	return true
}

// ifupLine is one logical line of an interfaces file: a trailing backslash joins the next line (a comment is never joined).
// Spaced is the joined text with a blank where the backslash was, Glued the same without it (a name split by a backslash shows
// in Glued); Start and End are the zero-based physical lines it covers.
type ifupLine struct {
	Start, End    int
	Spaced, Glued string
	Comment       bool
}

func (l ifupLine) continued() bool { return l.End > l.Start }

// ifupLines splits a file into logical lines; ok is false when the last line ends in a backslash.
func ifupLines(text string) (out []ifupLine, ok bool) {
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		l := ifupLine{Start: i, End: i, Spaced: lines[i], Glued: lines[i], Comment: isIfupComment(lines[i])}
		for !l.Comment && strings.HasSuffix(strings.TrimRight(l.Spaced, " \t"), `\`) {
			if i+1 >= len(lines) {
				return nil, false
			}
			i++
			l.Spaced = strings.TrimSuffix(strings.TrimRight(l.Spaced, " \t"), `\`) + " " + lines[i]
			l.Glued = strings.TrimSuffix(strings.TrimRight(l.Glued, " \t"), `\`) + lines[i]
			l.End = i
		}
		out = append(out, l)
	}
	return out, true
}

// ifupRole is what one logical line is to the card.
type ifupRole int

const (
	ifupOther     ifupRole = iota // nothing to do with the card
	ifupOwnAuto                   // an auto or allow-* line that names only the card
	ifupOwnIface                  // iface <card> inet|inet6 <plain method>
	ifupOwnOption                 // an option line of one of those stanzas
	ifupNamesCard                 // the card is named where the take-over cannot follow it, or the stanza is not a plain one
)

// ifupStanzaWords start a line that ends the option lines of the stanza before it.
var ifupStanzaWords = []string{"auto", "iface", "mapping", "source", "source-directory", "no-auto-down", "no-scripts"}

// ifupAddressKeys are option keys of a stanza that give the card an address or a role in another device: a stanza that has one is
// not a plain one.
var ifupAddressKeys = []string{"address", "netmask", "gateway", "broadcast", "network", "pointopoint", "hwaddress", "bridge", "bond", "vlan", "wpa", "wireless"}

// ifupHookKeys are the option keys that run a command; one that adds an address or a route makes the stanza not a plain one.
var ifupHookKeys = []string{"up", "down", "pre-up", "post-up", "pre-down", "post-down"}

func ifupPlainMethod(family, method string) bool {
	switch family {
	case "inet":
		return method == "dhcp" || method == "manual"
	case "inet6":
		return method == "auto" || method == "manual" || method == "dhcp"
	}
	return false
}

// ifupStep classifies one logical line (text, not a comment) for card; inOwn is whether the stanza before it is one of the
// card's plain stanzas. It returns the role, whether the next option line belongs to the card's stanza, and why a line is
// ifupNamesCard. The scan and the take-over's rewrite both use it, so they agree on which lines are the card's.
func ifupStep(text, card string, inOwn bool) (role ifupRole, next bool, why string) {
	f := strings.Fields(text)
	if len(f) == 0 {
		return ifupOther, inOwn, ""
	}
	names := hasWord(text, card)
	first := f[0]
	switch {
	case first == "auto" || strings.HasPrefix(first, "allow-"):
		switch {
		case !names:
			return ifupOther, false, ""
		case len(f) == 2 && f[1] == card:
			return ifupOwnAuto, false, ""
		}
		return ifupNamesCard, false, "names the card on a line that names other cards or more than the card"
	case first == "iface":
		switch {
		case len(f) >= 2 && f[1] == card && len(f) == 4 && ifupPlainMethod(f[2], f[3]):
			return ifupOwnIface, true, ""
		case len(f) >= 2 && f[1] == card:
			return ifupNamesCard, false, "is a stanza of the card that is not a plain dhcp or manual one"
		case names:
			return ifupNamesCard, false, "names the card in another stanza"
		}
		return ifupOther, false, ""
	case slices.Contains(ifupStanzaWords, first):
		if names {
			return ifupNamesCard, false, "names the card"
		}
		return ifupOther, false, ""
	}
	if !inOwn {
		if names {
			return ifupNamesCard, false, "names the card in an option of another stanza"
		}
		return ifupOther, false, ""
	}
	for _, k := range ifupAddressKeys {
		if first == k || strings.HasPrefix(first, k+"_") || strings.HasPrefix(first, k+"-") {
			return ifupNamesCard, false, "has an option (" + first + ") that gives the card an address or a role"
		}
	}
	if slices.Contains(ifupHookKeys, first) && (hasWord(text, "addr") || hasWord(text, "address") || hasWord(text, "route")) {
		return ifupNamesCard, false, "has a command that adds an address or a route"
	}
	return ifupOwnOption, true, ""
}

// file looks at one file's logical lines.
func (s *ifupScan) file(name string, b []byte) ifupListing {
	if bytes.IndexByte(b, '\r') >= 0 {
		return unscannable("/etc/network/" + name + " has CR characters")
	}
	lines, ok := ifupLines(string(b))
	if !ok {
		return unscannable("/etc/network/" + name + " ends in a backslash")
	}
	inOwn, own, marked := false, false, false
	for _, l := range lines {
		where := "/etc/network/" + name + ":" + strconv.Itoa(l.Start+1)
		if l.Comment {
			if rest, ok := strings.CutPrefix(strings.TrimLeft(l.Spaced, " \t"), ifupTakenPrefix); ok {
				if role, _, _ := ifupStep(rest, s.card, false); role == ifupOwnAuto || role == ifupOwnIface {
					marked = true
				}
			}
			continue
		}
		if f := strings.Fields(l.Spaced); len(f) > 0 && f[0] == "mapping" {
			return unscannable(where + " is a mapping stanza (matches cards by pattern)")
		}
		if l.continued() && (hasWord(l.Spaced, s.card) || hasWord(l.Glued, s.card)) {
			return unscannable(where + " is a continued line that names the card")
		}
		if hasWord(l.Glued, s.card) && !hasWord(l.Spaced, s.card) {
			return listed(where + " names the card")
		}
		role, next, why := ifupStep(l.Spaced, s.card, inOwn)
		switch {
		case role == ifupNamesCard:
			return listed(where + " " + why)
		case role == ifupOwnOption && l.continued():
			return unscannable(where + " is a continued line in a stanza of the card")
		case role == ifupOwnAuto || role == ifupOwnIface || role == ifupOwnOption:
			own = true
			if role == ifupOwnIface {
				s.ifaces++
			}
		}
		inOwn = next
		f := strings.Fields(l.Spaced)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "source":
			if r := s.sources(name, where, f[1:]); r.Listed {
				return r
			}
		case "source-directory":
			if r := s.sourceDirs(name, where, f[1:]); r.Listed {
				return r
			}
		}
	}
	if own {
		sum := sha256.Sum256(b)
		s.edits = append(s.edits, ifupEdit{File: name, SHA: hex.EncodeToString(sum[:])})
	}
	if marked {
		s.marked = append(s.marked, name)
	}
	return ifupListing{}
}

func isIfupComment(l string) bool { return strings.HasPrefix(strings.TrimSpace(l), "#") }

// hasWord says whether name occurs in text as a whole word: the characters around it are not letters, digits, "_" or "-" ("eth1"
// is in "eth1:1", "eth1.100" and "bridge_ports eth1 eth2", not in "eth10").
func hasWord(text, name string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		if (i == 0 || !isIfupWordChar(text[i-1])) && (end == len(text) || !isIfupWordChar(text[end])) {
			return true
		}
		from = i + 1
	}
}

func isIfupWordChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// within resolves an include target to a path inside /etc/network, relative to it. A relative pattern is taken from the
// directory of /etc/network only when the including file is there too; deeper than that the base is not known, so it is not
// followed.
func (s *ifupScan) within(from, pat string) (string, bool) {
	if strings.ContainsAny(pat, "\"'$`~{}\\") {
		return "", false
	}
	if strings.HasPrefix(pat, "/") {
		rel, ok := strings.CutPrefix(path.Clean(pat), "/etc/network/")
		return rel, ok && rel != ""
	}
	if path.Dir(from) != "." {
		return "", false
	}
	rel := path.Clean(pat)
	return rel, rel != "." && rel != ".." && !strings.HasPrefix(rel, "../") && !strings.HasPrefix(rel, "/")
}

// sources queues the targets of one "source" line.
func (s *ifupScan) sources(from, where string, pats []string) ifupListing {
	for _, pat := range pats {
		rel, ok := s.within(from, pat)
		if !ok {
			return unscannable(where + " includes a path the scanner cannot follow inside /etc/network")
		}
		dir, base := path.Split(rel)
		if strings.ContainsAny(dir, "*?[") {
			return unscannable(where + " has a glob in a directory name")
		}
		names := []string{base}
		if strings.ContainsAny(base, "*?[") {
			var err error
			if names, err = s.glob(dir, base); err != nil {
				return unscannable(where + " has a glob the scanner cannot expand")
			}
		}
		for _, n := range names {
			if !s.add(ifupRel(dir, n)) {
				return unscannable(where + " leads to more than 32 files")
			}
		}
	}
	return ifupListing{}
}

// glob lists the regular entries of dir (relative to /etc/network, "" for the directory itself) matching pattern, in order,
// leaving out names that start with a dot (the shell does not match them with "*").
func (s *ifupScan) glob(dir, pattern string) ([]string, error) {
	d, err := s.root.Open(ifupRel(".", dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	ents, err := d.ReadDir(maxIfupFiles * 8)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(ents) >= maxIfupFiles*8 {
		return nil, errors.New("too many entries")
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") {
			continue
		}
		ok, err := filepath.Match(pattern, n)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

// sourceDirs queues the files of one "source-directory" line: those whose name is letters, digits, "_" and "-" only (run-parts).
func (s *ifupScan) sourceDirs(from, where string, dirs []string) ifupListing {
	for _, dir := range dirs {
		rel, ok := s.within(from, dir)
		if !ok {
			return unscannable(where + " includes a directory the scanner cannot follow inside /etc/network")
		}
		d, err := s.root.Open(rel)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return unscannable(where + " names a directory that cannot be read")
		}
		ents, err := d.ReadDir(maxIfupFiles * 8)
		_ = d.Close()
		if (err != nil && !errors.Is(err, io.EOF)) || len(ents) >= maxIfupFiles*8 {
			return unscannable(where + " names a directory that cannot be read")
		}
		var names []string
		for _, e := range ents {
			if ifupSourceDirName.MatchString(e.Name()) {
				names = append(names, e.Name())
			}
		}
		slices.Sort(names)
		for _, n := range names {
			if !s.add(ifupRel(rel, n)) {
				return unscannable(where + " leads to more than 32 files")
			}
		}
	}
	return ifupListing{}
}
