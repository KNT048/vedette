package ops

import (
	"bytes"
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
// is one the host may give a udev rule, so a wrong "unlisted" would change a card a person configured. In this release it only
// decides listed or not; nothing here writes.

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
}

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
	root  *os.Root
	card  string
	seen  map[string]bool
	queue []string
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
	return ifupListing{}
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

// file looks at one file's logical lines (a trailing backslash joins the next line).
func (s *ifupScan) file(name string, b []byte) ifupListing {
	if bytes.IndexByte(b, '\r') >= 0 {
		return unscannable("/etc/network/" + name + " has CR characters")
	}
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		start := i + 1
		spaced, glued := line, line
		continued := false
		for strings.HasSuffix(strings.TrimRight(spaced, " \t"), `\`) && !isIfupComment(line) {
			continued = true
			spaced = strings.TrimSuffix(strings.TrimRight(spaced, " \t"), `\`) + " "
			glued = strings.TrimSuffix(strings.TrimRight(glued, " \t"), `\`)
			if i+1 >= len(lines) {
				return unscannable("/etc/network/" + name + " ends in a backslash")
			}
			i++
			spaced += lines[i]
			glued += lines[i]
			line = spaced
		}
		if isIfupComment(spaced) {
			continue
		}
		where := "/etc/network/" + name + ":" + strconv.Itoa(start)
		for _, text := range []string{spaced, glued} {
			if hasWord(text, s.card) {
				if continued {
					return unscannable(where + " is a continued line that names the card")
				}
				return listed(where + " names the card")
			}
		}
		f := strings.Fields(spaced)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "mapping":
			return unscannable(where + " is a mapping stanza (matches cards by pattern)")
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
