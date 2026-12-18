// Command recog builds the embedded fingerprint data in content/recog: the files of Rapid7's Recog project
// (BSD-2-Clause, github.com/rapid7/recog) that the product reads, gzipped without a time stamp, with the licence
// text beside them. Run it with `make recog`; the result is committed, the product never downloads it.
//
// The source is pinned: one commit of rapid7/recog, and the SHA-256 of every file taken from it; a download that does
// not hash to its recorded value is refused. `-ref main` only looks at what the newest commit would change (it asks the
// GitHub API for the commit id, downloads the files and prints which of them differ from the pinned ones, then the two
// constants to review); it writes nothing. The same input always gives the same bytes. recog.source records the commit
// and the hashes. Network, for a maintainer only: raw.githubusercontent.com (and api.github.com for `-ref main`), 60 s
// limit each.
//
// The same run builds pen.tsv.gz, the maker of each SNMP enterprise number (1.3.6.1.4.1.<number>), from IANA's Private Enterprise
// Numbers registry (CC0: https://www.iana.org/help/licensing-terms). The registry has no versioned address, so it is pinned by the
// SHA-256 of the file: when IANA has moved on the build is refused and `-ref main` prints the new hash and what changed, to be reviewed
// and set below. Only the number and the organisation name are kept, never the contact name or e-mail address.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// pinnedCommit is the commit of rapid7/recog the data is built from. Change it together with the hashes in files, after
	// looking at `go run ./scripts/recog -ref main`.
	pinnedCommit = "f1191e24332c51d6a3d98457f64fba8dec340784" // 2026-11-12

	rawURL    = "https://raw.githubusercontent.com/rapid7/recog/%s/%s"
	refAPI    = "https://api.github.com/repos/rapid7/recog/commits/main"
	allowHost = "raw.githubusercontent.com"
	apiHost   = "api.github.com"
	maxBody   = 8 << 20

	penURL    = "https://www.iana.org/assignments/enterprise-numbers/enterprise-numbers"
	penHost   = "www.iana.org"
	penSHA256 = "f3b8b4904633420db6a22c291e17990ba7ee8f4997562da2c6d21d76d4d1caa7" // the registry as last updated 2026-12-16
	penOut    = "pen.tsv.gz"
	penMax    = 16 << 20
)

// file is one source file: its path in the repository, the SHA-256 recorded for the pinned commit and where it goes.
type file struct {
	src, sha256, out string
	gz               bool
}

// files are the Recog files the product reads (core/recog) and the licence text that must travel with them.
var files = []file{
	{"xml/snmp_sysdescr.xml", "cac0cf639edcadbad223297f0bd5d3d14c700f22727854ba5f3112eb19123a83", "snmp_sysdescr.xml.gz", true},
	{"xml/snmp_sysobjid.xml", "c8cb6e95e9c2a05334e4d1ad2399d2ed1eee9944701dca9630b3c7185437dd9e", "snmp_sysobjid.xml.gz", true},
	{"xml/mdns_device-info_txt.xml", "9cc906da727d6d5e2961d6eabcb6712f42a847bfb42a2c3207721de6a87e7b61", "mdns_device-info_txt.xml.gz", true},
	{"xml/dhcp_vendor_class.xml", "72355073394414d901886797acb34930fb6d110d330881b30a4907c288c76738", "dhcp_vendor_class.xml.gz", true},
	{"xml/http_servers.xml", "010af0e05688945f669fd804520acf65b0160f89fc7702cc7faf12989a213302", "http_servers.xml.gz", true},
	{"xml/http_wwwauth.xml", "c6d5ce5f4740e5972d1b9b1aad10ae406a862ebe616ba4eda38a8ea0a91c76fa", "http_wwwauth.xml.gz", true},
	{"xml/rtsp_servers.xml", "e5738ab78a8676e31c96d43fd15f3a3026b20b8d900b7810fa00b91bb2f92cb4", "rtsp_servers.xml.gz", true},
	{"xml/sip_user_agents.xml", "22619c4ca93f89ab3c41edd0a2c6b7e1e7cafbd7049c2444511c1e3f6b7ec6c0", "sip_user_agents.xml.gz", true},
	{"COPYING", "01fdfefde10cc10049c2924f6d9d4746d398d770af5c133ebced1fc41eaad38a", "LICENSE.recog", false},
}

var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

func main() {
	ref := flag.String("ref", "", `"main": show the newest commit and what it changes, write nothing; empty: the pinned commit`)
	dir := flag.String("out", "content/recog", "directory to write")
	flag.Parse()
	if err := run(*ref, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "recog:", err)
		os.Exit(1)
	}
}

func run(ref, dir string) error {
	switch ref {
	case "":
	case "main":
		return showNewest()
	default:
		return errors.New(`-ref accepts only "main"`)
	}
	var note strings.Builder
	fmt.Fprintf(&note, "source: https://github.com/rapid7/recog\nsource_commit: %s\n", pinnedCommit)
	for _, f := range files {
		raw, err := download(fmt.Sprintf(rawURL, pinnedCommit, f.src))
		if err != nil {
			return err
		}
		if got := hex.EncodeToString(sum(raw)); got != f.sha256 {
			return fmt.Errorf("%s at %s hashes to %s, the recorded value is %s: refusing it", f.src, pinnedCommit, got, f.sha256)
		}
		out := raw
		if f.gz {
			if out, err = gzipBytes(raw); err != nil {
				return err
			}
		}
		if err := writeIfChanged(filepath.Join(dir, f.out), out); err != nil {
			return err
		}
		fmt.Fprintf(&note, "%s: sha256 %s\n", f.src, f.sha256)
	}
	raw, err := get(penURL, penHost, penMax)
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(sum(raw)); got != penSHA256 {
		return fmt.Errorf("IANA's enterprise numbers hash to %s, the recorded value is %s: run -ref main, review, and set penSHA256", got, penSHA256)
	}
	table, n, err := buildPEN(raw)
	if err != nil {
		return err
	}
	if err := writeIfChanged(filepath.Join(dir, penOut), table); err != nil {
		return err
	}
	fmt.Fprintf(&note, "source: %s\nenterprise-numbers: sha256 %s, %d organisations (number and name only)\n", penURL, penSHA256, n)
	if extra, err := os.ReadFile(filepath.Join(dir, "sysobjid.source")); err == nil { //nolint:gosec // a developer tool: the path is built here
		note.Write(extra) // the MIB files sysobjid.tsv states facts of: their URL and SHA-256, written by the tool that builds the table
	}
	if err := writeIfChanged(filepath.Join(dir, "recog.source"), []byte(note.String())); err != nil {
		return err
	}
	fmt.Printf("recog: %d files from %s -> %s\n", len(files), pinnedCommit[:12], dir)
	return nil
}

func sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// gzipBytes compresses without a name or time, so the same input always gives the same bytes.
func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeIfChanged(path string, b []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) { //nolint:gosec // a developer tool: the path is built here
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // repository files, world-readable on purpose
		return err
	}
	return os.WriteFile(path, b, 0o644) //nolint:gosec // repository files, world-readable on purpose
}

// showNewest asks the GitHub API which commit main is at, downloads each file at it and prints what differs from the pinned data.
func showNewest() error {
	body, err := get(refAPI, apiHost, 1<<20)
	if err != nil {
		return err
	}
	var c struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &c); err != nil || !commitRE.MatchString(c.SHA) {
		return errors.New("the GitHub API did not return a commit id")
	}
	fmt.Printf("newest commit of main: %s (pinned: %s)\n", c.SHA, pinnedCommit)
	for _, f := range files {
		raw, err := download(fmt.Sprintf(rawURL, c.SHA, f.src))
		if err != nil {
			return err
		}
		got := hex.EncodeToString(sum(raw))
		state := "unchanged"
		if got != f.sha256 {
			state = "CHANGED, new SHA-256 " + got
		}
		fmt.Printf("  %-32s %s\n", f.src, state)
	}
	if raw, err := get(penURL, penHost, penMax); err == nil {
		state := "unchanged"
		if got := hex.EncodeToString(sum(raw)); got != penSHA256 {
			state = "CHANGED, new SHA-256 " + got
		}
		fmt.Printf("  %-32s %s\n", "IANA enterprise numbers", state)
	}
	fmt.Println("To build from it set pinnedCommit and the changed hashes in scripts/recog/main.go, run `make recog`, then review the diff and `go test ./core/recog/...`.")
	return nil
}

func download(raw string) ([]byte, error) { return get(raw, allowHost, maxBody) }

// get fetches an https URL on one host, without following redirects, within 60 s and limit bytes.
func get(raw, host string, limit int) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() != host {
		return nil, fmt.Errorf("source must be an https URL on %s", host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if len(body) > limit {
		return nil, errors.New("download: file larger than the limit")
	}
	return body, nil
}

var (
	penNumber = regexp.MustCompile(`^[0-9]{1,10}$`)
	penAside  = regexp.MustCompile(`\s*\((?:https?://[^)]*|formerly [^)]*)\)`)
	penBare   = regexp.MustCompile(`(?i)^(reserved|unassigned|none|private|n/a|\.|-)$`)
)

// buildPEN reads the registry's text (a number on a line, then the organisation indented by two, the contact by four, the address
// by six) into "number<TAB>organisation" lines, sorted by number, gzipped without a time. Reserved and unassigned numbers, names with a
// control character and names over 80 characters are left out; "(formerly ...)" and address notes after a name are cut.
func buildPEN(raw []byte) ([]byte, int, error) {
	lines := strings.Split(string(raw), "\n")
	var out strings.Builder
	n, last := 0, -1
	for i := 0; i+1 < len(lines); i++ {
		if !penNumber.MatchString(lines[i]) || !strings.HasPrefix(lines[i+1], "  ") || strings.HasPrefix(lines[i+1], "   ") {
			continue
		}
		num, _ := strconv.Atoi(lines[i])
		name := strings.TrimSpace(penAside.ReplaceAllString(strings.TrimSpace(lines[i+1]), ""))
		name = strings.Join(strings.Fields(name), " ")
		if penBare.MatchString(name) || name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || r == '\t' }) || !utf8.ValidString(name) {
			continue
		}
		if num <= last {
			return nil, 0, fmt.Errorf("enterprise numbers out of order at %d", num)
		}
		last = num
		fmt.Fprintf(&out, "%d\t%s\n", num, name)
		n++
	}
	if n < 50000 {
		return nil, 0, fmt.Errorf("only %d organisations: the source looks broken, refusing to replace the table", n)
	}
	gz, err := gzipBytes([]byte(out.String()))
	return gz, n, err
}
