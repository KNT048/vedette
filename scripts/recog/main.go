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
	"strings"
	"time"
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
