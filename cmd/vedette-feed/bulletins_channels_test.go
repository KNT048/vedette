package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/bulletinfacts"
)

// The channel lists as Microsoft's security update notes write them: a month, a note after a build, a build rolled back and a month
// with no security update.
const channelPage = `<h2>In this article</h2>
<h2 id="d">December 8, 2026</h2>
<p>Current Channel: Version 2611 (Build 20625.20206)<br>
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): Version 2611 (Build 20625.20202)<br>
Office LTSC 2021 Volume Licensed: Version 2108 (Build 14334.21116)</p>
<h3 id="excel">Excel</h3><ul><li><a href="https://portal.msrc.microsoft.com/x/CVE-2026-122599">CVE-2026-122599</a></li>
<li><a href="x">CVE-2026-97761</a></li></ul>
<h3 id="word">Word</h3><ul><li><a href="x">CVE-2026-97761</a></li></ul>
<h2 id="a">August 9, 2022</h2>
<p>Monthly Enterprise Channel: Version 2206 (Build 15330.20306 released August 18, 2022)<br>
Monthly Enterprise Channel: Version 2206 (Build 15330.20298 rolled back)</p>
<h3 id="excel-1">Excel</h3><ul><li><a href="x">CVE-2022-33631</a></li></ul>
<h2 id="n">July 12, 2022</h2>
<p>There are no security updates for any channel this month.</p>`

func TestReadChannelPage(t *testing.T) {
	t.Parallel()
	got, notes := readChannelPage(channelPage)
	if len(got) != 2 || len(notes) != 0 {
		t.Fatalf("%v %v", got, notes)
	}
	if got[0].Date != "2022-08-09" || !slices.Equal(got[0].Builds, []string{"15330.20306"}) || !slices.Equal(got[0].CVEs, []string{"CVE-2022-33631"}) {
		t.Errorf("August 2022: %v", got[0])
	}
	if got[1].Date != "2026-12-08" || !slices.Equal(got[1].Builds, []string{"14334.21116", "20625.20202"}) || !slices.Equal(got[1].CVEs, []string{"CVE-2026-97761", "CVE-2026-122599"}) {
		t.Errorf("December 2026: %v", got[1])
	}
}

func TestChannelPage_FetchedOnceAndWritten(t *testing.T) {
	t.Parallel()
	page, sent, status := channelPage, 0, http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		if r.Header.Get("If-None-Match") == `"one"` && page == channelPage {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		sent++
		w.Header().Set("Etag", `"one"`)
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(srv.Close)
	src := bulletinSource{ID: "microsoft-365-apps", Vendor: "Microsoft", TermsURL: "https://example.com/terms", Notice: "public",
		Index:    bulletinIndex{Kind: kindChannels, URL: srv.URL + "/notes", VersionPrefix: "16.0."},
		Products: []bulletinProduct{{Key: "microsoft|office", Names: []string{"Microsoft Office"}, Majors: []string{"16"}}}}
	if err := src.check(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var out bytes.Buffer
	now := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	r := &fetchRun{client: fetchClient(srv.Client()), now: func() time.Time { return now }, last: map[string]time.Time{}, dir: dir, out: &out}
	for range 2 {
		if err := r.run(t.Context(), []bulletinSource{src}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if sent != 1 {
		t.Errorf("an unchanged page was sent %d times", sent)
	}
	// a page that reads as nothing (a bot check) never replaces the saved one
	page = "<html>Checking your browser</html>"
	if err := r.run(t.Context(), []bulletinSource{src}, ""); err == nil {
		t.Error("a page with no entry was taken")
	}
	saved, err := os.ReadFile(filepath.Join(dir, src.ID, bcPageFile)) //nolint:gosec // a file of this test's own directory
	if err != nil || string(saved) != channelPage {
		t.Fatalf("the saved page changed: %v", err)
	}

	sources := filepath.Join(t.TempDir(), "sources.json")
	if err := os.WriteFile(sources, []byte(`{"_about":"","sources":[{"id":"microsoft-365-apps","vendor":"Microsoft","index":{"kind":"channel-builds","url":"https://example.com/notes","version_prefix":"16.0."},"products":[{"key":"microsoft|office","names":["Microsoft Office"],"majors":["16"]}],"terms_url":"https://example.com/terms","notice":"public"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	release := t.TempDir()
	run := bulletinsRun{sources: sources, dir: dir, out: filepath.Join(release, bulletinfacts.File)}
	read := func() bulletinfacts.Channels {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(release, bulletinfacts.ChannelsFile)) //nolint:gosec // a file of this test's own directory
		if err != nil {
			t.Fatal(err)
		}
		f, err := bulletinfacts.ParseChannels(data)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if err := writeChannels(run, now, &out, &out); err != nil {
		t.Fatal(err)
	}
	first := read()
	if first.Version != "2026.12.09.1" || len(first.Sources) != 1 || len(first.Sources[0].Releases) != 2 {
		t.Fatalf("%+v", first)
	}
	// the page drops its oldest month: the file keeps it, and is not rewritten for nothing
	cut := channelPage[:strings.Index(channelPage, `<h2 id="a">`)]
	if err := os.WriteFile(filepath.Join(dir, src.ID, bcPageFile), []byte(cut), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeChannels(run, now.AddDate(0, 0, 1), &out, &out); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Version != first.Version || len(got.Sources[0].Releases) != 2 {
		t.Errorf("after a page without the old month: %+v", got)
	}
}
