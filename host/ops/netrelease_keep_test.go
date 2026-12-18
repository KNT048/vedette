package ops

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// ReleaseNetwork and the keep-network marker an update leaves: a fresh regular marker keeps the host's own files and goes; every
// other marker (stale, future, link, directory) releases as before and goes too. The customer's ifupdown stanzas always go back.

const keepSpanFile = "# Written by vedette-host. Do not edit: the host rewrites this file.\n" +
	"# The SPAN port: up, listening only, with no address (Settings > Box network > Interfaces).\n" +
	"[Match]\nName=eth1\n\n" +
	"[Link]\nRequiredForOnline=no\nActivationPolicy=always-up\n\n" +
	"[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n"

var keepNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func keepBox(t *testing.T) *ifupBox {
	t.Helper()
	b := newIfupBox(t, map[string]string{"interfaces": ifupBase})
	b.o.d.Now = func() time.Time { return keepNow }
	put(t, b.root, spanNetDir+"/"+spanNetName, keepSpanFile)
	return b
}

func (b *ifupBox) marker() string { return filepath.Join(b.root, keepNetworkMarker) }

func (b *ifupBox) leaveMarker(t *testing.T, mtime time.Time) {
	t.Helper()
	put(t, b.root, keepNetworkMarker, "")
	if err := os.Chtimes(b.marker(), mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func (b *ifupBox) spanFileStays() bool {
	_, err := os.Stat(filepath.Join(b.root, spanNetDir, spanNetName))
	return err == nil
}

func (b *ifupBox) markerGone() bool {
	_, err := os.Lstat(b.marker())
	return os.IsNotExist(err)
}

func TestReleaseNetwork_KeepMarker_FreshKeepsTheHostsFilesAndGoes(t *testing.T) {
	t.Parallel()
	b := keepBox(t)
	b.leaveMarker(t, keepNow.Add(-time.Minute))
	if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
		t.Fatal(err)
	}
	if !b.spanFileStays() || !b.markerGone() || !b.o.NetworkKept() {
		t.Fatalf("file stays %v, marker gone %v, kept %v", b.spanFileStays(), b.markerGone(), b.o.NetworkKept())
	}
	if err := b.o.ReleaseNetwork(tctx(t)); err != nil { // the second removal sees no marker and releases
		t.Fatal(err)
	}
	if b.spanFileStays() {
		t.Fatal("a second release without a marker kept the file")
	}
}

func TestReleaseNetwork_KeepMarker_WithATakenStanzaStillPutsItBack(t *testing.T) {
	t.Parallel()
	b := keepBox(t)
	if f := b.take(t); f != nil {
		t.Fatalf("%+v", f)
	}
	b.leaveMarker(t, keepNow)
	before := len(b.calls(t))
	if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
		t.Fatal(err)
	}
	if b.file(t, "interfaces") != ifupBase || len(b.items(t)) != 0 {
		t.Fatalf("the stanza was not put back: %q %v", b.file(t, "interfaces"), b.items(t))
	}
	// an update keeps the card quiet: the file is back, but ifupdown does not bring the card up (no DHCP while the package is away)
	if after := b.calls(t)[before:]; slices.Contains(after, "ifup eth1") {
		t.Fatalf("ifup ran during an update's release: %v", after)
	}
	if !b.spanFileStays() || !b.markerGone() {
		t.Fatalf("file stays %v, marker gone %v", b.spanFileStays(), b.markerGone())
	}
}

func TestReleaseNetwork_KeepMarker_AnyOtherMarkerReleasesAndGoes(t *testing.T) {
	t.Parallel()
	cases := map[string]func(t *testing.T, b *ifupBox){
		"stale": func(t *testing.T, b *ifupBox) { b.leaveMarker(t, keepNow.Add(-31*time.Minute)) },
		"future": func(t *testing.T, b *ifupBox) {
			b.leaveMarker(t, keepNow.Add(time.Hour))
		},
		"link": func(t *testing.T, b *ifupBox) {
			target := filepath.Join(b.root, "target")
			if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(b.marker()), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, b.marker()); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, b *ifupBox) {
			if err := os.MkdirAll(b.marker(), 0o750); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := keepBox(t)
			setup(t, b)
			if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
				t.Fatal(err)
			}
			if b.spanFileStays() || !b.markerGone() || b.o.NetworkKept() {
				t.Fatalf("file stays %v, marker gone %v, kept %v", b.spanFileStays(), b.markerGone(), b.o.NetworkKept())
			}
			if name == "link" {
				if got, err := os.ReadFile(filepath.Join(b.root, "target")); err != nil || string(got) != "x" {
					t.Fatalf("the link target was touched: %q %v", got, err)
				}
			}
		})
	}
}

func TestReleaseNetwork_NoMarkerReleasesAsBefore(t *testing.T) {
	t.Parallel()
	b := keepBox(t)
	if err := b.o.ReleaseNetwork(tctx(t)); err != nil {
		t.Fatal(err)
	}
	if b.spanFileStays() {
		t.Fatal("the file stayed")
	}
}
