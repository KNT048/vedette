package communityfeed

import (
	"encoding/json"
	"strings"
	"testing"
)

func softwareItem(publisher, name, kind, vendor, product string) Identity {
	return Identity{Kind: KindSoftware, KeyVersion: IdentityKeyVersion, Publisher: publisher, Name: name,
		MapsTo: IdentityKey{Kind: kind, Vendor: vendor, Product: product}, CVE: "CVE-2024-1234", Model: "claude-haiku", Made: "2026-12-18"}
}

// The words of a shared name are the product's own or generic; a person's name or an internal word keeps the item on the box. Cases
// from real identities made on test boxes.
func TestPublicIdentityKeepsPrivateWordsHome(t *testing.T) {
	for _, c := range []struct {
		publisher, name, vendor, product string
		want                             bool
	}{
		{"adobe", "adobe flash player", "adobe", "flash_player", true},
		{"microsoft", "microsoftcorporationii windowssubsystemforlinux", "microsoft", "windows_subsystem_for_linux", false},
		{"microsoft", "windowssubsystemforlinux", "microsoft", "windows_subsystem_for_linux", true},
		{"vs revo group", "revo uninstaller pro", "vs_revo", "revouninstaller", true},
		{"aomei international network", "aomei backupper", "aomei", "backupper", true},
		{"tim kosse tim kosse filezilla org", "filezilla server", "filezilla-project", "filezilla_server", false},
		{"nicke manarin", "screentogif", "screentogif", "screentogif", false},
		{"", "acme bank payroll", "acme", "payroll", false},
		{"microsoft", "visio ltsc professional", "microsoft", "visio", false},
		{"intel", "intel processor graphics", "intel", "graphics_driver", false},
		{"watchguard", "watchguard system manager", "watchguard", "systemmanager", true},
		{"microsoft", "", "microsoft", "visio", false},
		{"videolan", "vlc", "videolan", "vlcmediaplayer", true},
		{"videolan", "mediaplayer abc", "videolan", "vlcmediaplayer", false},
	} {
		if got := PublicIdentity(c.publisher, c.name, IdentityKey{Kind: KeyCPE, Vendor: c.vendor, Product: c.product}); got != c.want {
			t.Errorf("%q %q -> %s:%s: public %v, want %v", c.publisher, c.name, c.vendor, c.product, got, c.want)
		}
	}
}

func TestIdentityValidate(t *testing.T) {
	good := softwareItem("adobe", "adobe flash player", KeyCPE, "adobe", "flash_player")
	if err := good.Validate(); err != nil {
		t.Fatalf("valid item refused: %v", err)
	}
	if err := softwareItem("ivanti", "ivanti connect secure", KeyKEV, "ivanti", "connect secure").Validate(); err != nil {
		t.Errorf("an exploited-list key with its own words refused: %v", err)
	}
	if softwareItem("ivanti", "ivanti connect secure", KeyCPE, "ivanti", "connect secure").Validate() == nil {
		t.Error("a CPE key with a space accepted")
	}
	for name, mut := range map[string]func(*Identity){
		"kind":         func(i *Identity) { i.Kind = "device" },
		"key version":  func(i *Identity) { i.KeyVersion = 2 },
		"upper case":   func(i *Identity) { i.Name = "Adobe flash player" },
		"two spaces":   func(i *Identity) { i.Name = "adobe  flash player" },
		"long":         func(i *Identity) { i.Name = strings.Repeat("adobe ", 40) + "player" },
		"key kind":     func(i *Identity) { i.MapsTo.Kind = "purl" },
		"key chars":    func(i *Identity) { i.MapsTo.Product = "flash player" },
		"cve":          func(i *Identity) { i.CVE = "CVE-24-1" },
		"model id":     func(i *Identity) { i.Model = "My-Azure-Deployment" },
		"day":          func(i *Identity) { i.Made = "18/12/2026" },
		"private word": func(i *Identity) { i.Publisher = "acme" },
	} {
		it := good
		mut(&it)
		if it.Validate() == nil {
			t.Errorf("%s: invalid item accepted", name)
		}
	}
}

func TestEncodeIdentitiesDropsInvalidAndRepeats(t *testing.T) {
	a := softwareItem("adobe", "adobe flash player", KeyCPE, "adobe", "flash_player")
	b := softwareItem("watchguard", "watchguard system manager", KeyRecord, "watchguard", "systemmanager")
	bad := softwareItem("nicke manarin", "screentogif", KeyCPE, "screentogif", "screentogif")
	body, covered, dropped, err := EncodeIdentities("c-"+strings.Repeat("a", 22), "1.2.3", []Identity{b, a, bad, a})
	if err != nil || dropped != 1 || len(covered) != 3 { // the repeat is covered with its first
		t.Fatalf("covered %d dropped %d err %v, want 3, 1, nil", len(covered), dropped, err)
	}
	var sub IdentitySubmission
	if err := json.Unmarshal(body, &sub); err != nil || sub.Schema != IdentitySchema || len(sub.Items) != 2 {
		t.Fatalf("body %s: %v", body, err)
	}
	if sub.Items[0].Name != "adobe flash player" {
		t.Errorf("items not sorted: %+v", sub.Items)
	}
	if body, _, _, _ := EncodeIdentities("c-"+strings.Repeat("a", 22), "1.2.3", []Identity{bad}); body != nil {
		t.Errorf("a body with nothing to send: %s", body)
	}
}

func TestParseIdentityFeedIsStrict(t *testing.T) {
	item := FeedIdentity{Identity: softwareItem("adobe", "adobe flash player", KeyCPE, "adobe", "flash_player"), Contributors: 1, First: "2026-12-15"}
	feed := IdentityFeed{Schema: IdentityFeedSchema, Version: "2026.12.18.1", Items: []FeedIdentity{item, {Identity: item.Identity, Contributors: 0, First: "2026-12-15"}}}
	b, _ := json.Marshal(feed)
	f, dropped, err := ParseIdentityFeed(b)
	if err != nil || dropped != 1 || len(f.Items) != 1 {
		t.Fatalf("items %d dropped %d err %v, want 1, 1, nil", len(f.Items), dropped, err)
	}
	// A research feed is never read as an identity feed, and an unknown top-level field fails the file.
	if _, _, err := ParseIdentityFeed([]byte(`{"schema":"` + FeedSchema + `","version":"1","claims":[]}`)); err == nil {
		t.Error("a research feed was read as an identity feed")
	}
	if _, _, err := ParseIdentityFeed([]byte(`{"schema":"` + IdentityFeedSchema + `","version":"1","items":[],"extra":1}`)); err == nil {
		t.Error("an unknown field was accepted")
	}
	if _, _, err := ParseFeed(b); err == nil {
		t.Error("the research reader took an identity feed")
	}
	st, _ := IdentityStatement("2026.12.18.1", b)
	if !strings.HasPrefix(string(st), IdentityStatementHeader+"\n") || !strings.HasSuffix(string(st), " "+IdentityFeedFile+"\n") {
		t.Errorf("statement %q", st)
	}
}
