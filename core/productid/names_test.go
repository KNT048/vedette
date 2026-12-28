package productid

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/content/programs"
	"github.com/knt048/vedette/core/observe"
)

func reaches(n *Names, vendor, product string) bool {
	l := ListedNameOf(vendor, product)
	return n != nil && n.Reaches(&l)
}

// A program and a list write one product in different words: the rules join them for any maker, and keep a part, a companion and another
// maker's product of the same name apart.
func TestLineNames_RulesForAnyMaker(t *testing.T) {
	t.Parallel()
	type name = [2]string
	for _, c := range []struct {
		publisher, program, version string
		yes, no                     []name
	}{
		{"Quillforge Inc.", "Quillforge Server 7.0.4 2008R2Plus SSL (64 bit)", "7.0.4",
			[]name{{"quillforge", "server"}, {"quillforge", "quillforge_server"}}, []name{{"quillforge", "client"}, {"otherco", "server"}}},
		{"Brightloom LLC", "Brightloom Studio Community 2022", "17.4.2",
			[]name{{"brightloom", "studio"}, {"brightloom", "studio_2022"}, {"brightloom", "studio_community"}}, []name{{"brightloom", "studio_code"}}},
		{"Brightloom LLC", "Brightloom Reader Beta", "3.1", []name{{"brightloom", "reader"}, {"brightloom", "reader_desktop"}, {"brightloom", "reader_for_windows"}}, nil},
		{"Quillforge Inc.", "Quillforge Script 3.13.7 Documentation (64-bit)", "3.13.7", nil, []name{{"quillforge", "script"}}},
		{"Quillforge Inc.", "Quillforge Sync - Provider Services", "2.1", nil, []name{{"quillforge", "sync"}}},
		{"Quillforge Inc.", "Quillforge Backup & Sync", "4.1", []name{{"quillforge", "backup_and_sync"}, {"quillforge", "quillforge_backup_&_sync"}}, []name{{"quillforge", "backup"}}},
		{"Quillforge Inc.", "Quillforge Brand and Style", "4.1", []name{{"quillforge", "brand_&_style"}, {"quillforge", "brand_and_style"}}, []name{{"quillforge", "br_style"}}},
		{"Quillforge Web Services", "Quillforge Vault", "1.2", []name{{"quillforge", "vault"}, {"quillforgewebservices", "vault"}}, []name{{"quill", "vaults"}}},
		{"Brightloom LLC", "Brightloom Shell 7-x64", "7.4.0.0", []name{{"brightloom", "shell"}, {"brightloom", "shell_7"}}, nil},
		{"Brightloom LLC", "Brightloom Shell 7-preview-arm64", "7.4.0.0", []name{{"brightloom", "shell"}}, nil},
		{"Brightloom LLC", "Brightloom Converter 2-in-1", "3.0", nil, []name{{"brightloom", "converter"}}},
		// a project a list files under its own name, whoever signs its installer
		{"Jane Example", "Marblewren", "9.1", []name{{"marblewren", "marblewren"}, {"marblewren_project", "marblewren"}}, []name{{"acme", "marblewren"}}},
		{"Jane Example", "Wren", "9.1", nil, []name{{"wren", "wren"}}}, // a short common word may be two products
		{"Marblewren Contributors", "marblewren-1.13", "1.13", []name{{"marblewren", "marblewren"}}, nil},
		// everyday words alone name a program only beside its maker, in full or by its first words
		{"Quillforge", "Quillforge Client", "3.6", []name{{"quillforge", "client"}, {"quillforge_project", "quillforge_client"}}, []name{{"quill", "client"}, {"quillforgeworks", "client"}}},
		{"CN=Quillforge Web Services, O=Quillforge Web Services, C=US", "Quillforge Client", "3.6", []name{{"quillforge", "client"}}, []name{{"quill", "client"}}},
		{"Quillforge", "Quillforge Backup & Sync", "4.1", []name{{"quillforge", "backup_and_sync"}}, []name{{"quill", "backup_and_sync"}, {"quill", "backup_sync"}}},
		{"Quillforge Corporation", "Quillforge Management Console", "4.1", []name{{"quillforge", "management_console"}}, []name{{"quillforgebras", "management_console"}}},
		{"Quillforge FZ-LLC", "Quillforge Desktop", "5.1", []name{{"quillforge", "desktop"}, {"quillforge", "quillforge_desktop"}}, []name{{"quill", "desktop"}}},
		{"Quillforge Corporation", "Quillforge Software Installer", "24.7", []name{{"quillforge", "software_installer"}},
			[]name{{"quillforge_board_kit_firmware_update_tool_software", "quillforge_board_kit_firmware_update_tool_software"}}},
		{"Marble River Technologies", "ScreenDrive", "5.0", []name{{"marblerivertech", "screendrive"}}, nil}, // a word its maker coined of two of them is a name
		// what the program's own name begins with is its maker's shorter name, unless that is an everyday word too
		{"QuillSoft", "Quill Viewer Component", "3.0", []name{{"quill", "viewer_component"}, {"quillsoft", "viewer_component"}}, []name{{"quills", "viewer_component"}}},
		{"QuillSoft", "QuillSoft Viewer Component", "3.0", []name{{"quillsoft", "viewer_component"}}, []name{{"quill", "viewer_component"}}},
		{"RemoteSoft", "Remote Viewer", "3.0", nil, []name{{"remote", "viewer"}}},
		// nor are they one project's own name, written apart or joined, nor a maker's shorter one
		{"Jane Example", "Download Manager", "5.1", nil, []name{{"download-manager", "download_manager"}, {"download_manager_project", "download_manager"}}},
		{"Jane Example", "VideoDownloader", "0.7", nil, []name{{"video_downloader_project", "video_downloader"}}},
		{"Desktop Plus", "Desktop Plus", "3.6", nil, []name{{"desktop", "desktop"}}},
		// two names are not one because each loses a word of its own
		{"Quillforge Limited", "Quillforge SSH Server", "9.6", []name{{"quillforge", "ssh_server"}, {"quillforge", "ssh"}}, []name{{"quillforge", "ssh_client"}}},
	} {
		n := LineNames(c.publisher, c.program, c.program, c.version)
		for _, x := range c.yes {
			if !reaches(n, x[0], x[1]) {
				t.Errorf("%s | %s is not read as %s:%s", c.publisher, c.program, x[0], x[1])
			}
		}
		for _, x := range c.no {
			if reaches(n, x[0], x[1]) {
				t.Errorf("%s | %s is read as %s:%s", c.publisher, c.program, x[0], x[1])
			}
		}
	}
}

// Every list name that reaches a program is found by its keys: the matcher asks Reaches only of the names they lead to.
func TestNames_KeysLeadToEveryNameReached(t *testing.T) {
	t.Parallel()
	programs.Each(func(p programs.Program) {
		for _, x := range p.Installed {
			n := LineNames(x.Publisher, x.Name, x.Name, "")
			for _, l := range slices.Concat(p.Listed, p.Other) {
				name := ListedNameOf(l.Vendor, l.Product)
				k := name.Keys()
				if n.Reaches(&name) && !slices.ContainsFunc(k[:], func(k string) bool { return slices.Contains(n.Keys(), k) }) {
					t.Errorf("%s | %s reaches %s:%s, and no key of it leads there: %v, %v", x.Publisher, x.Name, l.Vendor, l.Product, k, n.Keys())
				}
			}
		}
	})
}

// A list's row about an extension of another program, or a package no company makes, is the program's only by its maker itself or the table.
func TestNames_AnAddonIsNoProgramOfALikeName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		publisher, program, vendor, product string
		asProgram, asAddon                  bool // reached as a program's row, and as an addon's
	}{
		{"Quillforge Web Services", "Quillforge Vault", "quillforgewebservices", "vault", true, true},
		{"Quillforge Web Services", "Quillforge Vault", "quillforge", "vault", true, false},
		{"Jane Example", "Marblewren", "marblewren_project", "marblewren", true, false},
		{"Jane Example", "Marblewren", "marblewren", "marblewren", true, false},
		{"Ansgar Becker", "HeidiSQL", "heidisql", "portable", true, true}, // the table's name
	} {
		n, l := LineNames(c.publisher, c.program, c.program, "1.2"), ListedNameOf(c.vendor, c.product)
		if got := n.Reaches(&l); got != c.asProgram {
			t.Errorf("%s | %s read as %s:%s: %v, want %v", c.publisher, c.program, c.vendor, c.product, got, c.asProgram)
		}
		l.Addon = true
		if got := n.Reaches(&l); got != c.asAddon {
			t.Errorf("%s | %s read as the addon %s:%s: %v, want %v", c.publisher, c.program, c.vendor, c.product, got, c.asAddon)
		}
	}
}

// A "+" after a word tells a program from the one without it, though a list's name has lost it.
func TestReviewedNames_APlusIsPartOfTheName(t *testing.T) {
	t.Parallel()
	if n := LineNames("Logitech", "Logi Options+", "Logi Options+", "1.92"); !reaches(n, "logitech", "options_plus") || reaches(n, "logitech", "options") {
		t.Error("Logi Options+ is read as the older Logitech Options, or not as Options Plus")
	}
	if n := LineNames("Logitech", "Logitech Options", "Logitech Options", "9.50"); !reaches(n, "logitech", "options") {
		t.Error("Logitech Options is not read as its own name")
	}
}

// The reviewed table does what it says: each program is read by every list name it is given and by none it is told is another product,
// and no row says what another row or the program's own name contradicts.
func TestReviewedNames_AreRead(t *testing.T) {
	t.Parallel()
	installed, packages, rows := map[string]string{}, map[string]bool{}, 0
	programs.Each(func(p programs.Program) {
		rows++
		if len(p.Installed)+len(p.Packages) == 0 || len(p.Listed)+len(p.Other) == 0 {
			t.Fatalf("a row with no program or no list name: %+v", p)
		}
		row := slices.Concat(p.Packages, []string{""})[0]
		if len(p.Installed) > 0 {
			row = p.Installed[0].Name
		}
		for _, l := range slices.Concat(p.Listed, p.Other, p.InEntry) {
			if l.Vendor == "" || l.Product == "" || Norm(l.Vendor) != l.Vendor || Norm(l.Product) != l.Product {
				t.Errorf("%s: the list name %q %q is not two names in letters and digits", row, l.Vendor, l.Product)
			}
			if m := MakerKey(l.Vendor); m == "java" || m == "openjdk" || Norm(l.Product) == "jdk" || Norm(l.Product) == "jre" {
				t.Errorf("%s: a build of Java belongs to the catalogue (its version schemes), not to this table", row)
			}
		}
		for _, x := range p.Packages {
			if k := strings.Join(packageWords(x), " "); packages[k] {
				t.Errorf("package %s is in the table twice", x)
			} else {
				packages[k] = true
			}
			n := PackageNames(x, observe.PkgMeta{})
			for _, l := range p.Listed {
				if !reaches(n, l.Vendor, l.Product) {
					t.Errorf("package %s is not read as its list name %s:%s", x, l.Vendor, l.Product)
				}
			}
			for _, l := range p.Other {
				if reaches(n, l.Vendor, l.Product) {
					t.Errorf("package %s is read as %s:%s, which the table says is another product", x, l.Vendor, l.Product)
				}
			}
		}
		for _, x := range p.Installed {
			if strings.Contains(x.Publisher+x.Name, "@") {
				t.Errorf("%s | %s holds an address", x.Publisher, x.Name)
			}
			if strings.TrimSpace(x.Name) == "" || strings.TrimSpace(x.Name) != x.Name {
				t.Errorf("a program with no name, or with spaces around it: %q", x.Name)
				continue
			}
			k := installedKey(x.Publisher, nameForms(x.Name, "")[0])
			if other, dup := installed[k]; dup {
				t.Errorf("%s | %s is in the table twice: also as %s", x.Publisher, x.Name, other)
			}
			installed[k] = x.Publisher + " | " + x.Name
			n := LineNames(x.Publisher, x.Name, x.Name, "")
			for _, l := range p.Listed {
				if !reaches(n, l.Vendor, l.Product) {
					t.Errorf("%s | %s is not read as its list name %s:%s", x.Publisher, x.Name, l.Vendor, l.Product)
				}
			}
			for _, l := range p.Other {
				if reaches(n, l.Vendor, l.Product) {
					t.Errorf("%s | %s is read as %s:%s, which the table says is another product", x.Publisher, x.Name, l.Vendor, l.Product)
				}
			}
			for _, l := range p.InEntry {
				if reaches(n, l.Vendor, l.Product) || !reaches(n.InOwnEntry(), l.Vendor, l.Product) {
					t.Errorf("%s | %s: %s:%s is to be its name in an exploited list's entry of it and nowhere else", x.Publisher, x.Name, l.Vendor, l.Product)
				}
			}
		}
	})
	if rows < 500 {
		t.Errorf("the table has %d products: it was cut", rows)
	}
}

// A program the table knows by its publisher is also read under a publisher written otherwise, by its name when that is distinctive, and by
// a list name it is already known by.
func TestReviewedNames_FoundByAnotherPublisherOrListName(t *testing.T) {
	t.Parallel()
	var p programs.Program
	programs.Each(func(x programs.Program) {
		if p.Installed == nil && len(x.Listed) > 0 && len(x.Installed) > 0 && len(strings.Fields(x.Installed[0].Name)) == 2 && len(x.Other) == 0 {
			p = x
		}
	})
	l := p.Listed[0]
	if n := LineNames("Somebody Else Entirely", p.Installed[0].Name, p.Installed[0].Name, ""); !reaches(n, l.Vendor, l.Product) {
		t.Errorf("%s of another publisher is not read as %s:%s", p.Installed[0].Name, l.Vendor, l.Product)
	}
	if name := p.Installed[0].Name + " Plus"; reaches(LineNames("Somebody Else Entirely", name, name, ""), l.Vendor, l.Product) {
		t.Errorf("%s of another publisher is read as %s:%s", name, l.Vendor, l.Product)
	}
	if reaches(LineNames("Somebody Else Entirely", "Remote Desktop", "Remote Desktop", ""), "microsoft", "remote_desktop_client") {
		t.Error("a name of everyday words is one maker's product whoever publishes it")
	}
	if n := LineNames("Somebody Else Entirely", "Zz", "Zz", "", [2]string{l.Vendor, l.Product}); !reaches(n, p.Listed[len(p.Listed)-1].Vendor, p.Listed[len(p.Listed)-1].Product) {
		t.Errorf("a line known as %s:%s is not read by the table's other names of it", l.Vendor, l.Product)
	}
}

// Two lists name the product of one CVE under two makers, or under one maker's two spellings; an extension of it is another product.
func TestListedName_SameProduct(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		v1, p1, v2, p2 string
		want           bool
	}{
		{"MarbleAI", "quillgate", "Quillgate", "Quillgate", true},
		{"quillgate_project", "quill_gate", "marble", "quillgate", true},
		{"Marble Labs", "Quillgate Server", "marble", "quillgate_server", true},
		{"marble", "quillgate_firmware", "acme", "quillgate", true},
		{"marble", "quillgate_form_plugin", "marble", "quillgate", false},
		{"marble", "7", "acme", "7", false},
		{"Marble", `marble_backup_\&_sync`, "marble", "backupandsync", true},
		{"marble", "marble", "marble", "platform", false}, // the maker's own name: MakersOwn
	} {
		a, b := ListedNameOf(c.v1, c.p1), ListedNameOf(c.v2, c.p2)
		if a.SameProduct(&b) != c.want || b.SameProduct(&a) != c.want {
			t.Errorf("%s:%s and %s:%s one product: want %v", c.v1, c.p1, c.v2, c.p2, c.want)
		}
	}
}

// A list may know a maker by its one product, and give the maker's name for it.
func TestListedName_MakersOwn(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		v1, p1, v2, p2 string
		want           bool
	}{
		{"Marblewren", "marblewren", "marblewren", "platform", true},
		{"Marblewren Labs", "Marblewren", "marblewren", "oss", true},
		{"marblewren", "Marblewren CMS", "marblewren", "marblewren", true},
		{"marblewren", "studio", "marblewren", "platform", false},
		{"acme", "marblewren", "marblewren", "platform", false}, // another maker's
		{"", "", "marblewren", "marblewren", false},
	} {
		a, b := ListedNameOf(c.v1, c.p1), ListedNameOf(c.v2, c.p2)
		if a.MakersOwn(&b) != c.want || b.MakersOwn(&a) != c.want {
			t.Errorf("%s:%s and %s:%s by the maker's name: want %v", c.v1, c.p1, c.v2, c.p2, c.want)
		}
	}
}

// What a device itself runs is known by its product's name and its maker's names. The catalogue may show it by the words of a program ("Ubiquiti
// UniFi": the access point's system, and the controller's name on a computer), and a list's "app" is a phone's.
func TestSystemNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product, listVendor, listProduct string
		want                                     bool
	}{
		{"Ubiquiti", "UniFi OS", "ui", "unifi_os", true},
		{"Ubiquiti", "UniFi OS", "Ubiquiti Inc", "UniFi OS", true},
		{"Ubiquiti", "UniFi OS", "Ubiquiti Inc", "UniFi Network Application", false},
		{"TP-Link", "Omada", "tp-link", "omada", true},
		{"TP-Link", "Omada", "TP-Link", "Omada App", false},
		{"Deciso", "OPNsense", "opnsense", "opnsense", true},
		{"Cisco", "IOS XE", "Cisco", "Cisco IOS XE Software", true},
		{"Cisco", "Adaptive Security Appliance (ASA)", "Cisco", "Adaptive Security Appliance Software", true},
		{"Microsoft", "Windows Server 2022", "Microsoft", "Windows Server", false}, // a release of it is not every release
		{"Red Hat", "Enterprise Linux", "redhat", "enterprise_linux_desktop", false},
		{"Linux", "Kernel", "Linux", "Linux", true}, // the reviewed table's names of that very name
		{"Linux", "Kernel", "Google", "Linux Kernel", true},
	} {
		l := ListedNameOf(c.listVendor, c.listProduct)
		if got := SystemNames(c.vendor, c.product).Reaches(&l); got != c.want {
			t.Errorf("%s %s reached by %s|%s: %v, want %v", c.vendor, c.product, c.listVendor, c.listProduct, got, c.want)
		}
	}
}

func TestDeviceSystem(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vendor, product string
		want            bool
	}{
		{"Fortinet", "FortiOS", true}, {"Ubiquiti", "UniFi OS", true}, {"TP-Link", "Omada", true}, {"Deciso", "OPNsense", true}, {"QNAP", "QTS", true},
		{"VMware", "ESXi", true}, {"Microsoft", "Windows Server 2022", true}, {"Red Hat", "Enterprise Linux", true}, {"Google", "Android", true},
		{"VMware", "vCenter Server", false}, {"Oracle", "MySQL", false}, {"Google", "Chrome", false}, {"ISC", "BIND", false}, {"TeamViewer", "Desktop", false},
		{"Fortinet", "FortiClient", false}, {"Quillstack", "Fernwheel", false},
	} {
		if got := DeviceSystem(c.vendor, c.product); got != c.want {
			t.Errorf("DeviceSystem(%q, %q) = %v, want %v", c.vendor, c.product, got, c.want)
		}
	}
}

// A maker that files several products under one name: an entry is about the one its own words name first, and a program reads the name only
// there.
func TestSharedName(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"Mattermost Desktop App versions <=6.3 6.0.3 6.3.2.0 fail to bound the widget's size, which lets a server end the app.":     "mattermostdesktop",
		"Mattermost Desktop fails to validate a mattermost server redirection.":                                                     "mattermostdesktop",
		"Mattermost versions 11.2.x <= 11.2.4 fail to validate the landing page that asks people to open links in the desktop app.": "",
		"Mattermost versions 10.5.x <= 10.5.1 fail to check a message, which lets an attacker crash the Mattermost Desktop App.":    "",
		"Mattermost Mobile Apps versions <=2.37 fail to verify a server.":                                                           "",
		"The product sold by Mattermost. Desktop users are not affected.":                                                           "",
		"": "",
	} {
		if v, p, ok := SharedName("mattermost", "mattermost", text); p != want || ok != (want != "") || ok && v != "mattermost" {
			t.Errorf("%q is about %q %q (%v), want %q", text, v, p, ok, want)
		}
	}
	if _, _, ok := SharedName("acme", "mattermost", "Mattermost Desktop App versions before 6.3"); ok || Shared("acme", "mattermost") || Shared("mattermost", "mattermostdesktop") {
		t.Error("a name no product shares is read as a shared one")
	}
	n := LineNames("Mattermost, Inc.", "Mattermost", "Mattermost", "6.3.2.0")
	if reaches(n, "mattermost", "mattermost") || !reaches(n, "mattermost", "mattermostdesktop") || !reaches(n, "mattermost", "mattermost_desktop") {
		t.Error("the desktop app is not known by its own list names alone")
	}
	if l := ListedNameOf("mattermost", "mattermost"); !n.Shares(&l) || !n.Another(&l) || !n.InOwnEntry().Reaches(&l) {
		t.Error("the shared name is not the app's in an entry about it alone")
	}
}

// A program an agent found under its maker's name alone is what a list calls the maker's desktop app; a product a person picked by that name, and
// a program with a name of its own, are not.
func TestInstalledNames_AMakersNameAloneIsItsDesktopApp(t *testing.T) {
	t.Parallel()
	for _, c := range [][3]string{{"Quillforge Messenger, LLC", "Quillforge", ""}, {"Quillforge, Inc.", "Quillforge Beta", ""}, {"Quillforge Support", "Quillforge", "x"}} {
		n := InstalledNames(c[0], c[1], c[1], "8.1")
		for _, p := range []string{"quillforge-desktop", "desktop", "Quillforge Desktop App", "quillforge_desktop_client", "Quillforge for Windows"} {
			if !reaches(n, "quillforge", p) {
				t.Errorf("%s | %s is not read as quillforge:%s", c[0], c[1], p)
			}
		}
		for _, x := range [][2]string{{"quillforge", "server"}, {"quillforge", "android"}, {"quillforge", "client"}, {"quill", "desktop"}, {"quillforgebras", "desktop"}} {
			if reaches(n, x[0], x[1]) {
				t.Errorf("%s | %s is read as %s:%s", c[0], c[1], x[0], x[1])
			}
		}
	}
	if reaches(LineNames("Quillforge, Inc.", "Quillforge", "Quillforge", "8.1"), "quillforge", "desktop") {
		t.Error("a product a person picked by its maker's name is read as the maker's desktop app")
	}
	// another program of the maker, by a name in another script too, and another app whose publisher is named like it
	for _, c := range [][2]string{{"Quillforge, Inc.", "Quillforge Server"}, {"Quillforge, Inc.", "Quillforge 日本語入力"}, {"Quillforge Chat", "Quillforge Chat"}} {
		if reaches(InstalledNames(c[0], c[1], c[1], "8.1"), "quillforge", "desktop") {
			t.Errorf("%s | %s is read as the desktop app of quillforge", c[0], c[1])
		}
	}
}
