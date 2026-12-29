package agentintake

import (
	"maps"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

// program is one Uninstall entry of the programs query.
func program(name, version string) row {
	return row{"name": name, "version": version, "publisher": "Microsoft Corporation", "reg_key": ""}
}

// partsByVersion is the parts of the .NET rows of items, by version.
func partsByVersion(t *testing.T, items []observe.Software) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, s := range items {
		switch {
		case s.Vendor == "Microsoft" && s.Product == ".NET" && s.Version != "":
			if _, two := out[s.Version]; two {
				t.Errorf("two .NET rows of %s", s.Version)
			}
			out[s.Version] = s.Meta.Parts
		case s.Meta.Parts != "":
			t.Errorf("parts on another row: %+v", s)
		}
		if s.Meta.Clean() != s.Meta {
			t.Errorf("metadata the inventory would change: %+v", s.Meta)
		}
	}
	return out
}

// Each .NET row says which parts of .NET the same list shows at its version: the desktop runtime at that very version (registered or
// named), the SDK of its release line. One version installed for two processors is one row. A hosting bundle is ASP.NET Core's.
func TestDotnet_RowsSayTheirParts(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		programs []row
		want     map[string]string
	}{
		"registered frameworks": {
			programs: []row{
				fxRow("WOW6432Node\\", "x64", "Microsoft.NETCore.App", "8.0.19"),
				fxRow("WOW6432Node\\", "x86", "Microsoft.NETCore.App", "8.0.19"), // without the desktop runtime: still one row
				fxRow("WOW6432Node\\", "x64", "Microsoft.WindowsDesktop.App", "8.0.19"),
				fxRow("WOW6432Node\\", "x64", "Microsoft.NETCore.App", "6.0.25"),
				fxRow("WOW6432Node\\", "x64", "Microsoft.WindowsDesktop.App", "8.0.20"), // no runtime row: its own
				fxRow("WOW6432Node\\", "x64", "Microsoft.AspNetCore.App", "8.0.19"),
				program("Microsoft .NET SDK 8.0.404 (x64) from Visual Studio", "8.4.404.0"),
				program("Microsoft .NET 6.0.36 - Windows Server Hosting", "6.0.36.24516"),
			},
			want: map[string]string{"8.0.19": "desktop runtime sdk", "8.0.20": "desktop runtime sdk", "6.0.25": "runtime"},
		},
		"Uninstall entries only": {
			programs: []row{
				program("Microsoft .NET Runtime - 8.0.0 (x64)", "64.0.5329"),
				program("Microsoft .NET Runtime - 8.0.0 (x86)", "64.0.5329"),
				program("Microsoft Windows Desktop Runtime - 8.0.0 (x64)", "64.0.5329"),
				program("Microsoft .NET Runtime - 8.0.14 (x64)", "64.56.29490"),
				program("Microsoft .NET Runtime - 3.1.32 (x64)", "24.128.31915"),
				program("Microsoft .NET Core SDK 3.1.426 (x64)", "3.1.426.22580"),
				program("Microsoft .NET SDK 9.0.100 (x64)", "9.1.24.55"), // another line than every runtime
				program("Microsoft .NET Runtime", "1.0"),                 // no version in the name: no version, no parts
			},
			want: map[string]string{"8.0.0": "desktop runtime", "8.0.14": "runtime", "3.1.32": "runtime sdk"},
		},
		"a preview": {
			programs: []row{
				fxRow("WOW6432Node\\", "x64", "Microsoft.NETCore.App", "10.0.0-rc.2.25502.107"),
				fxRow("WOW6432Node\\", "x64", "Microsoft.WindowsDesktop.App", "10.0.0-rc.2.25502.107"),
				fxRow("WOW6432Node\\", "x64", "Microsoft.NETCore.App", "10.0.0"),
				program("Microsoft .NET SDK 10.0.100-rc.2.25502.107 (x64)", "10.1.25.2107"),
			},
			want: map[string]string{"10.0.0-rc.2.25502.107": "desktop runtime sdk", "10.0.0": "runtime sdk"},
		},
	} {
		items, _ := mapPackages(map[string][]row{"programs": c.programs}, maxRows)
		if got := partsByVersion(t, items); !maps.Equal(got, c.want) {
			t.Errorf("%s: parts %q, want %q", name, got, c.want)
		}
	}
}

// Wazuh gives the programs without registry values, and Linux package lists name the SDK by its release line: the parts are read the
// same way, and who built a package is told as without them.
func TestDotnet_PartsOfWazuhAndLinuxLists(t *testing.T) {
	t.Parallel()
	wazuh := wazuhSnaps([]wzPackage{
		{Format: "win", Name: "Microsoft .NET Runtime - 8.0.14 (x64)", Version: "64.56.29490", Vendor: "Microsoft Corporation"},
		{Format: "win", Name: "Microsoft Windows Desktop Runtime - 8.0.14 (x64)", Version: "64.56.29490", Vendor: "Microsoft Corporation"},
		{Format: "win", Name: "Microsoft .NET SDK 8.0.404 (x64)", Version: "8.4.404.0", Vendor: "Microsoft Corporation"},
	}, "")
	items, _ := mapPackages(wazuh, maxRows)
	if got, want := partsByVersion(t, items), map[string]string{"8.0.14": "desktop runtime sdk"}; !maps.Equal(got, want) {
		t.Errorf("Wazuh: parts %q, want %q", got, want)
	}
	deb := func(name, version string) row {
		return row{"name": name, "version": version, "source": "dotnet8 (8.0.110-8.0.10-0ubuntu1)", "archive": "Ubuntu"}
	}
	items, _ = mapPackages(map[string][]row{
		"os_version": {{"platform": "ubuntu"}},
		"deb_packages": {deb("dotnet-runtime-8.0", "8.0.10-0ubuntu1"), deb("dotnet-hostfxr-8.0", "8.0.10-0ubuntu1"),
			deb("dotnet-sdk-8.0", "8.0.110-0ubuntu1"), deb("dotnet-runtime-9.0", "9.0.1-0ubuntu1")},
	}, maxRows)
	if got, want := partsByVersion(t, items), map[string]string{"8.0.10": "runtime sdk", "9.0.1": "runtime"}; !maps.Equal(got, want) {
		t.Errorf("deb: parts %q, want %q", got, want)
	}
	for _, s := range items {
		if s.Product == ".NET" && s.Meta.Origin != observe.OriginDistribution {
			t.Errorf("the builder of %s: %q", s.Display, s.Meta.Origin)
		}
	}
	rpm := func(name, version string) row { return row{"name": name, "version": version, "release": "1.el9"} }
	items, _ = mapPackages(map[string][]row{"rpm_packages": {rpm("dotnet-runtime-8.0", "8.0.10"), rpm("dotnet-sdk-8.0", "8.0.110")}}, maxRows)
	if got, want := partsByVersion(t, items), map[string]string{"8.0.10": "runtime sdk"}; !maps.Equal(got, want) {
		t.Errorf("rpm: parts %q, want %q", got, want)
	}
	apk := func(name, version string) row { return row{"name": name, "version": version, "origin": name} }
	for sdk, want := range map[string]string{"dotnet8-sdk": "runtime sdk", "dotnet31-sdk": "runtime", "dotnet8-sdk-doc": "runtime"} {
		items, _ = mapPackages(map[string][]row{"apk_packages": {apk("dotnet-host", "8.0.11-r0"), apk(sdk, "8.0.111-r0")}}, maxRows)
		if got := partsByVersion(t, items); !maps.Equal(got, map[string]string{"8.0.11": want}) {
			t.Errorf("apk with %s: parts %q, want %q", sdk, got, want)
		}
	}
}

// The list is read whole before the rows are cut: an entry past the limit still says which parts a kept row has.
func TestDotnet_PartsOfACutList(t *testing.T) {
	t.Parallel()
	items, dropped := mapPackages(map[string][]row{"programs": {
		program("Microsoft .NET Runtime - 8.0.14 (x64)", "64.56.29490"),
		program("Microsoft Windows Desktop Runtime - 8.0.14 (x64)", "64.56.29490"), // past the limit too
		program("Microsoft .NET SDK 8.0.404 (x64)", "8.4.404.0"),
	}}, 1)
	if got, want := partsByVersion(t, items), map[string]string{"8.0.14": "desktop runtime sdk"}; !maps.Equal(got, want) || dropped == 0 {
		t.Errorf("parts %q (%d dropped), want %q", got, dropped, want)
	}
}
