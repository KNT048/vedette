package agentintake

import (
	"regexp"
	"strings"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// .NET's installed runtimes. Each .NET shared framework (Microsoft.NETCore.App, Microsoft.AspNetCore.App,
// Microsoft.WindowsDesktop.App) is installed per version side by side, and a vulnerability is fixed in the framework's own version.
// The Uninstall list does not say which are installed: the host and its resolver ("Microsoft .NET Host FX Resolver - 6.0.16") keep
// the version of the runtime that installed them after that runtime is gone, and a hosting bundle's entry names several frameworks.
// The runtime installers register each installed version under
// HKLM\SOFTWARE\[WOW6432Node\]dotnet\Setup\InstalledVersions\<arch>\sharedfx\<framework>, one value named by the version (for every
// runtime an installer put there, the frameworks `dotnet --list-runtimes` prints). The programs query reads those values
// with the list (programsQuery); each version of each framework the product catalogue names (its "windows" names) is a row under the
// framework's name, added before the list so an Uninstall entry of the same product and version is the same row. Every other Uninstall
// entry the catalogue maps still gives its row (a runtime entry the registry does not list, a hosting bundle's ASP.NET Core Module): a
// missed version is worse than one too many. Without those values (Wazuh, an agent on an older config) the runtimes' own Uninstall
// entries give the rows, as the catalogue maps them. The host and its resolver are never .NET (the catalogue's patterns).
//
// The runtime, the Windows Desktop runtime and the SDK share the catalogue product .NET, and their flaws are filed under it; ASP.NET
// Core has its own product. Each .NET row therefore says which of the three the same list shows at its version (PkgMeta.Parts,
// dotnetParts), so a flaw of a part that is not installed is not taken for the device's.

// dotnetFxKeyRE is a shared framework's key as osquery's registry table gives it; the captures are the architecture and the framework.
var dotnetFxKeyRE = regexp.MustCompile(`(?i)^HKEY_LOCAL_MACHINE\\SOFTWARE\\(?:WOW6432Node\\)?dotnet\\Setup\\InstalledVersions\\(x64|x86|arm64)\\sharedfx\\([A-Za-z][A-Za-z0-9.]{0,63})$`)

// dotnetVersionRE is a framework version as the installers name the value: "8.0.19", a preview's "10.0.0-rc.2.25502.107".
var dotnetVersionRE = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}(?:-[0-9A-Za-z.]{1,40})?$`)

// fxVersion is one installed framework version.
type fxVersion struct {
	display, version string
	p                productid.Product
}

// fxVersions is what the registered framework versions of one programs list give: their rows.
type fxVersions struct {
	rows []fxVersion
}

// dotnetFrameworks reads the registered framework versions of the programs rows; a framework the catalogue does not name, a value
// that is no version and a key of another place give nothing.
func dotnetFrameworks(rows []row) fxVersions {
	var out fxVersions
	for _, r := range rows {
		m := dotnetFxKeyRE.FindStringSubmatch(r["reg_key"])
		if m == nil || !dotnetVersionRE.MatchString(r["version"]) {
			continue
		}
		p, ok := productid.Resolve(productid.Windows, m[2], "", "")
		if !ok {
			continue
		}
		out.rows = append(out.rows, fxVersion{display: m[2] + " " + r["version"] + " (" + m[1] + ")", version: r["version"], p: p})
	}
	return out
}

// The names the parts are read from, besides the registered frameworks. A desktop runtime's Uninstall entry states the version it
// installs; an SDK's states its own version ("8.0.404", a feature band of release line 8.0), which is never a runtime's, so only its
// line counts. Workload, manifest and template entries of an SDK do not begin like this. Linux names the SDK's package by its line
// ("dotnet-sdk-8.0"); Arch's newest is plain "dotnet-sdk", whose line is its version's, and Alpine writes the line into the name's first
// word ("dotnet8-sdk", "dotnet31-sdk").
var (
	dotnetDesktopRE = regexp.MustCompile(`(?i)^microsoft windows desktop runtime\s*-?\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5})`)
	dotnetSDKRE     = regexp.MustCompile(`(?i)^microsoft \.net (?:core )?sdk\s*-?\s*([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,5}`)
	dotnetSDKPkgRE  = regexp.MustCompile(`^dotnet-sdk(?:-([0-9]{1,3}\.[0-9]{1,3}))?$`)
	dotnetSDKApkRE  = regexp.MustCompile(`^dotnet([0-9]{1,2})-sdk$`)
	dotnetLineRE    = regexp.MustCompile(`^(?:[0-9]{1,9}:)?([0-9]{1,3}\.[0-9]{1,3})\.`)
)

// dotnetParts writes on every .NET row with a version the parts of .NET the request's lists show at it: the runtime always, the
// desktop runtime when a registered framework or an entry names it at that very version, the SDK when one of the row's release line is
// installed. It reads the lists whole, not the rows kept, so a list cut at its row limit or two entries joined into one row change
// nothing. Who built the package is not touched.
func dotnetParts(items []observe.Software, snaps map[string][]row) {
	dotnet, ok := productid.ByID("dotnet")
	if !ok {
		return
	}
	desktop, sdk := map[string]bool{}, map[string]bool{} // versions of the desktop runtime, release lines of the SDKs
	for _, r := range snaps["programs"] {
		if m := dotnetFxKeyRE.FindStringSubmatch(r["reg_key"]); m != nil {
			if strings.EqualFold(m[2], "Microsoft.WindowsDesktop.App") {
				desktop[r["version"]] = true
			}
		} else if r["reg_key"] == "" {
			if m := dotnetDesktopRE.FindStringSubmatch(r["name"]); m != nil {
				desktop[m[1]] = true
			}
			if m := dotnetSDKRE.FindStringSubmatch(r["name"]); m != nil {
				sdk[m[1]] = true
			}
		}
	}
	for _, list := range []string{"deb_packages", "rpm_packages", "pacman_packages"} {
		for _, r := range snaps[list] {
			m := dotnetSDKPkgRE.FindStringSubmatch(r["name"])
			if m == nil {
				continue
			}
			if line := m[1]; line != "" {
				sdk[line] = true
			} else if v := dotnetLineRE.FindStringSubmatch(r["version"]); v != nil {
				sdk[v[1]] = true
			}
		}
	}
	for _, r := range snaps["apk_packages"] {
		if m := dotnetSDKApkRE.FindStringSubmatch(r["name"]); m != nil {
			line := m[1] + ".0"
			if m[1] == "31" { // .NET Core 3.1, the one line whose minor number is in the name
				line = "3.1"
			}
			sdk[line] = true
		}
	}
	for i, s := range items {
		if s.Vendor != dotnet.Vendor || s.Product != dotnet.Product || s.Version == "" {
			continue
		}
		var parts []string // in the order PkgMeta keeps them
		if desktop[s.Version] {
			parts = append(parts, "desktop")
		}
		parts = append(parts, "runtime")
		if v := dotnetLineRE.FindStringSubmatch(s.Version); v != nil && sdk[v[1]] {
			parts = append(parts, "sdk")
		}
		items[i].Meta.Parts = strings.Join(parts, " ")
	}
}
