package findings

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/productid"
)

// Microsoft's .NET security announcements (feeds dotnet-announcements) as a source listing parts: they place a CVE in the runtime,
// ASP.NET Core, the Windows Desktop runtime, the SDK or a package, and may limit it to some systems, where NVD's row says ".NET" and a
// version for all of them. The cases are Microsoft's own statements.

const partsRef = "https://github.com/dotnet/announcements/issues/400"

var (
	partRuntime = LinePart{ID: "runtime", Name: "the .NET runtime", Kind: PartOwn}
	partDesktop = LinePart{ID: "desktop", Name: "the Windows Desktop runtime", Kind: PartBeside}
	partSDK     = LinePart{ID: "sdk", Name: "the .NET SDK", Kind: PartBeside}
	partASP     = LinePart{ID: "aspnetcore", Name: "ASP.NET Core", Kind: PartApart}
	partPackage = LinePart{ID: "package", Name: "a NuGet package an app brings with it", Kind: PartApart}
	partUnread  = LinePart{}
)

func inPartsCover(t *testing.T, in ...LinePart) LineCover {
	return LineCover{Source: "dotnet-announcements", Product: dotnetKey(t), Ref: partsRef, Name: "Microsoft (in its .NET security announcements)",
		StatedAt: dotnetDay, Absent: "unknown", Rank: LineRankVendor, Listed: ListedParts, In: in}
}

func inPartsRow(t *testing.T, line, from, fixed string, systems ...string) LineRow {
	return LineRow{Source: "dotnet-announcements", Product: dotnetKey(t), Line: line, Status: "affected", Introduced: from, Fixed: fixed, Explicit: true, Platforms: systems}
}

// partsPC is a Windows PC whose agent lists .NET at version with parts beside it ("" : the list does not say).
func partsPC(version, parts string) Asset {
	s := dotnetSW(version)
	s.Meta = observe.PkgMeta{Parts: parts}
	return Asset{ID: "a-1", Name: "pc01", OS: gpWin, AgentOS: gpWin, Software: []Software{s}}
}

func TestPartsVerdict(t *testing.T) {
	t.Parallel()
	const cve = "CVE-2026-109475"
	family := dotnetNVD("8.0.0", "8.0.34") // NVD: ".NET" from 8.0.0 before 8.0.34, whatever part it is
	run, desk, sdk := inPartsRow(t, "8.0", "8.0.0", "8.0.34"), inPartsRow(t, "8.0/desktop", "8.0.0", "8.0.34", "windows"), inPartsRow(t, "8.0/sdk", "", "")
	oneWay := func(v *Vuln) {
		v.Lines, v.LineCovers = append(v.Lines, dotnetFixed(t, "8.0", "8.0.34")), append(v.LineCovers, dotnetCover(t, dotnetDay))
	}
	for _, c := range []struct {
		name    string
		a       Asset
		in      []LinePart
		rows    []LineRow
		change  func(*Vuln)
		verdict lineVerdict
		out     outcome
		says    string // in the evidence
	}{
		{"in the runtime, below the fix", partsPC("8.0.19", "runtime"), []LinePart{partRuntime}, []LineRow{run}, nil, lineAffected, outMatch,
			"Microsoft (in its .NET security announcements) fixed " + cve + " in 8.0.34 for release line 8.0 (" + partsRef + ")"},
		{"in the runtime, below the fix, NVD has no row yet", partsPC("8.0.19", "runtime"), []LinePart{partRuntime}, []LineRow{run},
			func(v *Vuln) { v.Affected, v.NVDAnswered = nil, false }, lineAffected, outMatch, "until it installs that release or a later one"},
		{"in the runtime, at the fix", partsPC("8.0.34", "runtime"), []LinePart{partRuntime}, []LineRow{run}, nil, lineFixed, outNotAffected, "in 8.0.34; version 8.0.34 is at or past it"},
		{"in the runtime, a line the vendor does not list", partsPC("6.0.25", "runtime"), []LinePart{partRuntime}, []LineRow{run},
			func(v *Vuln) { v.Affected = []Affected{dotnetNVD("6.0.0", "8.0.34")} }, lineNone, outMatch, "inside the range"},
		{"in the runtime, a preview of the line", partsPC("8.0.0-rc.2.23479.6", "runtime"), []LinePart{partRuntime}, []LineRow{run}, nil, lineNone, outNone, ""},
		// other systems
		{"in the runtime on Linux and macOS, a Windows PC", partsPC("8.0.19", "runtime"), []LinePart{partRuntime},
			[]LineRow{inPartsRow(t, "8.0", "8.0.0", "8.0.34", "macos", "linux")}, nil, lineUnaffected, outNotAffected,
			"limits " + cve + " to Linux and macOS (" + partsRef + "), and this device's agent reports Windows"},
		{"in the runtime on Windows, a Windows PC", partsPC("8.0.19", "runtime"), []LinePart{partRuntime},
			[]LineRow{inPartsRow(t, "8.0", "8.0.0", "8.0.34", "windows")}, nil, lineAffected, outMatch, ""},
		// parts
		{"in the Desktop runtime, which the PC lacks", partsPC("8.0.19", "runtime"), []LinePart{partDesktop}, []LineRow{desk}, nil, lineUnaffected, outNotAffected,
			"places " + cve + " in the Windows Desktop runtime (" + partsRef + "), not in .NET itself, and the software list of this device shows no such part beside version 8.0.19"},
		{"in the Desktop runtime, which the PC has", partsPC("8.0.19", "desktop runtime"), []LinePart{partDesktop}, []LineRow{desk}, nil, lineAffected, outMatch,
			"fixed " + cve + " (a flaw of the Windows Desktop runtime) in 8.0.34"},
		{"in the Desktop runtime at its fix, which the PC may have", partsPC("8.0.34", ""), []LinePart{partDesktop}, []LineRow{desk}, nil, lineFixed, outNotAffected, ""},
		{"in the Desktop runtime, the list does not say", partsPC("8.0.19", ""), []LinePart{partDesktop}, []LineRow{desk}, nil, lineNone, outMatch, "inside the range"},
		{"in ASP.NET Core", partsPC("8.0.19", ""), []LinePart{partASP}, nil, nil, lineUnaffected, outNotAffected, "places " + cve + " in ASP.NET Core (" + partsRef + "), not in .NET itself. "},
		{"in a package and ASP.NET Core", partsPC("8.0.19", "runtime"), []LinePart{partASP, partPackage}, nil, nil, lineUnaffected, outNotAffected,
			"in ASP.NET Core and a NuGet package an app brings with it"},
		{"in ASP.NET Core and a part the vendor names in no way the box reads", partsPC("8.0.19", "runtime"), []LinePart{partASP, partUnread}, nil, nil, lineNone, outMatch, ""},
		{"in the Desktop runtime and the runtime, the PC has the runtime", partsPC("8.0.19", "runtime"), []LinePart{partDesktop, partRuntime}, []LineRow{desk, run}, nil, lineAffected, outMatch, ""},
		// the SDK: no release of its own on the runtime's line, the release data names it
		{"in the SDK, which the PC lacks", partsPC("8.0.19", "runtime"), []LinePart{partSDK}, []LineRow{sdk}, oneWay, lineUnaffected, outNotAffected, "in the .NET SDK"},
		{"in the SDK, which the PC has, a release with the fix is listed", partsPC("8.0.19", "runtime sdk"), []LinePart{partSDK}, []LineRow{sdk}, oneWay, lineAffected, outMatch,
			"states that " + cve + " (a flaw of the .NET SDK) affects release line 8.0 (" + partsRef + "), and Microsoft's .NET release data lists its fix in 8.0.34, so"},
		{"in the SDK, which the PC has, at that release", partsPC("8.0.34", "runtime sdk"), []LinePart{partSDK}, []LineRow{sdk}, oneWay, lineFixed, outNotAffected,
			"Microsoft's .NET release data lists the fix of " + cve + " on release line 8.0 of .NET in 8.0.34; version 8.0.34 is at or past it (" + partsRef + ")"},
		{"in the SDK, which the PC has, no release known", partsPC("8.0.19", "runtime sdk"), []LinePart{partSDK}, []LineRow{sdk}, nil, lineNone, outMatch, "inside the range"},
		// never an exploited CVE by a part or a system, nor from a source not read lately; affected and fixed as ever
		{"exploited, in the Desktop runtime", partsPC("8.0.19", "runtime"), []LinePart{partDesktop}, []LineRow{desk}, func(v *Vuln) { v.Signalled = true }, lineNone, outMatch, "inside the range"},
		{"exploited, on Linux", partsPC("8.0.19", "runtime"), []LinePart{partRuntime}, []LineRow{inPartsRow(t, "8.0", "", "8.0.34", "linux")}, func(v *Vuln) { v.Signalled = true }, lineNone, outMatch, ""},
		{"exploited, in the runtime", partsPC("8.0.19", "runtime"), []LinePart{partRuntime}, []LineRow{run}, func(v *Vuln) { v.Signalled = true }, lineAffected, outMatch, ""},
		{"a source not read lately, in ASP.NET Core", partsPC("8.0.19", "runtime"), []LinePart{partASP}, nil, func(v *Vuln) { v.LineCovers[0].Stale = true }, lineNone, outMatch, ""},
		{"a source not read lately, in the runtime", partsPC("8.0.19", "runtime"), []LinePart{partRuntime}, []LineRow{run}, func(v *Vuln) { v.LineCovers[0].Stale = true }, lineAffected, outMatch, ""},
		// past the vendor's fix while NVD's row still covers the version: held, both named
		{"past the fix, NVD covers the version", partsPC("8.0.34", "runtime"), []LinePart{partRuntime}, []LineRow{run},
			func(v *Vuln) { v.Affected = []Affected{dotnetNVD("8.0.0", "8.0.40")} }, lineNone, outMatch, "Vedette does not close a finding on its own data"},
	} {
		v := Vuln{CVE: cve, Published: dotnetDay, NVDAnswered: true, Affected: []Affected{family}, Lines: slices.Clone(c.rows), LineCovers: []LineCover{inPartsCover(t, c.in...)}}
		if c.change != nil {
			c.change(&v)
		}
		s := c.a.Software[0]
		in := swInfoOn(s, c.a)
		if lr := lineJudge(c.a, s, in, v); lr.verdict != c.verdict {
			t.Errorf("%s: verdict %d (%+v), want %d", c.name, lr.verdict, lr, c.verdict)
			continue
		}
		m, out := matchOne(c.a, s, in, v, v.exploited(), nil, true, lineNow)
		if out != c.out || !strings.Contains(m.Evidence.Summary, c.says) {
			t.Errorf("%s: outcome %v, want %v\n  %s\n  want %q in it", c.name, out, c.out, m.Evidence.Summary, c.says)
		}
		if (c.verdict == lineFixed || c.verdict == lineUnaffected) && c.out == outNotAffected {
			if na, would, cause, _ := gateOfLine(t, c.a, s.ID, v); !na || would != "not_affected" {
				t.Errorf("%s: the closing gate says %q (%s), matcher not affected %v", c.name, would, cause, na)
			}
		}
	}
}

// The system a flaw is limited to counts only when the device's own agent reports the system: one a scan guessed, or none, leaves the
// pair to the other sources, and so does a line of another product than the statement's.
func TestPartsVerdict_TheSystemIsTheAgents(t *testing.T) {
	t.Parallel()
	v := Vuln{CVE: "CVE-2026-109475", Published: dotnetDay, NVDAnswered: true, Affected: []Affected{dotnetNVD("8.0.0", "8.0.34")},
		Lines: []LineRow{inPartsRow(t, "8.0", "8.0.0", "8.0.34", "linux")}, LineCovers: []LineCover{inPartsCover(t, partRuntime)}}
	for _, c := range []struct {
		name  string
		agent string
		os    string
		want  lineVerdict
	}{{"Windows by the agent", gpWin, gpWin, lineUnaffected}, {"Windows by a scan", "", gpWin, lineNone}, {"not known", "", "", lineNone}} {
		a := partsPC("8.0.19", "runtime")
		a.OS, a.AgentOS = c.os, c.agent
		if lr := lineJudge(a, a.Software[0], swInfoOn(a.Software[0], a), v); lr.verdict != c.want {
			t.Errorf("%s: verdict %d, want %d", c.name, lr.verdict, c.want)
		}
	}
}

// ASP.NET Core is a product of its own: the announcement names it, so its line gets the finding NVD files under ".NET", and a line of
// it gets nothing from a statement about .NET alone.
func TestPartsVerdict_ASPNETCoreGetsItsOwn(t *testing.T) {
	t.Parallel()
	asp, ok := productid.ByID("aspnet-core")
	if !ok {
		t.Fatal("no aspnet-core in the catalogue")
	}
	a := Asset{ID: "a-1", Name: "pc01", OS: gpWin, AgentOS: gpWin, Software: []Software{
		{ID: "s-1", Display: "Microsoft.AspNetCore.App 8.0.19 (x64)", Vendor: asp.Vendor, Product: asp.Product, Version: "8.0.19", Source: "agent"}}}
	cover, row := inPartsCover(t, LinePart{ID: "aspnetcore", Name: "ASP.NET Core", Kind: PartOwn}), inPartsRow(t, "8.0", "8.0.0", "8.0.32")
	cover.Product, row.Product = asp.Key, asp.Key
	v := Vuln{CVE: "CVE-2026-70181", Published: time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC), Lines: []LineRow{row}, LineCovers: []LineCover{inPartsCover(t, partASP), cover}}
	s := a.Software[0]
	in := swInfoOn(s, a)
	if m, out := matchOne(a, s, in, v, false, nil, true, lineNow); out != outMatch || m.Basis != BasisVersion || !strings.Contains(m.Evidence.Summary, "ASP.NET Core 8.0.19") {
		t.Errorf("outcome %v basis %q: %s", out, m.Basis, m.Evidence.Summary)
	}
	if f := FixOf(a, s, v); f.Version != "8.0.32" {
		t.Errorf("fix %+v, want 8.0.32", f)
	}
	v.LineCovers = v.LineCovers[:1]
	v.Lines = nil
	if lr := lineJudge(a, s, in, v); lr.verdict != lineNone {
		t.Errorf("a statement about .NET alone decided ASP.NET Core: %d", lr.verdict)
	}
}

// Another line source that states the version affected keeps it open, and the evidence names both.
func TestPartsVerdict_AnotherSourcesAffectedWins(t *testing.T) {
	t.Parallel()
	other := dotnetCover(t, dotnetDay)
	other.Source, other.Listed, other.Name = "vendor-bulletins", ListedOSVRanges, "The other source"
	a := partsPC("8.0.19", "runtime")
	s := a.Software[0]
	v := Vuln{CVE: "CVE-2026-109475", Published: dotnetDay, LineCovers: []LineCover{inPartsCover(t, partASP), other},
		Lines: []LineRow{{Source: "vendor-bulletins", Product: dotnetKey(t), Line: "8.0.0", Status: "affected", Introduced: "8.0.0", Fixed: "8.0.34", Explicit: true}}}
	lr := lineJudge(a, s, swInfoOn(s, a), v)
	if lr.verdict != lineAffected || !strings.Contains(lr.clash, "Microsoft (in its .NET security announcements)") || !strings.Contains(lr.clash, "the other source") {
		t.Errorf("verdict %d clash %q", lr.verdict, lr.clash)
	}
}

// A finding of an older install beside the newer one closes as a change of data, with the closing gate's proof, while the device still
// lists that install: nothing moved. Once the install is gone it is a move to the newer release.
func TestGoneVia_AnOlderInstallBesideTheNewerMovedNowhere(t *testing.T) {
	t.Parallel()
	older := dotnetSW("8.0.14")
	older.Display = "Microsoft.NETCore.App 8.0.14 (x64)"
	both := partsPC("8.0.19", "runtime")
	both.Software = append(both.Software, older)
	v := Vuln{CVE: "CVE-2026-70181", Published: dotnetDay, NVDAnswered: true, Affected: []Affected{dotnetNVD("8.0.0", "8.0.34")}, LineCovers: []LineCover{inPartsCover(t, partASP)}}
	f := Finding{ID: "f-1", AssetID: both.ID, CVE: v.CVE, SoftwareID: older.ID, Detected: true, Basis: DetectDeviceVersion, RangeOrigin: RangeNVD, MatchedVersion: "8.0.14"}
	how := goneVia(both, deviceLines(both), f, nil, false)
	if g := gateGoneOf(both, deviceLines(both), map[string]Vuln{v.CVE: v}, nil, f, how.via, false, nil, lineNow); how.via != ViaDataCorrected || !g.closes() {
		t.Errorf("8.0.14 still beside 8.0.19: %s, gate %s (%s), want closed as %s", how.via, g.would, g.cause, ViaDataCorrected)
	}
	one := partsPC("8.0.19", "runtime")
	if how := goneVia(one, deviceLines(one), f, nil, false); how.via != ViaVersionMoved || how.from != "8.0.14" || how.to != "8.0.19" {
		t.Errorf("8.0.14 removed: %+v, want %s from 8.0.14 to 8.0.19", how, ViaVersionMoved)
	}
}
