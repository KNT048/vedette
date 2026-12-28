package capture

import (
	"regexp"
	"strings"
)

// The LLDP system description is free text the device writes about itself (untrusted, INV-4). Testing showed a
// Juniper switch's whole description ("Juniper Networks, Inc. ex4200-48t Ethernet Switch, kernel JUNOS 15.1R7.9,
// Build date … Copyright …") as the device's name and make/model. So only a description that matches a known
// vendor's layout gives a model and an OS, each a short token; any other description gives nothing, except a
// description that is one short token with a digit (a bare model name like "GS308T"), which is the model unless its shape says it
// is a version, a host name, a numbered label or a chip (bareModel).
//
// ponytail: the layouts of Juniper, Cisco IOS/IOS XE, NX-OS, IOS XR and ASA, HP/Aruba ProCurve, MikroTik RouterOS (LLDP and SNMP),
// SonicWall, Arista, NetScaler, lldpd on Linux and net-snmp's uname layout on Linux; a new vendor is one more row here with a
// test that quotes a real description and where it was published.

// maxBareDesc is the longest description taken as the model itself (one token, at least one digit).
const maxBareDesc = 40

var (
	// "Juniper Networks, Inc. ex4200-48t Ethernet Switch, kernel JUNOS 15.1R7.9, Build date: …"
	descJuniper = regexp.MustCompile(`^Juniper Networks, Inc\. ([A-Za-z0-9][A-Za-z0-9-]{1,31}) [^,]{0,60}, kernel (JUNOS [0-9][A-Za-z0-9.-]{0,30})`)
	// "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1) …"
	// "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.4, RELEASE …"
	descCisco = regexp.MustCompile(`^Cisco IOS Software( \[[A-Za-z0-9 .-]{1,30}\])?, ([A-Za-z0-9][A-Za-z0-9 /-]{0,39}?) Software \(([A-Za-z0-9_-]{1,40})\), Version ([0-9][A-Za-z0-9().]{0,30})`)
	// "HP J9772A 2530-48G-PoE+ Switch, revision YA.16.04.0008, ROM …", "ProCurve J8692A Switch 3500yl-24G, revision K.15.18.0008, ROM …", "Aruba JL261A 2930F-24G-PoE+-4SFP Switch, revision WC.16.10.0011, …"
	descAruba = regexp.MustCompile(`^(?:HP|HPE|Aruba|ProCurve) [A-Z]{1,2}[0-9]{3,5}[A-Z]? (?:Switch )?([A-Za-z0-9][A-Za-z0-9+-]{1,39})(?: Switch)?, revision ([A-Z]{1,3}\.[0-9][0-9.]{1,20})`)
	// RouterOS over LLDP: "<platform> RouterOS <version>[ (<channel>)][ <date> <time>] <board>". The platform is "MikroTik" unless
	// the owner branded it: "MikroTik RouterOS 6.49.10 (long-term) CRS326-24G-2S+", "ISP RouterOS 7.25.2 2026-11-20 11:11:10 RB760iGS".
	descRouterOS = regexp.MustCompile(`^[^ ]{1,32} RouterOS (` + routerOSVer + `)(?: \([a-z -]{1,20}\))?(?: [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})? ([A-Za-z0-9][A-Za-z0-9+-]{1,39})$`)
	// RouterOS over SNMP: "RouterOS <board>"; newer releases add the version, with or without its channel: "RouterOS CCR2004-1G-12S+2XS
	// 7.24.2 (stable)", "RouterOS RB760iGS 7.25.2".
	descRouterOSSNMP = regexp.MustCompile(`^RouterOS ([A-Za-z0-9][A-Za-z0-9+-]{1,39})(?: (` + routerOSVer + `)(?: \([a-z -]{1,20}\))?)?$`)
	// "Cisco NX-OS(tm) Nexus9000 C9336C-FX2, Software (NXOS 64-bit), Version 10.2(3), RELEASE SOFTWARE …"; the first part is a model
	// only in the "Nexus9000 <model>" form (else a family, "n5000", or an image name).
	descNXOS      = regexp.MustCompile(`^Cisco NX-OS(?:\(tm\))? ([^,]{1,40}), Software \([^)]{1,40}\), Version ([0-9][A-Za-z0-9().]{0,30}),`)
	descNexusName = regexp.MustCompile(`^Nexus[0-9]{4} ([A-Z0-9][A-Z0-9-]{1,30})$`)
	// "Cisco IOS XR Software (Cisco ASR9K Series),  Version 6.6.3[Default] Copyright …"; the platform is a family, not a model.
	descIOSXR = regexp.MustCompile(`^Cisco IOS XR Software \([^)]{1,40}\), {1,2}Version ([0-9]{1,2}(?:\.[0-9]{1,3}){1,3})(?:\[[A-Za-z0-9_-]{1,30}\])?(?:\s|$)`)
	// "Cisco Adaptive Security Appliance Version 9.12(2)": no model.
	descASA = regexp.MustCompile(`^Cisco Adaptive Security Appliance Version ([0-9]{1,2}\.[0-9]{1,2}\([0-9]{1,3}\)[0-9]{0,4})(?:\s|$)`)
	// "SonicWALL TZ 570 (SonicOS 7.0.1-R1456)", "SonicWALL TZ 300 wireless-AC (SonicOS Enhanced 6.2.4.2-20n)", "SonicWALL NSv 270
	// (SonicOSX 7.1.3-7015-R6965)".
	descSonicWall = regexp.MustCompile(`^SonicW(?:ALL|all) ([A-Za-z0-9][A-Za-z0-9 -]{0,39}?) \(SonicOSX? (?:Enhanced )?([0-9]{1,2}(?:\.[0-9]{1,4}){2,4}(?:-[0-9A-Za-z]{1,12}){0,3})\)$`)
	// "Arista Networks EOS version 4.28.6.1M running on an Arista Networks DCS-7050QX-32S"; some releases add the build after the
	// version ("4.28.3M-<build>"), which is not part of the release NVD names.
	descArista = regexp.MustCompile(`^Arista Networks EOS version ([0-9]{1,2}(?:\.[0-9]{1,3}){1,3}[A-Z]{0,2})(?:-[0-9A-Za-z.]{1,40})? running on an Arista (?:Networks )?([A-Za-z0-9][A-Za-z0-9-]{1,39})$`)
	// "NetScaler NS11.1: Build 51.26.nc, Date: Jan 31 2017, 00:12:01": release 11.1, build 51.26, written as Citrix names a
	// release ("13.1-49.15").
	descNetScaler = regexp.MustCompile(`^NetScaler NS([0-9]{1,2}\.[0-9]{1,2}): Build ([0-9]{1,3}\.[0-9]{1,3})(?:\.[a-z]{1,4})?,`)
	// "ArubaOS (MODEL: Aruba7210), Version 8.2.0.2 (62929)", "AOS-8 (MODEL: 515), Version 8.13.0.1-8.13.0.1 LSR": controllers and
	// access points; the release is four numbers.
	descArubaOS = regexp.MustCompile(`^(?:ArubaOS|AOS-8) \(MODEL: ([A-Za-z0-9][A-Za-z0-9-]{0,31})\), Version ([0-9]{1,2}(?:\.[0-9]{1,3}){3})(?:[^0-9.]|$)`)
	// "ExtremeXOS (X440-24p) version 15.5.1.6 v1551b6 by release-manager on …"
	descEXOS = regexp.MustCompile(`^ExtremeXOS \(([A-Za-z0-9][A-Za-z0-9+-]{1,39})\) version ([0-9]{1,2}(?:\.[0-9]{1,3}){3}) `)
	// lldpd: "Ubuntu 22.04.3 LTS Linux 5.15.0-91-generic #101-Ubuntu SMP …"
	descLinux = regexp.MustCompile(`^((?:Ubuntu|Debian GNU/Linux|Debian|Fedora Linux|Fedora|Rocky Linux|AlmaLinux|Red Hat Enterprise Linux|CentOS Stream|CentOS Linux|Alpine Linux|openSUSE Leap|Arch Linux|Raspbian GNU/Linux|OpenWrt) [0-9][A-Za-z0-9 .()-]{0,30}?) Linux [0-9][A-Za-z0-9._+-]{0,60} #`)
	// net-snmp on Linux answers sysDescr with uname -a: "Linux gw-lab01 6.18.63-0-lts #1-Alpine SMP PREEMPT_DYNAMIC 2026-11-11 01:31:28
	// x86_64". Only the kernel's own build marks name a distribution (unameDistros); the host name is skipped.
	descUname = regexp.MustCompile(`^Linux [A-Za-z0-9][A-Za-z0-9._-]{0,62} ([0-9][A-Za-z0-9._+~-]{0,80}) (#.*)$`)
	// what a bare model looks like: one token of letters, digits and a few separators, with at least one digit
	descBare  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._/-]*$`)
	descDigit = regexp.MustCompile(`[0-9]`)
	// notBareModel are the shapes of a one-token description that is not the model (bareModel).
	notBareModel = []*regexp.Regexp{
		regexp.MustCompile(`[0-9]\.[0-9]`),               // a dotted number is a version: "Router-2.4.1", "Box_V1.20"
		regexp.MustCompile(`-g[0-9a-f]{7,40}$`),          // a git describe: "3-7-g1a2b3c4"
		regexp.MustCompile(`^[^A-Z]*$`),                  // no capital letter: a host name or a chip's name ("core-sw3", "soc6850")
		regexp.MustCompile(`[A-Za-z]{4,}0[0-9]$`),        // a word and a zero-led number: an admin's numbered label ("OFFICE-RACK02")
		regexp.MustCompile(`^(?i:RTL|BCM|QCA|MT7)[0-9]`), // a switch or radio chip's part number: "RTL9301-24G"
	}
)

// bareModel says a description that is one short token with a digit is the device's model. A device may let its admin set the whole
// text, and some write a version, an image or a chip name there: a token of one of those shapes is no model (a deny list of shapes,
// so a maker no list knows of keeps its model).
func bareModel(desc string) bool {
	if len(desc) > maxBareDesc || !descBare.MatchString(desc) || !descDigit.MatchString(desc) {
		return false
	}
	for _, re := range notBareModel {
		if re.MatchString(desc) {
			return false
		}
	}
	return true
}

// ParseSysDesc is parseSysDesc for sensor-active's SNMP reads: the LLDP system description is the device's MIB-2 sysDescr,
// so one set of layouts reads both. The caller cleans the text first (core, SYS-6), as the capture does.
func ParseSysDesc(desc string) (model, os string) { return parseSysDesc(desc) }

// parseSysDesc returns the model and OS that a known layout of an LLDP system description states; empty strings when
// the description says neither in a form the box recognises.
func parseSysDesc(desc string) (model, os string) {
	if model, os, ok := sysDescLayout(desc); ok {
		return model, os
	}
	if bareModel(desc) {
		return desc, ""
	}
	return "", ""
}

// sysDescLayout is parseSysDesc without the bare model: the model and OS a known vendor layout states, ok when one matched. A CDP
// software version reads through it (a phone's load name is one token with digits, not a model).
func sysDescLayout(desc string) (model, os string, ok bool) {
	model, os, ok = sysDescVendor(desc)
	if !ok {
		model, os, ok = sysDescMore(desc)
	}
	return model, os, ok
}

func sysDescVendor(desc string) (model, os string, ok bool) {
	if m := descJuniper.FindStringSubmatch(desc); m != nil {
		if v, evolved := strings.CutPrefix(m[2], "JUNOS "); evolved && strings.HasSuffix(v, "-EVO") {
			return strings.ToUpper(m[1]), "Junos OS Evolved " + v, true // another system than Junos OS, under the same word
		}
		return strings.ToUpper(m[1]), m[2], true
	}
	if m := descCisco.FindStringSubmatch(desc); m != nil {
		// IOS XE names its train in brackets ("[Denali]") and its image CAT9K_IOSXE or similar; classic IOS does neither.
		if m[1] != "" || strings.Contains(strings.ToUpper(m[3]), "IOSXE") {
			return "", "Cisco IOS XE " + m[4], true // "Catalyst L3 Switch" is a family, not a model
		}
		return strings.TrimSpace(m[2]), "Cisco IOS " + m[4], true
	}
	if m := descAruba.FindStringSubmatch(desc); m != nil {
		return m[1], "ArubaOS-Switch " + m[2], true
	}
	if m := descRouterOS.FindStringSubmatch(desc); m != nil {
		return m[2], "RouterOS " + m[1], true
	}
	if m := descRouterOSSNMP.FindStringSubmatch(desc); m != nil {
		if m[2] != "" {
			return m[1], "RouterOS " + m[2], true
		}
		return m[1], "", true
	}
	if m := descLinux.FindStringSubmatch(desc); m != nil {
		return "", strings.TrimSpace(m[1]), true
	}
	if m := descUname.FindStringSubmatch(desc); m != nil {
		return "", unameOS(m[1], m[2]), true
	}
	return "", "", false
}

// sysDescMore holds the layouts of the vendors whose description names a release KEV lists products of (Cisco NX-OS, IOS XR and
// ASA, SonicWall, Arista, NetScaler). Each string in the tests is a real device's description as published (the source is in the test).
func sysDescMore(desc string) (model, os string, ok bool) {
	if m := descNXOS.FindStringSubmatch(desc); m != nil {
		if n := descNexusName.FindStringSubmatch(m[1]); n != nil {
			model = n[1]
		}
		return model, "Cisco NX-OS " + m[2], true
	}
	if m := descIOSXR.FindStringSubmatch(desc); m != nil {
		return "", "Cisco IOS XR " + m[1], true
	}
	if m := descASA.FindStringSubmatch(desc); m != nil {
		return "", "Cisco ASA " + m[1], true
	}
	if m := descSonicWall.FindStringSubmatch(desc); m != nil {
		return m[1], "SonicOS " + m[2], true
	}
	if m := descArista.FindStringSubmatch(desc); m != nil {
		return m[2], "Arista EOS " + m[1], true
	}
	if m := descNetScaler.FindStringSubmatch(desc); m != nil {
		return "", "NetScaler " + m[1] + "-" + m[2], true
	}
	if m := descArubaOS.FindStringSubmatch(desc); m != nil {
		return m[1], "ArubaOS " + m[2], true
	}
	if m := descEXOS.FindStringSubmatch(desc); m != nil {
		return m[1], "ExtremeXOS " + m[2], true
	}
	return "", "", false
}

// unameDistros are the marks a distribution's kernel build leaves in uname's release and version, in order: the first that matches
// names the OS, with the release number only when the mark carries it (Fedora's fc39, Enterprise Linux's el9, a Debian backport's
// deb11). A kernel with no such mark (a vanilla or vendor build, Raspberry Pi's "6.1.21-v8+") says no distribution: "".
var unameDistros = []struct {
	re   *regexp.Regexp // matched against release + " " + version
	name string         // "%s" is the first group
}{
	// Alpine: "6.18.63-0-lts #1-Alpine SMP …": only the build mark every Alpine kernel carries. The release's "-0-lts" shape is not
	// Alpine's alone (Arch's linux-lts is "6.6.63-1-lts #1 SMP …", review r1 M2 of #950).
	{regexp.MustCompile(`#[0-9]{1,6}-Alpine(?: |$)`), "Alpine Linux"},
	// Ubuntu: "5.15.0-91-generic #101-Ubuntu SMP …"; the kernel's ABI does not say which Ubuntu release, so no number.
	{regexp.MustCompile(`#[0-9]{1,6}(?:~[0-9.]{1,10})?-Ubuntu(?: |$)`), "Ubuntu"},
	// A Debian backport kernel names the release it was built for: "6.1.0-0.deb11.17-amd64".
	{regexp.MustCompile(`[.+]deb([0-9]{1,2})(?:u[0-9]{1,3})?\b`), "Debian %s"},
	// Debian: "6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)".
	{regexp.MustCompile(`\bDebian [0-9]`), "Debian"},
	// Fedora: "6.5.6-300.fc39.x86_64".
	{regexp.MustCompile(`\.fc([0-9]{2})\b`), "Fedora Linux %s"},
	// Red Hat Enterprise Linux and its rebuilds (Rocky, AlmaLinux, CentOS, Oracle): "4.18.0-513.5.1.el8_9.x86_64", "5.14.0-362.8.1.el9_3".
	// The kernel does not say which of them.
	{regexp.MustCompile(`\.el([0-9]{1,2})(?:_[0-9]{1,2})?\b`), "Enterprise Linux %s (RHEL or a rebuild)"},
	// Arch Linux: "6.6.1-arch1-1".
	{regexp.MustCompile(`^[0-9.]+-arch[0-9]{1,3}-[0-9]{1,3} `), "Arch Linux"},
	// SUSE names itself only in a build string that says so.
	{regexp.MustCompile(`\b(?:open)?SUSE\b`), "SUSE Linux"},
}

// unameOS is the distribution a uname release and version prove ("" when none).
func unameOS(release, version string) string {
	text := release + " " + version
	for _, d := range unameDistros {
		m := d.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if strings.Contains(d.name, "%s") {
			return strings.Replace(d.name, "%s", m[1], 1)
		}
		return d.name
	}
	return ""
}
